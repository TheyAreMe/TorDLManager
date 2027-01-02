"""
TorLoader - GitHub Release Update Checker & Verified In-App Self-Updater

Strictly follows TorLoader's Tor-first routing & Kill-Switch policy:
- Checks `https://api.github.com/repos/<owner>/<repo>/releases/latest` over Tor SOCKS5h
  with 6-hour caching and `If-None-Match` ETags.
- Falls back to non-redirect `https://github.com/<owner>/<repo>/releases/latest`
  `Location` header parsing if shared Tor exit IPs hit GitHub API rate limits (403/429).
- In-app install downloads ONLY from allowlisted GitHub HTTPS hosts over Tor, checks
  optional SHA-256 assets, blocks path-traversal / symlink extraction, backs up replaced
  files with automatic rollback on failure, preserves `.env`, `instance/`, `storage/`,
  `venv/`, `.git/`, and custom plugins, optionally updates pip deps over Tor when
  `requirements.txt` changes, and triggers a graceful Gunicorn/systemd restart.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import py_compile
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from flask import current_app

from app.extensions import db
from app.models.setting import Setting
from app.services.tor_service import TorKillSwitchError, is_tor_transport_error, tor_service

logger = logging.getLogger(__name__)

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_TAG_LOC_RE = re.compile(r"/releases/tag/([^/?#]+)")
_SHA256_LINE_RE = re.compile(r"^([a-fA-F0-9]{64})(?:\s+\*?(.+))?$")
_APP_VER_RE = re.compile(r'APP_VERSION\s*=\s*["\']([^"\']+)["\']')

_ALLOWED_GITHUB_HOSTS = {
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
}

_PRESERVED_TOP_LEVEL = {
    ".git",
    ".env",
    "instance",
    "storage",
    "venv",
    "env",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "Examle_plugins_and_captcha_methods",
    "scratch",
    "TODO.md",
    ".gitlab-ci.yml",
}

_MAX_ARCHIVE_BYTES = 100 * 1024 * 1024       # 100 MB archive download cap
_MAX_UNPACKED_BYTES = 250 * 1024 * 1024      # 250 MB unpacked safety cap
_MAX_CHECKSUM_BYTES = 256 * 1024             # 256 KB checksum file cap
_MAX_NOTES_CHARS = 6000
_MAX_BACKUPS_KEPT = 3
_MANUAL_CHECK_COOLDOWN_SEC = 30.0
_MIN_FREE_DISK_BYTES = 100 * 1024 * 1024     # 100 MB free space required


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_ts(raw: str) -> datetime | None:
    val = (raw or "").strip()
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_valid_repo_slug(slug: str) -> bool:
    s = (slug or "").strip()
    if not _REPO_RE.match(s):
        return False
    owner, repo = s.split("/", 1)
    return owner not in (".", "..") and repo not in (".", "..")


def normalize_version_str(raw: str) -> str:
    s = (raw or "").strip()
    if s.startswith(("v", "V")) and len(s) > 1 and s[1].isdigit():
        return s[1:]
    return s


def parse_semver(raw: str) -> tuple | None:
    """
    Returns comparable tuple `(major, minor, patch, is_final, prerelease_items)` or None.
    Final releases sort strictly above prereleases of the same numeric triplet.
    """
    m = _SEMVER_RE.match((raw or "").strip())
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3) or 0)
    pre_raw = m.group(4) or ""
    if not pre_raw:
        return (major, minor, patch, 1, ())
    pre_parts = []
    for tok in pre_raw.split("."):
        if tok.isdigit():
            pre_parts.append((0, int(tok), ""))
        else:
            pre_parts.append((1, 0, tok.lower()))
    return (major, minor, patch, 0, tuple(pre_parts))


def is_newer_version(candidate: str, current: str) -> bool:
    c = parse_semver(candidate)
    cur = parse_semver(current)
    if c is None or cur is None:
        return False
    return c > cur


def _safe_github_url(url: str, fallback: str = "") -> str:
    raw = (url or "").strip()
    if not raw:
        return fallback
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host in _ALLOWED_GITHUB_HOSTS:
        return raw
    return fallback


def _file_sha256(path: Path) -> str:
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_preserved_rel_path(rel_posix: str, target_exists: bool) -> bool:
    parts = [p for p in rel_posix.split("/") if p]
    if not parts:
        return True
    if parts[0] in _PRESERVED_TOP_LEVEL:
        return True
    # Preserve user-added custom plugins while still allowing built-in templates to update
    if rel_posix.startswith("app/plugins/custom/") and not rel_posix.startswith("app/plugins/custom/templates/"):
        if parts[-1] != ".gitkeep" or target_exists:
            return True
    return False


def _is_container_env() -> str:
    """Returns 'podman', 'docker', or '' when running on bare metal / systemd."""
    explicit = os.environ.get("TORLOADER_IN_CONTAINER", "").strip().lower()
    if explicit in ("podman", "docker"):
        return explicit
    if os.environ.get("TORLOADER_IN_DOCKER", "").strip().lower() in ("1", "true", "yes", "on"):
        return "docker"
    if Path("/run/.containerenv").exists():
        return "podman"
    if Path("/.dockerenv").exists():
        return "docker"
    return ""


def _detect_restart_mode() -> str:
    """Returns 'docker' | 'podman' | 'gunicorn' | 'systemd' | 'manual'."""
    container_rt = _is_container_env()
    if container_rt:
        return container_rt
    if os.environ.get("SERVER_SOFTWARE", "").lower().startswith("gunicorn") or "GUNICORN_CMD_ARGS" in os.environ:
        return "gunicorn"
    # Check process title / parent cmdline on Linux
    if sys.platform.startswith("linux"):
        try:
            ppid_cmd = Path(f"/proc/{os.getppid()}/cmdline").read_text(encoding="utf-8", errors="ignore").lower()
            if "gunicorn" in ppid_cmd:
                return "gunicorn"
        except OSError:
            pass
    if os.environ.get("INVOCATION_ID") or os.environ.get("NOTIFY_SOCKET"):
        return "systemd"
    return "manual"


class UpdateService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._checking = False
        self._installing = False
        self._last_manual_check_mono = 0.0
        self._install_state: dict = {
            "active": False,
            "phase": "idle",
            "progress_pct": 0,
            "message": "",
            "error": "",
            "target_tag": "",
            "target_version": "",
            "bytes_done": 0,
            "total_bytes": 0,
            "sha256": "",
            "checksum_verified": False,
            "deps_updated": False,
            "rolled_back": False,
            "restart_required": False,
            "restart_mode": "",
            "logs": [],
            "started_at": "",
            "finished_at": "",
        }

    def _updates_dir(self, instance_dir: Path | None = None) -> Path:
        base = Path(instance_dir) if instance_dir else Path(current_app.config["INSTANCE_DIR"])
        d = base / "updates"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _state_file(self, instance_dir: Path | None = None) -> Path:
        return self._updates_dir(instance_dir) / "last_install.json"

    def _persist_install_state(self, instance_dir: Path | None = None) -> None:
        try:
            sf = self._state_file(instance_dir)
            tmp = sf.with_suffix(".tmp")
            with self._lock:
                data = json.dumps(self._install_state, indent=2)
            tmp.write_text(data, encoding="utf-8")
            os.replace(tmp, sf)
        except Exception as exc:
            logger.debug("Could not persist update install state: %s", exc)

    def _set_install_progress(
        self,
        instance_dir: Path | None = None,
        log_msg: str | None = None,
        persist: bool = True,
        **fields,
    ) -> None:
        with self._lock:
            self._install_state.update(fields)
            if log_msg:
                stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
                logs = list(self._install_state.get("logs") or [])
                logs.append(f"[{stamp}] {log_msg}")
                self._install_state["logs"] = logs[-60:]
        if persist:
            self._persist_install_state(instance_dir)

    def get_install_status(self) -> dict:
        current_ver = str(current_app.config.get("APP_VERSION", "0.0.0"))
        with self._lock:
            state = dict(self._install_state)
            state["logs"] = list(state.get("logs") or [])

        # Hydrate persisted state after a service restart completes
        if not state.get("active") and state.get("phase") == "idle":
            sf = self._updates_dir() / "last_install.json"
            if sf.is_file():
                try:
                    loaded = json.loads(sf.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        state = loaded
                        # If we were restarting into the target version and it is now live, finalize to 100%
                        if state.get("phase") == "restarting":
                            target_ver = normalize_version_str(state.get("target_version", ""))
                            if target_ver and target_ver == normalize_version_str(current_ver):
                                state["active"] = False
                                state["phase"] = "completed"
                                state["progress_pct"] = 100
                                state["restart_required"] = False
                                state["finished_at"] = state.get("finished_at") or _utcnow_iso()
                                state["message"] = f"TorLoader updated and running on v{current_ver}."
                                logs = list(state.get("logs") or [])
                                stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
                                logs.append(f"[{stamp}] Verified live instance is now running v{current_ver}.")
                                state["logs"] = logs[-60:]
                                with self._lock:
                                    self._install_state = dict(state)
                                self._persist_install_state()
                except Exception:
                    pass

        state["current_version"] = current_ver
        return state

    def _get_repo_slug(self) -> str:
        raw = str(current_app.config.get("GITHUB_REPO", "TheyAreMe/TorDLManager")).strip()
        return raw if is_valid_repo_slug(raw) else "TheyAreMe/TorDLManager"

    def _get_check_interval(self) -> int:
        try:
            return max(300, int(current_app.config.get("UPDATE_CHECK_INTERVAL_SECONDS", 21600)))
        except (TypeError, ValueError):
            return 21600

    def _is_enabled(self) -> bool:
        if not current_app.config.get("UPDATE_CHECK_ENABLED", True):
            return False
        return Setting.get_bool("update_check_enabled", True)

    def get_cached_status(self) -> dict:
        repo = self._get_repo_slug()
        current_ver = str(current_app.config.get("APP_VERSION", "0.0.0"))
        enabled = self._is_enabled()
        releases_url = f"https://github.com/{repo}/releases"
        last_ts = Setting.get_str("update_check_last_ts", "")
        last_status = Setting.get_str("update_check_last_status", "")
        last_error = Setting.get_str("update_check_last_error", "")
        dismissed_ver = normalize_version_str(Setting.get_str("update_dismissed_version", ""))
        raw_release = Setting.get_json("update_check_latest_json", default={})
        release = raw_release if isinstance(raw_release, dict) and raw_release.get("tag_name") else None

        with self._lock:
            checking = self._checking
            installing = self._installing

        latest_ver = normalize_version_str(release.get("tag_name", "")) if release else ""
        update_available = bool(latest_ver and is_newer_version(latest_ver, current_ver))
        dismissed = bool(update_available and dismissed_ver and dismissed_ver == latest_ver)

        if not enabled:
            status = "disabled"
        elif checking:
            status = "checking"
        elif update_available:
            status = "update_available"
        elif last_status in ("unreachable", "rate_limited", "no_releases"):
            status = last_status
        elif release:
            status = "up_to_date"
        else:
            status = "never_checked"

        via_tor = True
        source = ""
        if release:
            source = str(release.get("source") or "")
            via_tor = bool(release.get("via_tor", True))

        container_rt = _is_container_env()
        return {
            "enabled": enabled,
            "include_prereleases": Setting.get_bool("update_check_include_prereleases", False),
            "repo": repo,
            "releases_url": releases_url,
            "current_version": current_ver,
            "latest_version": latest_ver,
            "update_available": update_available,
            "dismissed": dismissed,
            "checking": checking,
            "installing": installing,
            "status": status,
            "error": last_error if status in ("unreachable", "rate_limited") else "",
            "checked_at": last_ts,
            "via_tor": via_tor,
            "source": source,
            "install_mode": _detect_restart_mode(),
            "container_runtime": container_rt,
            "release": (
                {
                    "tag_name": release.get("tag_name", ""),
                    "name": release.get("name", "") or release.get("tag_name", ""),
                    "html_url": _safe_github_url(release.get("html_url", ""), releases_url),
                    "published_at": release.get("published_at", ""),
                    "prerelease": bool(release.get("prerelease", False)),
                    "body": str(release.get("body") or "")[:_MAX_NOTES_CHARS],
                    "has_checksum": bool(release.get("checksum_url")),
                }
                if release
                else None
            ),
            "can_self_update": bool(
                update_available
                and not container_rt
                and os.access(current_app.config["BASE_DIR"], os.W_OK)
                and os.access(Path(current_app.config["BASE_DIR"]) / "app", os.W_OK)
            ),
        }

    def maybe_schedule_check(self, app) -> None:
        """Non-blocking cache check triggered from /api/poll for Admins."""
        if app.config.get("TESTING") or not app.config.get("START_BACKGROUND_WORKERS", True):
            return
        if not self._is_enabled():
            return
        with self._lock:
            if self._checking or self._installing:
                return
        last_dt = _parse_iso_ts(Setting.get_str("update_check_last_ts", ""))
        if last_dt is not None:
            age = (datetime.now(timezone.utc) - last_dt).total_seconds()
            if age < self._get_check_interval():
                return
        with self._lock:
            if self._checking:
                return
            self._checking = True

        def _bg():
            with app.app_context():
                try:
                    self.check_for_updates(force=False, _already_locked=True)
                except Exception as exc:
                    logger.debug("Background update check error: %s", exc)
                finally:
                    with self._lock:
                        self._checking = False
                    db.session.remove()

        threading.Thread(target=_bg, name="torloader-update-check", daemon=True).start()

    def _safe_github_get(
        self,
        sess: requests.Session,
        url: str,
        timeout: tuple[float, float] | float = (10.0, 20.0),
        stream: bool = False,
        max_redirects: int = 5,
    ) -> requests.Response:
        """Follows up to `max_redirects` redirects manually, enforcing HTTPS GitHub host allowlist."""
        cur_url = url
        for _ in range(max_redirects + 1):
            parsed = urlparse(cur_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme != "https" or host not in _ALLOWED_GITHUB_HOSTS:
                raise ValueError(f"Blocked redirect/request to disallowed host: {cur_url}")
            resp = sess.get(cur_url, timeout=timeout, stream=stream, allow_redirects=False)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "").strip()
                resp.close()
                if not loc:
                    raise ValueError("Redirect missing Location header.")
                cur_url = urljoin(cur_url, loc)
                continue
            return resp
        raise ValueError("Too many redirects while contacting GitHub.")

    def _extract_checksum_asset_url(self, assets: list, tag_name: str) -> str:
        if not isinstance(assets, list):
            return ""
        for a in assets:
            if not isinstance(a, dict):
                continue
            name = str(a.get("name") or "").lower()
            if name.endswith(".sha256") or "sha256sums" in name or name == "checksums.txt":
                url = _safe_github_url(a.get("browser_download_url", ""))
                if url:
                    return url
        return ""

    def _redirect_fallback(self, sess: requests.Session | None, repo: str, via_tor: bool, iso_key: str = "") -> dict | None:
        """Fallback using github.com/releases/latest 302 Location (no REST API rate limit)."""
        url = f"https://github.com/{repo}/releases/latest"
        local_sess = sess
        owns_sess = False
        try:
            if local_sess is None:
                local_sess, transport = tor_service.build_http_session(
                    isolation_key=iso_key or f"update_fb_{int(time.monotonic() * 1000) % 99999}",
                    extra_headers={"User-Agent": f"TorLoader/{current_app.config.get('APP_VERSION', '0.0.0')}"},
                )
                via_tor = bool(transport.get("via_tor", via_tor))
                owns_sess = True
            resp = local_sess.get(url, timeout=(18.0, 20.0), allow_redirects=False)
            try:
                if resp.status_code not in (301, 302, 303, 307, 308):
                    return None
                loc = resp.headers.get("Location", "")
                m = _TAG_LOC_RE.search(loc)
                if not m:
                    return None
                tag = m.group(1).strip()
                if not parse_semver(tag):
                    return None
                return {
                    "tag_name": tag,
                    "name": f"Release {tag}",
                    "html_url": _safe_github_url(
                        f"https://github.com/{repo}/releases/tag/{tag}",
                        f"https://github.com/{repo}/releases",
                    ),
                    "tarball_url": f"https://api.github.com/repos/{repo}/tarball/{tag}",
                    "checksum_url": "",
                    "published_at": "",
                    "prerelease": "-" in tag,
                    "body": "Release details fetched via redirect fallback (GitHub API rate-limited or timed out on this Tor exit node).",
                    "source": "github_redirect",
                    "via_tor": via_tor,
                }
            finally:
                resp.close()
        except Exception:
            return None
        finally:
            if owns_sess and local_sess is not None:
                try:
                    local_sess.close()
                except Exception:
                    pass

    def check_for_updates(self, force: bool = False, _already_locked: bool = False) -> dict:
        if not force and not self._is_enabled():
            return self.get_cached_status()

        now_mono = time.monotonic()
        last_st_cached = Setting.get_str("update_check_last_status", "")
        cooldown = 5.0 if last_st_cached in ("unreachable", "rate_limited") else _MANUAL_CHECK_COOLDOWN_SEC
        with self._lock:
            if not _already_locked:
                if self._checking:
                    return self.get_cached_status()
                if force and (now_mono - self._last_manual_check_mono) < cooldown:
                    return self.get_cached_status()
                self._checking = True
            if force:
                self._last_manual_check_mono = now_mono

        repo = self._get_repo_slug()
        current_ver = str(current_app.config.get("APP_VERSION", "0.0.0"))
        include_pre = Setting.get_bool("update_check_include_prereleases", False)
        etag = Setting.get_str("update_check_etag", "")
        api_url = (
            f"https://api.github.com/repos/{repo}/releases?per_page=8"
            if include_pre
            else f"https://api.github.com/repos/{repo}/releases/latest"
        )
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"TorLoader/{current_ver}",
        }
        if etag and not include_pre and not force:
            headers["If-None-Match"] = etag

        salt = int(time.monotonic() * 1000) % 99999
        attempt_keys = (
            [f"update_check_{salt}", f"update_check_r2_{salt}"]
            if force
            else ["update_check", f"update_check_r2_{salt}"]
        )
        last_req_exc: Exception | None = None
        last_via_tor = True
        try:
            for iso_key in attempt_keys:
                sess = None
                try:
                    sess, transport = tor_service.build_http_session(
                        isolation_key=iso_key,
                        extra_headers=headers,
                    )
                    via_tor = bool(transport.get("via_tor", True))
                    last_via_tor = via_tor
                    resp = sess.get(api_url, timeout=(18.0, 25.0))
                except TorKillSwitchError:
                    raise
                except requests.RequestException as exc:
                    last_req_exc = exc
                    if sess is not None:
                        try:
                            sess.close()
                        except Exception:
                            pass
                    continue

                tor_service.record_subsystem_event(
                    "updates",
                    ok=True,
                    via_tor=via_tor,
                    exit_ip=str(transport.get("exit_ip") or ""),
                    isolation_key=iso_key,
                    detail="GitHub release check via Tor SOCKS5h." if via_tor else "Clearnet Override active.",
                    mode=("isolated" if via_tor else "clearnet_override"),
                )
                try:
                    if resp.status_code == 304:
                        Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                        Setting.set_val("update_check_last_error", "", "str")
                        existing = Setting.get_json("update_check_latest_json", default={})
                        tag = existing.get("tag_name", "") if isinstance(existing, dict) else ""
                        new_st = "update_available" if (tag and is_newer_version(tag, current_ver)) else "up_to_date"
                        Setting.set_val("update_check_last_status", new_st, "str")
                    elif resp.status_code == 200:
                        payload = resp.json()
                        item = None
                        if isinstance(payload, list):
                            for entry in payload:
                                if isinstance(entry, dict) and not entry.get("draft"):
                                    item = entry
                                    break
                        elif isinstance(payload, dict) and not payload.get("draft"):
                            item = payload

                        if not item or not item.get("tag_name"):
                            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                            Setting.set_val("update_check_last_status", "no_releases", "str")
                            Setting.set_val("update_check_last_error", "", "str")
                        else:
                            tag = str(item.get("tag_name") or "").strip()
                            rel = {
                                "tag_name": tag,
                                "name": str(item.get("name") or tag).strip()[:160],
                                "html_url": _safe_github_url(
                                    item.get("html_url", ""),
                                    f"https://github.com/{repo}/releases/tag/{tag}",
                                ),
                                "tarball_url": _safe_github_url(
                                    item.get("tarball_url", ""),
                                    f"https://api.github.com/repos/{repo}/tarball/{tag}",
                                ),
                                "checksum_url": self._extract_checksum_asset_url(item.get("assets") or [], tag),
                                "published_at": str(item.get("published_at") or "").strip(),
                                "prerelease": bool(item.get("prerelease", False)),
                                "body": str(item.get("body") or "")[:_MAX_NOTES_CHARS],
                                "source": "github_api",
                                "via_tor": via_tor,
                            }
                            new_etag = (resp.headers.get("ETag") or "").strip()
                            if new_etag and not include_pre:
                                Setting.set_val("update_check_etag", new_etag, "str")
                            Setting.set_val("update_check_latest_json", rel, "json")
                            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                            Setting.set_val("update_check_last_error", "", "str")
                            Setting.set_val(
                                "update_check_last_status",
                                "update_available" if is_newer_version(tag, current_ver) else "up_to_date",
                                "str",
                            )
                    elif resp.status_code == 404:
                        Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                        Setting.set_val("update_check_last_status", "no_releases", "str")
                        Setting.set_val("update_check_last_error", "", "str")
                    elif resp.status_code in (403, 429):
                        fb = self._redirect_fallback(sess, repo, via_tor=via_tor)
                        Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                        if fb:
                            Setting.set_val("update_check_latest_json", fb, "json")
                            Setting.set_val("update_check_last_error", "", "str")
                            Setting.set_val(
                                "update_check_last_status",
                                "update_available" if is_newer_version(fb["tag_name"], current_ver) else "up_to_date",
                                "str",
                            )
                        else:
                            Setting.set_val("update_check_last_status", "rate_limited", "str")
                            Setting.set_val(
                                "update_check_last_error",
                                "GitHub API rate limit reached on this Tor exit node. Rotate exit or try again later.",
                                "str",
                            )
                    else:
                        Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                        Setting.set_val("update_check_last_status", "unreachable", "str")
                        Setting.set_val("update_check_last_error", f"GitHub returned HTTP {resp.status_code}.", "str")
                finally:
                    resp.close()
                    if sess is not None:
                        try:
                            sess.close()
                        except Exception:
                            pass
                last_req_exc = None
                break

            # Both API circuits timed out / failed -> try redirect fallback on a fresh circuit!
            if last_req_exc is not None:
                fb = self._redirect_fallback(None, repo, via_tor=last_via_tor, iso_key=f"update_fb_{salt}")
                if fb:
                    tor_service.record_subsystem_event(
                        "updates",
                        ok=True,
                        via_tor=fb["via_tor"],
                        isolation_key=f"update_fb_{salt}",
                        detail="Reached GitHub via redirect fallback on fresh Tor circuit.",
                        mode=("isolated" if fb["via_tor"] else "clearnet_override"),
                    )
                    Setting.set_val("update_check_latest_json", fb, "json")
                    Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
                    Setting.set_val("update_check_last_error", "", "str")
                    Setting.set_val(
                        "update_check_last_status",
                        "update_available" if is_newer_version(fb["tag_name"], current_ver) else "up_to_date",
                        "str",
                    )
                else:
                    raise last_req_exc
        except TorKillSwitchError as exc:
            tor_service.record_subsystem_event("updates", ok=False, via_tor=False, isolation_key="update_check", error=str(exc))
            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
            Setting.set_val("update_check_last_status", "unreachable", "str")
            Setting.set_val("update_check_last_error", f"Blocked by Tor Kill-Switch: {exc}", "str")
        except requests.Timeout:
            friendly = (
                "Timed out reaching GitHub over Tor on two circuits (this exit node may be slow or blocked by GitHub). "
                "Click Check Now to retry on a fresh circuit."
            )
            tor_service.record_subsystem_event("updates", ok=False, via_tor=False, isolation_key="update_check", error=friendly)
            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
            Setting.set_val("update_check_last_status", "unreachable", "str")
            Setting.set_val("update_check_last_error", friendly, "str")
        except requests.RequestException as exc:
            friendly = "Could not reach GitHub over Tor (network/proxy error on exit node). Click Check Now to retry."
            if is_tor_transport_error(exc):
                tor_service.record_subsystem_event("updates", ok=False, via_tor=False, isolation_key="update_check", error=friendly)
            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
            Setting.set_val("update_check_last_status", "unreachable", "str")
            Setting.set_val("update_check_last_error", friendly, "str")
        except Exception as exc:
            Setting.set_val("update_check_last_ts", _utcnow_iso(), "str")
            Setting.set_val("update_check_last_status", "unreachable", "str")
            Setting.set_val("update_check_last_error", str(exc)[:240], "str")
        finally:
            if not _already_locked:
                with self._lock:
                    self._checking = False
        return self.get_cached_status()

    def dismiss_version(self, version: str = "") -> dict:
        v = normalize_version_str(version)
        Setting.set_val("update_dismissed_version", v, "str")
        return self.get_cached_status()

    def _count_active_transfers(self) -> tuple[int, int]:
        from app.models.package import DownloadItem
        from app.models.transfer_profile import RemoteTransferJob

        dl_cnt = DownloadItem.query.filter(DownloadItem.status.in_(["downloading", "extracting"])).count()
        sftp_cnt = RemoteTransferJob.query.filter_by(status="transferring").count()
        return dl_cnt, sftp_cnt

    def _prune_old_backups(self, updates_dir: Path) -> None:
        backups = sorted(
            [p for p in updates_dir.iterdir() if p.is_dir() and p.name.startswith("backup_")],
            key=lambda p: p.name,
            reverse=True,
        )
        for old in backups[_MAX_BACKUPS_KEPT:]:
            shutil.rmtree(old, ignore_errors=True)

    def _verify_expected_sha256(
        self,
        sess: requests.Session,
        checksum_url: str,
        actual_sha: str,
        archive_hint: str,
    ) -> tuple[bool, str]:
        resp = self._safe_github_get(sess, checksum_url, timeout=(10.0, 15.0), stream=False)
        try:
            if resp.status_code != 200:
                return False, f"Checksum asset returned HTTP {resp.status_code}."
            raw = resp.content[:_MAX_CHECKSUM_BYTES].decode("utf-8", errors="ignore")
        finally:
            resp.close()

        expected = ""
        hint_l = archive_hint.lower()
        for line in raw.splitlines():
            m = _SHA256_LINE_RE.match(line.strip())
            if not m:
                continue
            digest = m.group(1).lower()
            fname = (m.group(2) or "").strip().lower()
            if not fname or fname == hint_l or hint_l in fname or fname.endswith(".tar.gz"):
                expected = digest
                break
        if not expected:
            return False, "Checksum file did not contain a valid SHA-256 entry."
        if expected != actual_sha.lower():
            return False, f"SHA-256 mismatch (expected {expected[:12]}…, got {actual_sha[:12]}…)."
        return True, expected

    def _safe_extract_tarball(self, archive_path: Path, dest_dir: Path) -> Path:
        dest_resolved = dest_dir.resolve()
        total_unpacked = 0
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise ValueError("Release archive is empty.")
            for m in members:
                if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                    raise ValueError(f"Refusing unsafe link/special entry in archive: {m.name}")
                if m.name.startswith("/") or "\\" in m.name or ".." in Path(m.name).parts:
                    raise ValueError(f"Refusing unsafe path in archive: {m.name}")
                total_unpacked += max(0, int(m.size or 0))
                if total_unpacked > _MAX_UNPACKED_BYTES:
                    raise ValueError("Release archive exceeds maximum allowed unpacked size.")
                target_path = (dest_resolved / m.name).resolve()
                if not str(target_path).startswith(str(dest_resolved) + os.sep) and target_path != dest_resolved:
                    raise ValueError(f"Archive path escapes extraction directory: {m.name}")
            tf.extractall(path=dest_resolved, members=members)

        # Strip single top-level GitHub tarball directory (e.g. TheyAreMe-TorDLManager-<sha>/)
        children = [c for c in dest_resolved.iterdir() if c.name != "__MACOSX"]
        root = children[0] if len(children) == 1 and children[0].is_dir() else dest_resolved
        if not (root / "app" / "config.py").is_file() or not (root / "wsgi.py").is_file():
            raise ValueError("Archive does not look like a valid TorLoader release (missing app/config.py or wsgi.py).")
        return root

    def _rollback(self, base_dir: Path, backup_dir: Path, replaced: list[str], added: list[str]) -> None:
        for rel in replaced:
            bak = backup_dir / rel
            dst = base_dir / rel
            if bak.is_file():
                try:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(bak, dst)
                except Exception as exc:
                    logger.error("Rollback failed restoring %s: %s", rel, exc)
        for rel in added:
            dst = base_dir / rel
            if dst.is_file():
                try:
                    dst.unlink()
                except Exception as exc:
                    logger.error("Rollback failed removing %s: %s", rel, exc)

    def _schedule_restart(self, mode: str) -> None:
        def _do_restart():
            time.sleep(0.9)
            try:
                if mode == "gunicorn":
                    os.kill(os.getppid(), signal.SIGHUP)
                elif mode == "systemd":
                    os._exit(0)
            except Exception as exc:
                logger.error("Graceful restart signal failed (%s): %s", mode, exc)

        if mode in ("gunicorn", "systemd"):
            threading.Thread(target=_do_restart, name="torloader-self-restart", daemon=True).start()

    def start_install(self, app, target_tag: str = "", force_interrupt: bool = False) -> tuple[bool, str, dict]:
        container_rt = _is_container_env()
        if container_rt:
            compose_cmd = f"{container_rt} compose -f docker/docker-compose.yml up -d --build"
            return (
                False,
                f"In-app self-update is disabled inside {container_rt.title()} containers. Rebuild with: {compose_cmd}",
                self.get_install_status(),
            )

        with self._lock:
            if self._installing:
                return False, "An update installation is already in progress.", self.get_install_status()

        raw_release = Setting.get_json("update_check_latest_json", default={})
        if not isinstance(raw_release, dict) or not raw_release.get("tag_name"):
            return False, "No release metadata cached yet. Click 'Check Now' first.", self.get_install_status()

        rel_tag = str(raw_release.get("tag_name")).strip()
        if target_tag and target_tag.strip() != rel_tag:
            return False, f"Requested tag '{target_tag}' does not match latest cached release '{rel_tag}'.", self.get_install_status()

        current_ver = str(app.config.get("APP_VERSION", "0.0.0"))
        target_ver = normalize_version_str(rel_tag)
        if not is_newer_version(rel_tag, current_ver):
            return False, f"Instance is already on v{current_ver} (latest is v{target_ver}).", self.get_install_status()

        base_dir = Path(app.config["BASE_DIR"]).resolve()
        if not os.access(base_dir, os.W_OK) or not os.access(base_dir / "app", os.W_OK):
            return (
                False,
                f"Application directory ({base_dir}) is not writable by the service user. Use the manual upgrade commands below.",
                self.get_install_status(),
            )

        dl_cnt, sftp_cnt = self._count_active_transfers()
        if (dl_cnt > 0 or sftp_cnt > 0) and not force_interrupt:
            return (
                False,
                f"{dl_cnt} active download(s) and {sftp_cnt} active transfer(s) are running. Wait for them to finish or confirm interrupting them.",
                self.get_install_status(),
            )

        tarball_url = _safe_github_url(
            raw_release.get("tarball_url", ""),
            f"https://api.github.com/repos/{self._get_repo_slug()}/tarball/{rel_tag}",
        )
        checksum_url = _safe_github_url(raw_release.get("checksum_url", ""))
        if not tarball_url:
            return False, "Release tarball URL is missing or disallowed.", self.get_install_status()

        instance_dir = Path(app.config["INSTANCE_DIR"]).resolve()
        with self._lock:
            self._installing = True
            self._install_state = {
                "active": True,
                "phase": "preflight",
                "progress_pct": 2,
                "message": f"Preparing update to {rel_tag}…",
                "error": "",
                "target_tag": rel_tag,
                "target_version": target_ver,
                "bytes_done": 0,
                "total_bytes": 0,
                "sha256": "",
                "checksum_verified": False,
                "deps_updated": False,
                "rolled_back": False,
                "restart_required": False,
                "restart_mode": "",
                "logs": [],
                "started_at": _utcnow_iso(),
                "finished_at": "",
            }
        self._set_install_progress(instance_dir, log_msg=f"Starting verified update to {rel_tag} over Tor.")

        def _worker():
            with app.app_context():
                try:
                    self._run_install_worker(base_dir, instance_dir, rel_tag, target_ver, tarball_url, checksum_url)
                finally:
                    with self._lock:
                        self._installing = False
                    db.session.remove()

        threading.Thread(target=_worker, name="torloader-self-update", daemon=True).start()
        return True, f"Started installing {rel_tag}.", self.get_install_status()

    def _run_install_worker(
        self,
        base_dir: Path,
        instance_dir: Path,
        rel_tag: str,
        target_ver: str,
        tarball_url: str,
        checksum_url: str,
    ) -> None:
        updates_dir = self._updates_dir(instance_dir)
        tmp_dir = Path(tempfile.mkdtemp(prefix="tl_update_", dir=str(updates_dir)))
        archive_path = tmp_dir / "release.tar.gz"
        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        backup_dir = updates_dir / f"backup_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        replaced: list[str] = []
        added: list[str] = []
        applied_started = False
        sess = None
        proxy_url = None

        try:
            # 1. Preflight disk check
            usage = shutil.disk_usage(base_dir)
            if usage.free < _MIN_FREE_DISK_BYTES:
                raise RuntimeError(f"Insufficient disk space ({usage.free // (1024 * 1024)} MB free; need at least 100 MB).")
            self._set_install_progress(
                instance_dir,
                phase="downloading",
                progress_pct=5,
                message=f"Connecting to GitHub over Tor to download {rel_tag}…",
                log_msg="Preflight checks passed. Opening Tor SOCKS5h session.",
            )

            # 2. Download archive over Tor with strict host allowlist
            current_ver = str(current_app.config.get("APP_VERSION", "0.0.0"))
            sess, transport = tor_service.build_http_session(
                isolation_key="update_install",
                extra_headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": f"TorLoader/{current_ver}",
                },
            )
            proxy_url = transport.get("proxy_url")
            resp = self._safe_github_get(sess, tarball_url, timeout=(15.0, 45.0), stream=True)
            try:
                if resp.status_code != 200:
                    raise RuntimeError(f"GitHub archive download failed (HTTP {resp.status_code}).")
                raw_len = resp.headers.get("Content-Length", "0")
                total_bytes = int(raw_len) if raw_len.isdigit() else 0
                if total_bytes > _MAX_ARCHIVE_BYTES:
                    raise RuntimeError("Release archive exceeds 100 MB limit.")
                self._set_install_progress(
                    instance_dir,
                    total_bytes=total_bytes,
                    message=f"Downloading {rel_tag} over Tor…",
                    log_msg=f"Downloading archive ({total_bytes} bytes advertised)." if total_bytes else "Downloading archive (chunked size).",
                )
                hasher = hashlib.sha256()
                bytes_done = 0
                last_update = 0.0
                with archive_path.open("wb") as fh:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        bytes_done += len(chunk)
                        if bytes_done > _MAX_ARCHIVE_BYTES:
                            raise RuntimeError("Release archive exceeded 100 MB limit during download.")
                        fh.write(chunk)
                        hasher.update(chunk)
                        now_m = time.monotonic()
                        if now_m - last_update >= 0.25:
                            pct = 5 + int((bytes_done / total_bytes) * 40) if total_bytes > 0 else min(42, 5 + (bytes_done // 131072))
                            self._set_install_progress(
                                instance_dir,
                                persist=False,
                                bytes_done=bytes_done,
                                progress_pct=min(45, pct),
                                message=f"Downloading {rel_tag} ({bytes_done // 1024} KB"
                                + (f" / {total_bytes // 1024} KB" if total_bytes else "")
                                + ")…",
                            )
                            last_update = now_m
                digest = hasher.hexdigest()
            finally:
                resp.close()

            self._set_install_progress(
                instance_dir,
                phase="verifying",
                progress_pct=48,
                bytes_done=bytes_done,
                sha256=digest,
                message="Verifying release archive integrity…",
                log_msg=f"Downloaded {bytes_done} bytes (SHA-256: {digest[:16]}…).",
            )

            # 3. Optional SHA-256 verification against published checksum asset
            checksum_verified = False
            if checksum_url:
                ok_cs, cs_info = self._verify_expected_sha256(sess, checksum_url, digest, f"{rel_tag}.tar.gz")
                if not ok_cs:
                    raise RuntimeError(cs_info)
                checksum_verified = True
                self._set_install_progress(
                    instance_dir,
                    checksum_verified=True,
                    progress_pct=54,
                    log_msg="Release SHA-256 checksum verified against GitHub asset.",
                )
            else:
                self._set_install_progress(
                    instance_dir,
                    progress_pct=54,
                    log_msg="No checksum asset published for this release; integrity checked via gzip/tar CRC.",
                )

            # 4. Safe extraction
            self._set_install_progress(
                instance_dir,
                phase="extracting",
                progress_pct=58,
                message="Extracting release archive safely…",
            )
            extracted_root = self._safe_extract_tarball(archive_path, extract_dir)

            # Confirm extracted version matches if readable
            cfg_txt = (extracted_root / "app" / "config.py").read_text(encoding="utf-8", errors="ignore")
            m_ver = _APP_VER_RE.search(cfg_txt)
            if m_ver and normalize_version_str(m_ver.group(1)) != target_ver:
                self._set_install_progress(
                    instance_dir,
                    log_msg=f"Note: release tag is {rel_tag} while app/config.py reports v{m_ver.group(1)}.",
                )

            # Collect files to install (excluding preserved paths)
            to_copy: list[tuple[str, Path]] = []
            for p in sorted(extracted_root.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(extracted_root).as_posix()
                if _is_preserved_rel_path(rel, (base_dir / rel).exists()):
                    continue
                to_copy.append((rel, p))
            if not to_copy:
                raise RuntimeError("No updatable files found in release archive.")

            # 5. Backup existing files
            self._set_install_progress(
                instance_dir,
                phase="backing_up",
                progress_pct=68,
                message=f"Backing up existing installation ({len(to_copy)} files)…",
                log_msg=f"Creating backup at {backup_dir.name}.",
            )
            backup_dir.mkdir(parents=True, exist_ok=True)
            for rel, _ in to_copy:
                existing = base_dir / rel
                if existing.is_file():
                    bak = backup_dir / rel
                    bak.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(existing, bak)

            old_req_hash = _file_sha256(base_dir / "requirements.txt")
            new_req_hash = _file_sha256(extracted_root / "requirements.txt")
            deps_changed = bool(new_req_hash and new_req_hash != old_req_hash)

            # 6. Apply files atomically per file
            self._set_install_progress(
                instance_dir,
                phase="applying",
                progress_pct=78,
                message=f"Applying {len(to_copy)} updated files…",
            )
            applied_started = True
            for rel, src_file in to_copy:
                dst = base_dir / rel
                existed = dst.is_file()
                dst.parent.mkdir(parents=True, exist_ok=True)
                tmp_dst = dst.with_name(dst.name + ".tl_new")
                shutil.copy2(src_file, tmp_dst)
                os.replace(tmp_dst, dst)
                if existed:
                    replaced.append(rel)
                else:
                    added.append(rel)

            (backup_dir / "backup_meta.json").write_text(
                json.dumps({"target_tag": rel_tag, "replaced": replaced, "added": added}, indent=2),
                encoding="utf-8",
            )
            self._prune_old_backups(updates_dir)

            # 7. Update Python dependencies if requirements.txt changed
            deps_updated = False
            if deps_changed:
                self._set_install_progress(
                    instance_dir,
                    phase="dependencies",
                    progress_pct=87,
                    message="Updating Python dependencies over Tor…",
                    log_msg="requirements.txt changed — running pip install.",
                )
                pip_env = dict(os.environ)
                if proxy_url:
                    pip_env["HTTP_PROXY"] = proxy_url
                    pip_env["HTTPS_PROXY"] = proxy_url
                    pip_env["ALL_PROXY"] = proxy_url
                    pip_env["NO_PROXY"] = "localhost,127.0.0.1"
                res = subprocess.run(
                    [sys.executable, "-m", "pip", "install", "--no-input", "-r", str(base_dir / "requirements.txt")],
                    env=pip_env,
                    capture_output=True,
                    text=True,
                    timeout=240,
                )
                if res.returncode != 0:
                    err_tail = ((res.stderr or res.stdout) or "").strip()[-400:]
                    raise RuntimeError(f"pip install failed (exit {res.returncode}): {err_tail}")
                deps_updated = True
                self._set_install_progress(instance_dir, deps_updated=True, log_msg="Python dependencies updated.")

            # 8. Quick syntax validation on core Python files
            self._set_install_progress(
                instance_dir,
                phase="validating",
                progress_pct=94,
                message="Validating updated Python files…",
            )
            for rel_check in ("wsgi.py", "app/__init__.py", "app/config.py", "app/services/update_service.py"):
                p_chk = base_dir / rel_check
                if p_chk.is_file():
                    py_compile.compile(str(p_chk), doraise=True)

            # Reset cached dismissed tag and update status cache to reflect pending/live version
            Setting.set_val("update_dismissed_version", "", "str")

            # 9. Restart gracefully when managed by Gunicorn/systemd
            mode = _detect_restart_mode()
            if mode in ("gunicorn", "systemd"):
                self._set_install_progress(
                    instance_dir,
                    active=False,
                    phase="restarting",
                    progress_pct=98,
                    restart_mode=mode,
                    restart_required=False,
                    message=f"Restarting TorLoader ({mode}) to activate {rel_tag}…",
                    log_msg=f"All checks passed. Triggering {mode} restart into {rel_tag}.",
                )
                self._schedule_restart(mode)
            else:
                self._set_install_progress(
                    instance_dir,
                    active=False,
                    phase="completed",
                    progress_pct=100,
                    restart_mode="manual",
                    restart_required=True,
                    finished_at=_utcnow_iso(),
                    message=f"Installed {rel_tag}. Restart TorLoader manually to activate the new version.",
                    log_msg=f"Installed {rel_tag} successfully (manual restart required in dev mode).",
                )
        except Exception as exc:
            err_msg = str(exc)[:500]
            rolled_back = False
            if applied_started:
                try:
                    self._rollback(base_dir, backup_dir, replaced, added)
                    rolled_back = True
                except Exception:
                    rolled_back = False
            self._set_install_progress(
                instance_dir,
                active=False,
                phase="failed",
                error=err_msg,
                rolled_back=rolled_back,
                finished_at=_utcnow_iso(),
                message=("Update failed — previous files restored." if rolled_back else "Update failed."),
                log_msg=f"ERROR: {err_msg}" + (" (rolled back cleanly)" if rolled_back else ""),
            )
            logger.error("TorLoader self-update failed: %s", err_msg)
        finally:
            if sess is not None:
                try:
                    sess.close()
                except Exception:
                    pass
            shutil.rmtree(tmp_dir, ignore_errors=True)


update_service = UpdateService()
