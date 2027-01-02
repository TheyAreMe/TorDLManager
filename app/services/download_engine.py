"""
TorLoader - Background Threaded Download Engine
Supports concurrent packages, chunked disk streaming (low RAM footprint on ARM/SBCs),
HTTP Range pause/resume, token-bucket bandwidth throttling, Strict Tor Kill-Switch
mid-stream enforcement, HTTP 429/503 automatic circuit rotation, checksum verification,
post-download archive extraction, and automatic retirement to the user's vault.
"""
import hashlib
import json
import logging
import re
import shutil
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from flask import Flask
import requests

from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError
from app.extensions import db
from app.models.package import DownloadItem, DownloadPackage
from app.models.setting import Setting
from app.models.user import User
from app.plugins.base import (
    CooldownRequiredError,
    InteractionRequiredError,
    detect_html_challenge_kind,
    detect_widget_provider,
    extract_image_captcha_challenge,
)
from app.services.archive_service import extract_archive, is_extractable_archive
from app.services.challenge_service import PendingChallenge, challenge_store
from app.services.plugin_manager import plugin_manager
from app.services.storage_service import (
    check_quota_available,
    get_temp_root,
    get_user_vault_root,
    resolve_safe_user_path,
    sanitize_filename,
)
from app.services.tor_service import TorKillSwitchError, is_tor_transport_error, tor_service

logger = logging.getLogger("torloader.engine")
CHUNK_SIZE = 32 * 1024  # 32 KB streaming chunks for immediate live progress on throttled free-tier hosters


def _utcnow():
    return datetime.now(timezone.utc)


class _TokenBucketLimiter:
    """Thread-safe global bandwidth throttle across all active download streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: float = 0.0
        self._last_ts: float = time.monotonic()

    def consume(self, byte_count: int, limit_kbps: int) -> None:
        if limit_kbps <= 0 or byte_count <= 0:
            return
        rate_bps = limit_kbps * 1024.0
        sleep_time = 0.0
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_ts)
            self._last_ts = now
            self._tokens = min(rate_bps, self._tokens + elapsed * rate_bps)
            self._tokens -= byte_count
            if self._tokens < 0:
                sleep_time = (-self._tokens) / rate_bps
                self._tokens = 0.0
        if sleep_time > 0:
            time.sleep(min(sleep_time, 1.0))


class _UserPauseSignal(Exception):
    pass


class _UserCancelSignal(Exception):
    pass


class _UserRestartSignal(Exception):
    pass


TOR_AUTO_RESUME_PREFIXES = (
    "Paused by Strict Tor Kill-Switch",
    "Tor connection interrupted",
)

_BINARY_EXT_RE = re.compile(
    r"\.(?:zip|7z|rar|tar|gz|xz|bz2|tgz|zst|001|002|r00|iso|img|dmg|pkg|exe|msi|deb|rpm|apk|appimage|bin|"
    r"mp4|mkv|webm|avi|mov|mp3|flac|ogg|opus|wav|m4a|pdf|epub|cbz|cbr|csv|parquet|torrent)(?:\?|$)",
    re.IGNORECASE,
)


def _extract_single_hop_download_url(html_text: str, page_url: str) -> str:
    """
    Attempts a safe 1-hop extraction of a direct binary download URL from an HTML
    interstitial / redirect page (<meta http-equiv="refresh">, <a download>, or
    explicit direct binary download link). Returns "" if none is clearly present.
    """
    if not html_text:
        return ""
    soup = BeautifulSoup(html_text, "html.parser")
    norm_self = (page_url or "").split("#", 1)[0].rstrip("/")

    # 1. <meta http-equiv="refresh" content="0;url=...">
    for meta in soup.find_all("meta", attrs={"http-equiv": True, "content": True}):
        if str(meta.get("http-equiv", "")).strip().lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", str(meta.get("content", "")), re.IGNORECASE)
            if m:
                cand = urljoin(page_url, m.group(1).strip())
                if urlparse(cand).scheme in ("http", "https") and cand.split("#", 1)[0].rstrip("/") != norm_self:
                    return cand

    # 2. <a download href="...">
    for a in soup.find_all("a", href=True):
        if a.has_attr("download"):
            cand = urljoin(page_url, str(a["href"]).strip())
            if urlparse(cand).scheme in ("http", "https") and cand.split("#", 1)[0].rstrip("/") != norm_self:
                return cand

    # 3. Direct download button or link pointing to a binary file extension
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            continue
        cand = urljoin(page_url, href)
        if urlparse(cand).scheme not in ("http", "https") or cand.split("#", 1)[0].rstrip("/") == norm_self:
            continue
        if _BINARY_EXT_RE.search(urlparse(cand).path or ""):
            return cand

    return ""


def _is_generic_filename(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or "." not in low:
        return True
    if low in ("download.bin", "pending_file", "download", "index.html", "index.htm"):
        return True
    if low.endswith((".php", ".aspx", ".asp", ".jsp", ".cgi", ".do", ".html", ".htm")):
        return True
    return False


def _is_network_interruption(exc: Exception) -> bool:
    if isinstance(exc, (requests.exceptions.RequestException, ConnectionError, TimeoutError)):
        return True
    txt = str(exc).lower()
    return any(
        m in txt
        for m in (
            "connection reset",
            "connection aborted",
            "broken pipe",
            "timed out",
            "timeout",
            "socks",
            "ssleoferror",
            "unexpected_eof",
            "incompleteread",
            "chunkedencodingerror",
            "remotedisconnected",
            "interrupted prematurely",
        )
    )


def _verify_checksum(file_path: Path, expected: str) -> tuple[bool, str]:
    if not expected or not expected.strip():
        return True, ""
    raw = expected.strip().lower()
    algo = "sha256"
    target_hex = raw
    if ":" in raw:
        algo, target_hex = raw.split(":", 1)
        algo = algo.strip()
        target_hex = target_hex.strip()
    elif len(raw) == 32:
        algo = "md5"

    if algo not in ("sha256", "md5", "sha1", "sha512"):
        return False, f"Unsupported checksum algorithm: {algo}"

    h = hashlib.new(algo)
    with open(file_path, "rb") as f:
        while chunk := f.read(256 * 1024):
            h.update(chunk)
    actual_hex = h.hexdigest().lower()
    if actual_hex != target_hex:
        return False, f"Checksum mismatch ({algo}): expected {target_hex[:12]}..., got {actual_hex[:12]}..."
    return True, ""


def _unique_destination_path(dest_dir: Path, filename: str) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    clean_name = sanitize_filename(filename)
    candidate = dest_dir / clean_name
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        alt = dest_dir / f"{stem}_{counter}{suffix}"
        if not alt.exists():
            return alt
        counter += 1


class DownloadEngine:
    def __init__(self) -> None:
        self._app: Flask | None = None
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._coordinator_thread: threading.Thread | None = None
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="tl-dl")
        self._lock = threading.RLock()
        self._active_futures: dict[int, Future] = {}
        self._item_signals: dict[int, str] = {}  # item_id -> 'pause' | 'cancel'
        self._limiter = _TokenBucketLimiter()

    def start(self, app: Flask) -> None:
        with self._lock:
            self._app = app
            if self._coordinator_thread and self._coordinator_thread.is_alive():
                return
            self._stop_event.clear()
            self._coordinator_thread = threading.Thread(
                target=self._coordinator_loop,
                name="tl-dl-coordinator",
                daemon=True,
            )
            self._coordinator_thread.start()

    def wake(self) -> None:
        self._wake_event.set()

    def signal_item(self, item_id: int, action: str) -> None:
        with self._lock:
            if item_id in self._active_futures:
                self._item_signals[item_id] = action
            else:
                self._item_signals.pop(item_id, None)
        self.wake()

    def signal_package(self, package_id: int, action: str, item_ids: list[int]) -> None:
        with self._lock:
            for iid in item_ids:
                if iid in self._active_futures:
                    self._item_signals[iid] = action
                else:
                    self._item_signals.pop(iid, None)
        self.wake()

    def is_item_active(self, item_id: int) -> bool:
        with self._lock:
            fut = self._active_futures.get(item_id)
            return bool(fut is not None and not fut.done())

    def clear_signals(self, item_ids: list[int]) -> None:
        with self._lock:
            for iid in item_ids:
                self._item_signals.pop(iid, None)

    def _pop_signal(self, item_id: int) -> str | None:
        with self._lock:
            return self._item_signals.get(item_id)

    def _clear_signal(self, item_id: int) -> None:
        with self._lock:
            self._item_signals.pop(item_id, None)

    def _coordinator_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=2.0)
            self._wake_event.clear()
            if self._app is None:
                continue
            try:
                with self._app.app_context():
                    self._dispatch_queued_items()
            except Exception as exc:
                logger.warning("Coordinator dispatch error: %s", exc)
            finally:
                if self._app is not None:
                    with self._app.app_context():
                        db.session.remove()

    def _dispatch_queued_items(self) -> None:
        with self._lock:
            finished_ids = [iid for iid, fut in self._active_futures.items() if fut.done()]
            for iid in finished_ids:
                self._active_futures.pop(iid, None)
            active_count = len(self._active_futures)
            active_ids = set(self._active_futures.keys())

        max_conc = max(1, min(8, Setting.get_int("max_concurrent_downloads", 3)))
        slots = max_conc - active_count
        if slots <= 0:
            return

        # Automatically wake any items whose hoster free-tier cooldown timer has expired
        now_utc = _utcnow()
        due_cooldown_items = DownloadItem.query.filter(
            DownloadItem.status == "waiting_cooldown",
            DownloadItem.retry_after.isnot(None),
            DownloadItem.retry_after <= now_utc,
        ).all()
        if due_cooldown_items:
            touched_pkgs = set()
            for ci in due_cooldown_items:
                ci.status = "queued"
                ci.retry_after = None
                ci.error_message = ""
                touched_pkgs.add(ci.package_id)
            for pid in touched_pkgs:
                p_obj = db.session.get(DownloadPackage, pid)
                if p_obj and p_obj.status == "waiting_cooldown":
                    p_obj.status = "queued"
                    p_obj.retry_after = None
                    p_obj.error_message = ""
            db.session.commit()

        # Pre-check Tor transport before dispatching queued items so we pause cleanly if RED
        try:
            tor_service.ensure_download_transport(isolation_key="scheduler")
        except TorKillSwitchError as exc:
            queued_pkgs = DownloadPackage.query.filter_by(status="queued").all()
            if queued_pkgs:
                for p in queued_pkgs:
                    p.error_message = str(exc)
                db.session.commit()
            return

        # Tor is GREEN — automatically resume items that were paused by a Tor interruption
        # (preserving their .part files so HTTP Range resumes seamlessly from the saved byte offset!)
        tor_paused_items = DownloadItem.query.filter_by(status="paused").all()
        auto_resumed_pkgs: set[int] = set()
        for pi in tor_paused_items:
            err = (pi.error_message or "").strip()
            if any(err.startswith(pref) for pref in TOR_AUTO_RESUME_PREFIXES):
                pi.status = "queued"
                pi.retries = 0
                pi.error_message = ""
                auto_resumed_pkgs.add(pi.package_id)
        if auto_resumed_pkgs:
            for pid in auto_resumed_pkgs:
                p_obj = db.session.get(DownloadPackage, pid)
                if p_obj and p_obj.status == "paused":
                    p_obj.status = "queued"
                    p_obj.error_message = ""
            db.session.commit()

        candidates = (
            db.session.query(DownloadItem)
            .join(DownloadPackage, DownloadItem.package_id == DownloadPackage.id)
            .filter(
                DownloadItem.status == "queued",
                DownloadPackage.status.in_(["queued", "downloading"]),
            )
            .order_by(DownloadPackage.priority.desc(), DownloadItem.id.asc())
            .limit(slots + 4)
            .all()
        )

        dispatched = 0
        for item in candidates:
            if dispatched >= slots:
                break
            if item.id in active_ids:
                continue
            self._clear_signal(item.id)
            item.status = "downloading"
            item.error_message = ""
            item.package.status = "downloading"
            item.package.error_message = ""
            db.session.commit()

            with self._lock:
                fut = self._executor.submit(self._worker_run_item, self._app, item.id)
                self._active_futures[item.id] = fut
            dispatched += 1

    def execute_item_sync(self, app: Flask, item_id: int) -> None:
        """Deterministic synchronous entry point (used by tests and worker threads)."""
        self._worker_run_item(app, item_id)

    def _worker_run_item(self, app: Flask, item_id: int) -> None:
        with app.app_context():
            try:
                self._process_item(item_id)
            except (ObjectDeletedError, StaleDataError):
                db.session.rollback()
                try:
                    (get_temp_root() / f"tl_item_{item_id}.part").unlink(missing_ok=True)
                except OSError:
                    pass
            except Exception as exc:
                logger.exception("Unhandled error in worker for item %s: %s", item_id, exc)
                db.session.rollback()
                item = db.session.get(DownloadItem, item_id)
                if item:
                    item.status = "error"
                    item.speed_bps = 0
                    item.error_message = str(exc)[:400]
                    db.session.commit()
                    self._refresh_package_status(item.package_id)
            finally:
                self._clear_signal(item_id)
                db.session.remove()
                self.wake()

    def _process_item(self, item_id: int) -> None:
        item = db.session.get(DownloadItem, item_id)
        if item is None or item.status in ("completed", "cancelled"):
            return
        pkg = db.session.get(DownloadPackage, item.package_id)
        user = db.session.get(User, item.user_id)
        if pkg is None or user is None:
            return

        # Quota guard
        quota_ok, quota_err = check_quota_available(user, additional_bytes=max(0, (item.total_bytes or 0) - (item.downloaded_bytes or 0)))
        if not quota_ok:
            item.status = "error"
            item.error_message = quota_err
            db.session.commit()
            self._refresh_package_status(pkg.id)
            return

        max_attempts = max(1, item.max_retries or 4)
        attempt = 0

        while attempt < max_attempts:
            attempt += 1
            try:
                self._attempt_single_download(item, pkg, user, attempt=attempt)
                return
            except _UserPauseSignal:
                item.status = "paused"
                item.speed_bps = 0
                item.eta_seconds = None
                db.session.commit()
                self._refresh_package_status(pkg.id)
                return
            except _UserCancelSignal:
                try:
                    (get_temp_root() / f"tl_item_{item_id}.part").unlink(missing_ok=True)
                except OSError:
                    pass
                self._cleanup_part_file(item)
                item.status = "cancelled"
                item.speed_bps = 0
                item.downloaded_bytes = 0
                db.session.commit()
                self._refresh_package_status(pkg.id)
                return
            except _UserRestartSignal:
                try:
                    (get_temp_root() / f"tl_item_{item_id}.part").unlink(missing_ok=True)
                except OSError:
                    pass
                self._cleanup_part_file(item)
                item.status = "queued"
                item.speed_bps = 0
                item.eta_seconds = None
                item.downloaded_bytes = 0
                item.resolved_url = ""
                try:
                    _prev_hdrs = json.loads(item.extra_headers_json or "{}")
                    _kept_hdrs = (
                        {k: v for k, v in _prev_hdrs.items() if str(k).startswith("X-TL-Media-")}
                        if isinstance(_prev_hdrs, dict)
                        else {}
                    )
                    item.extra_headers_json = json.dumps(_kept_hdrs) if _kept_hdrs else "{}"
                except Exception:
                    item.extra_headers_json = "{}"
                item.retries = 0
                item.retry_after = None
                item.error_message = ""
                db.session.commit()
                self._refresh_package_status(pkg.id)
                self.wake()
                return
            except TorKillSwitchError as exc:
                # Immediately pause (preserving .part for HTTP Range resume) when Tor drops!
                item.status = "paused"
                item.speed_bps = 0
                item.eta_seconds = None
                item.error_message = f"Paused by Strict Tor Kill-Switch: {exc}"
                pkg.status = "paused"
                pkg.error_message = item.error_message
                db.session.commit()
                return
            except InteractionRequiredError as exc:
                wait_state = "waiting_password" if exc.kind == "password" else "waiting_captcha"
                item.status = wait_state
                item.speed_bps = 0
                item.eta_seconds = None
                item.retry_after = None
                item.error_message = exc.message[:400]
                if wait_state == "waiting_captcha":
                    cp = exc.challenge_payload or {}
                    ch_type = cp.get("challenge_type") or ("youtube_auth" if item.plugin_id == "ytdlp_media" else "widget")
                    challenge_store.register(
                        PendingChallenge(
                            package_id=pkg.id,
                            item_id=item.id,
                            user_id=user.id,
                            challenge_type=ch_type,
                            provider_label=cp.get("provider_label") or ("YouTube Bot Verification" if ch_type == "youtube_auth" else "Human Verification"),
                            prompt_text=cp.get("prompt_text") or exc.message,
                            source_url=cp.get("source_url") or item.url,
                            image_data_uri=cp.get("image_data_uri") or "",
                            form_action_url=cp.get("form_action_url") or "",
                            form_method=cp.get("form_method") or "POST",
                            form_fields=cp.get("form_fields") or {},
                            answer_field_name=cp.get("answer_field_name") or "code",
                            cookies_dict=cp.get("cookies_dict") or {},
                            isolation_key=cp.get("isolation_key") or f"u{user.id}_pkg{pkg.id}",
                            download_link_selector=cp.get("download_link_selector") or "",
                            download_link_regex=cp.get("download_link_regex") or "",
                        )
                    )
                db.session.commit()
                self._refresh_package_status(pkg.id)
                return
            except CooldownRequiredError as exc:
                resume_at = _utcnow() + timedelta(seconds=exc.wait_seconds)
                item.status = "waiting_cooldown"
                item.speed_bps = 0
                item.eta_seconds = exc.wait_seconds
                item.retry_after = resume_at
                item.error_message = exc.message[:400]
                pkg.retry_after = resume_at
                db.session.commit()
                self._refresh_package_status(pkg.id)
                return
            except Exception as exc:
                item.retries = attempt
                err_text = str(exc)
                if is_tor_transport_error(exc):
                    tor_service.record_subsystem_event(
                        "downloader",
                        ok=False,
                        via_tor=False,
                        isolation_key=f"u{user.id}_pkg{pkg.id}",
                        error=err_text,
                    )
                is_net_drop = _is_network_interruption(exc)
                needs_fresh_circuit = is_net_drop or any(
                    marker in err_text
                    for marker in (
                        "429",
                        "503",
                        "403",
                        "SSLEOFError",
                        "UNEXPECTED_EOF",
                        "Sign in to confirm",
                        "Connection reset",
                    )
                )
                if needs_fresh_circuit and Setting.get_bool("tor_auto_rotate_on_ratelimit", True) and attempt < max_attempts:
                    try:
                        tor_service.rotate_circuit_newnym()
                    except Exception:
                        pass
                if attempt >= max_attempts:
                    lower_err = err_text.lower()
                    if any(m in lower_err for m in ("sign in to confirm", "captcha", "verify you are human", "turnstile")):
                        item.status = "waiting_captcha"
                        item.error_message = err_text[:400]
                    elif "password required" in lower_err or "http 401" in lower_err:
                        item.status = "waiting_password"
                        item.error_message = err_text[:400]
                    elif is_net_drop:
                        # Preserve .part file on Tor/network drop and pause for automatic resume
                        # once Tor connectivity recovers!
                        item.status = "paused"
                        item.error_message = (
                            f"Tor connection interrupted ({err_text[:200]}) — "
                            "partial file preserved for automatic resume when Tor recovers."
                        )
                    else:
                        item.status = "error"
                        item.error_message = err_text[:400]
                    item.speed_bps = 0
                    item.eta_seconds = None
                    db.session.commit()
                    self._refresh_package_status(pkg.id)
                    return
                db.session.commit()
                retry_note = f"Retrying ({attempt + 1}/{max_attempts}) over Tor — {err_text[:180]}"
                item.error_message = retry_note
                pkg.error_message = retry_note
                db.session.commit()
                time.sleep(min(2 * attempt, 5))

    def _attempt_single_download(self, item: DownloadItem, pkg: DownloadPackage, user: User, attempt: int = 1) -> None:
        try:
            _hdrs_peek = json.loads(item.extra_headers_json or "{}")
        except json.JSONDecodeError:
            _hdrs_peek = {}
        popup_iso = _hdrs_peek.get("X-TL-Popup-Isolation-Key")
        if popup_iso and attempt <= 1:
            isolation_key = str(popup_iso)
        elif _hdrs_peek.get("X-TL-Use-Default-Tor-Circuit") and attempt <= 1:
            isolation_key = "__unauthenticated__"
        else:
            isolation_key = f"u{user.id}_pkg{pkg.id}" if attempt <= 1 else f"u{user.id}_pkg{pkg.id}_a{attempt}"
        sess, transport = tor_service.build_http_session(isolation_key=isolation_key)
        tor_service.record_subsystem_event(
            "downloader",
            ok=True,
            via_tor=bool(transport.get("via_tor", True)),
            exit_ip=str(transport.get("exit_ip") or ""),
            isolation_key=isolation_key,
            detail="Download stream routed via Tor SOCKS5h." if transport.get("via_tor", True) else "Clearnet Override active.",
            mode=("isolated" if transport.get("via_tor", True) else "clearnet_override"),
        )

        item.transport_via_tor = bool(transport["via_tor"])
        item.transport_label = transport["transport_label"]
        item.exit_ip_used = transport.get("exit_ip", "") or ""
        item.status = "downloading"
        if attempt <= 1:
            item.error_message = ""
            pkg.error_message = ""
        pkg.transport_via_tor = item.transport_via_tor
        pkg.transport_label = item.transport_label
        pkg.status = "downloading"
        db.session.commit()

        media_preset = str(_hdrs_peek.get("X-TL-Media-Preset") or "").strip()
        plugin = plugin_manager.get_plugin(item.plugin_id)
        ctx = plugin_manager.build_context(
            user_id=user.id,
            plugin_id=plugin.plugin_id,
            extra={
                "package_name": pkg.name,
                "link_password": pkg.get_password(),
                "url": item.url,
                "filename": item.filename,
                "isolation_key": isolation_key,
                "media_format_preset": media_preset,
                "known_total_bytes": int(item.total_bytes or 0),
            },
        )

        use_subfolders = bool(user.create_subfolders)
        effective_subfolder = pkg.target_subfolder if use_subfolders else ""
        dest_dir = [resolve_safe_user_path(user, effective_subfolder)]
        dest_dir[0].mkdir(parents=True, exist_ok=True)
        last_db_flush = [time.monotonic()]

        def _on_metadata(real_title: str, real_filename: str, expected_total_bytes: int | None) -> Path:
            from app.services.storage_service import sanitize_subfolder
            changed = False
            if real_filename:
                clean_fn = sanitize_filename(real_filename)
                if item.filename.startswith("media_") or item.filename in ("pending_file", "download.bin"):
                    item.filename = clean_fn
                    changed = True
            if real_title and (pkg.name in ("Media Stream", "Downloads", "Default Package") or pkg.name.startswith("media_")):
                pkg.name = real_title[:180]
                if use_subfolders:
                    pkg.target_subfolder = sanitize_subfolder(pkg.name)
                    new_dir = resolve_safe_user_path(user, pkg.target_subfolder)
                    new_dir.mkdir(parents=True, exist_ok=True)
                    dest_dir[0] = new_dir
                else:
                    pkg.target_subfolder = ""
                changed = True
            if expected_total_bytes and expected_total_bytes > 0:
                item.total_bytes = int(expected_total_bytes)
                changed = True
            if changed:
                db.session.commit()
            return dest_dir[0]

        ctx["on_metadata"] = _on_metadata

        def _check_interrupted() -> bool:
            sig = self._pop_signal(item.id)
            return sig in ("pause", "cancel", "restart")

        def _progress_cb(dl_bytes: int, tot_bytes: int, spd_bps: int) -> None:
            now = time.monotonic()
            if now - last_db_flush[0] >= 0.5 or (tot_bytes > 0 and dl_bytes >= tot_bytes):
                item.downloaded_bytes = max(0, int(dl_bytes))
                if tot_bytes > 0:
                    item.total_bytes = max(int(tot_bytes), item.downloaded_bytes)
                item.speed_bps = max(0, int(spd_bps))
                if item.speed_bps > 0 and item.total_bytes > item.downloaded_bytes:
                    item.eta_seconds = int((item.total_bytes - item.downloaded_bytes) / item.speed_bps)
                else:
                    item.eta_seconds = None
                db.session.commit()
                last_db_flush[0] = now

        try:
            # 1. Check if plugin uses a specialized download engine (e.g. yt-dlp, gallery-dl)
            custom_path = plugin.custom_download(
                item_ctx=ctx,
                transport=transport,
                dest_dir=dest_dir[0],
                progress_cb=_progress_cb,
                cancel_check_cb=_check_interrupted,
            )
            if custom_path is not None:
                sig = self._pop_signal(item.id)
                if sig == "pause":
                    raise _UserPauseSignal()
                if sig == "cancel":
                    raise _UserCancelSignal()
                if sig == "restart":
                    raise _UserRestartSignal()
                final_path = custom_path
            else:
                # 2. Standard HTTP/HTTPS/SOCKS5h Range-resumable chunked streaming
                final_path = self._stream_http_item(item, pkg, user, plugin, sess, ctx, dest_dir[0], last_db_flush)
        finally:
            sess.close()

        # Verify checksum if configured
        if item.checksum_expected:
            ok_hash, hash_err = _verify_checksum(final_path, item.checksum_expected)
            if not ok_hash:
                try:
                    final_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise ValueError(hash_err)

        vault_root = get_user_vault_root(user)
        item.filename = final_path.name
        item.final_rel_path = final_path.relative_to(vault_root).as_posix()
        final_size = final_path.stat().st_size
        item.downloaded_bytes = final_size
        item.total_bytes = final_size
        item.speed_bps = 0
        item.eta_seconds = 0

        # Post-download archive extraction if enabled
        if pkg.auto_extract and is_extractable_archive(final_path.name):
            item.status = "extracting"
            pkg.status = "extracting"
            db.session.commit()
            passwords = []
            if pkg.get_password():
                passwords.append(pkg.get_password())
            passwords.extend(user.get_archive_passwords())
            ext_res = extract_archive(final_path, dest_dir=None, passwords=passwords)
            if not ext_res.get("ok"):
                # Keep downloaded archive intact in vault, attach non-fatal note
                item.error_message = f"Downloaded OK; auto-extract note: {ext_res.get('error')}"

        item.status = "completed"
        item.completed_at = _utcnow()
        db.session.commit()
        just_completed_pkg = self._refresh_package_status(pkg.id)
        try:
            from app.services.transfer_rules_service import (
                trigger_transfer_rules_for_completed_item,
                trigger_transfer_rules_for_completed_package,
            )

            # Create package-scope jobs before item-scope rules evaluate deferred deletion
            if just_completed_pkg:
                trigger_transfer_rules_for_completed_package(user, pkg)
            trigger_transfer_rules_for_completed_item(user, item, pkg)
        except Exception as exc:
            logger.warning("Transfer automation rule hook failed for item %s: %s", item.id, exc)

    def _stream_http_item(
        self,
        item: DownloadItem,
        pkg: DownloadPackage,
        user: User,
        plugin,
        sess,
        ctx: dict,
        dest_dir: Path,
        last_db_flush: list[float],
    ) -> Path:
        from app.plugins.base import filename_from_url, parse_content_disposition_filename

        try:
            saved_headers = json.loads(item.extra_headers_json or "{}")
        except json.JSONDecodeError:
            saved_headers = {}

        captcha_unlocked = bool(saved_headers.get("X-TL-Captcha-Unlocked"))
        if captcha_unlocked and item.resolved_url:
            stream_url = item.resolved_url
            plugin_headers = {}
        else:
            stream_url, plugin_headers, updated_fname = plugin.resolve_stream(item.url, sess, ctx)
            if updated_fname:
                item.filename = sanitize_filename(updated_fname)
            # For direct_http, prefer the post-redirect URL discovered by LinkGrabber if present
            if plugin.plugin_id == "direct_http" and item.resolved_url and item.resolved_url != stream_url:
                stream_url = item.resolved_url
                if "Referer" not in saved_headers and "Referer" not in (plugin_headers or {}):
                    saved_headers["Referer"] = item.url

        # Strip internal TorLoader metadata headers (X-TL-*) before sending to remote server
        outbound_saved = {k: v for k, v in saved_headers.items() if not str(k).lower().startswith("x-tl-")}
        headers = {**outbound_saved, **(plugin_headers or {})}
        verify_tls = bool((ctx.get("plugin_config") or {}).get("verify_tls", True))

        part_path = Path(item.temp_path) if item.temp_path else (get_temp_root() / f"tl_item_{item.id}.part")
        part_path.parent.mkdir(parents=True, exist_ok=True)
        item.temp_path = str(part_path)
        db.session.commit()

        existing_bytes = part_path.stat().st_size if part_path.exists() else 0
        requested_range = False
        if existing_bytes > 0:
            headers["Range"] = f"bytes={existing_bytes}-"
            requested_range = True
            if item.remote_etag and not item.remote_etag.startswith("W/"):
                headers["If-Range"] = item.remote_etag

        def _open_stream(target_u: str, req_headers: dict, tls_verify: bool):
            try:
                return sess.get(
                    target_u,
                    headers=req_headers,
                    stream=True,
                    allow_redirects=True,
                    timeout=(15, 25),
                    verify=tls_verify,
                )
            except requests.exceptions.SSLError:
                # XFileSharingPro / OCH storage nodes (e.g. s42.host.click:183/d/...) frequently use
                # self-signed or mismatched certs on storage subdomains; allow TLS fallback on unlocked/storage URLs
                parsed_u = urlparse(target_u)
                is_storage_node = captcha_unlocked or (parsed_u.port not in (None, 80, 443)) or ("/d/" in (parsed_u.path or ""))
                if tls_verify and is_storage_node:
                    return sess.get(
                        target_u,
                        headers=req_headers,
                        stream=True,
                        allow_redirects=True,
                        timeout=(15, 25),
                        verify=False,
                    )
                raise
            except (requests.exceptions.ConnectTimeout, requests.exceptions.ProxyError, requests.exceptions.ConnectionError):
                # Many Tor exit relays block non-standard XFS ports (:182 / :183) in their ExitPolicy,
                # while the storage server's reverse proxy also serves the exact same /d/ path on standard :443!
                parsed_u = urlparse(target_u)
                if parsed_u.scheme == "https" and parsed_u.port and parsed_u.port not in (80, 443):
                    alt_netloc = parsed_u.hostname or ""
                    if alt_netloc:
                        alt_url = parsed_u._replace(netloc=alt_netloc).geturl()
                        try:
                            return sess.get(
                                alt_url,
                                headers=req_headers,
                                stream=True,
                                allow_redirects=True,
                                timeout=(15, 25),
                                verify=False if captcha_unlocked else tls_verify,
                            )
                        except Exception:
                            pass
                raise

        resp = _open_stream(stream_url, headers, verify_tls)
        try:
            if resp.status_code == 416 and existing_bytes > 0:
                # Range already satisfied or server rejected Range -> check if already complete, else restart cleanly
                cr_416 = resp.headers.get("Content-Range", "")
                if "/" in cr_416 and cr_416.split("/")[-1].strip().isdigit():
                    exact_total = int(cr_416.split("/")[-1].strip())
                    if existing_bytes == exact_total and exact_total > 0:
                        item.total_bytes = exact_total
                        item.downloaded_bytes = exact_total
                        resp.close()
                        final_dest = _unique_destination_path(dest_dir, item.filename)
                        shutil.move(str(part_path), str(final_dest))
                        item.temp_path = ""
                        return final_dest
                resp.close()
                headers.pop("Range", None)
                headers.pop("If-Range", None)
                requested_range = False
                existing_bytes = 0
                resp = _open_stream(stream_url, headers, verify_tls)

            if resp.status_code == 401:
                raise InteractionRequiredError("password", "Remote server requires a password (HTTP 401).")
            if resp.status_code >= 400:
                raise RuntimeError(f"Remote server returned HTTP {resp.status_code}")

            cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
            if cd_name:
                item.filename = sanitize_filename(cd_name)
            elif _is_generic_filename(item.filename):
                redir_fname = filename_from_url(resp.url or stream_url, fallback="")
                if redir_fname and not _is_generic_filename(redir_fname):
                    item.filename = sanitize_filename(redir_fname)

            ctype_lower = (resp.headers.get("Content-Type") or "").lower()
            expecting_html = item.filename.lower().endswith((".html", ".htm"))
            chunk_iter = resp.iter_content(chunk_size=CHUNK_SIZE)
            prefetched_chunks: list[bytes] = []

            if ("text/html" in ctype_lower or "application/xhtml" in ctype_lower) and not cd_name and not expecting_html:
                preview_parts: list[bytes] = []
                preview_len = 0
                for ch_bytes in chunk_iter:
                    if not ch_bytes:
                        continue
                    preview_parts.append(ch_bytes)
                    preview_len += len(ch_bytes)
                    if preview_len >= 192 * 1024:
                        break
                html_preview = b"".join(preview_parts).decode("utf-8", errors="ignore") if preview_parts else ""
                final_page_url = resp.url or stream_url
                if html_preview:
                    img_ch = extract_image_captcha_challenge(html_preview, final_page_url, session=sess)
                    if img_ch:
                        img_ch["isolation_key"] = ctx.get("isolation_key", "")
                        raise InteractionRequiredError("captcha", img_ch["prompt_text"], challenge_payload=img_ch)
                    ch_kind, ch_msg = detect_html_challenge_kind(html_preview, final_page_url)
                    if ch_kind in ("password", "captcha"):
                        w_sub, w_label = detect_widget_provider(html_preview)
                        cp = (
                            {
                                "challenge_type": "widget",
                                "provider_label": w_label or "Anti-Bot Verification",
                                "prompt_text": ch_msg,
                                "source_url": final_page_url,
                            }
                            if ch_kind == "captcha"
                            else None
                        )
                        raise InteractionRequiredError(ch_kind, ch_msg, challenge_payload=cp)

                    # Safe 1-hop unwrapper for HTML interstitial/download-button pages
                    unwrapped_url = _extract_single_hop_download_url(html_preview, final_page_url)
                    if unwrapped_url:
                        resp.close()
                        hop_headers = {k: v for k, v in headers.items() if k.lower() not in ("range", "if-range")}
                        hop_headers["Referer"] = final_page_url
                        if existing_bytes > 0:
                            hop_headers["Range"] = f"bytes={existing_bytes}-"
                            requested_range = True
                        resp = sess.get(unwrapped_url, headers=hop_headers, stream=True, allow_redirects=True, timeout=30)
                        if resp.status_code == 401:
                            raise InteractionRequiredError("password", "Remote server requires a password (HTTP 401).")
                        if resp.status_code >= 400:
                            raise RuntimeError(f"Remote server returned HTTP {resp.status_code}")
                        cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                        if cd_name:
                            item.filename = sanitize_filename(cd_name)
                        elif _is_generic_filename(item.filename):
                            redir_fname = filename_from_url(resp.url or unwrapped_url, fallback="")
                            if redir_fname and not _is_generic_filename(redir_fname):
                                item.filename = sanitize_filename(redir_fname)
                        ctype_lower = (resp.headers.get("Content-Type") or "").lower()
                        chunk_iter = resp.iter_content(chunk_size=CHUNK_SIZE)
                        prefetched_chunks = []

                # Never silently save an HTML webpage as a "completed" binary download!
                if ("text/html" in ctype_lower or "application/xhtml" in ctype_lower) and not cd_name and not expecting_html:
                    if existing_bytes == 0:
                        part_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        "Link returned an HTML webpage instead of a downloadable file "
                        "(no direct binary stream found). Check if the hoster requires login, "
                        "cookies, a Debrid/premium account, or a dedicated plugin."
                    )

            # Track server HTTP Range resume capability & ETag for safe Tor-interruption recovery
            accept_ranges = (resp.headers.get("Accept-Ranges") or "").strip().lower()
            etag_val = (resp.headers.get("ETag") or resp.headers.get("Last-Modified") or "").strip()[:190]
            if etag_val:
                item.remote_etag = etag_val

            is_partial = resp.status_code == 206
            if is_partial or accept_ranges == "bytes":
                item.resumable = True
            elif accept_ranges == "none" or (requested_range and resp.status_code == 200):
                item.resumable = False

            file_mode = "ab" if (is_partial and existing_bytes > 0) else "wb"
            if file_mode == "wb":
                existing_bytes = 0

            cr = resp.headers.get("Content-Range", "")
            if "/" in cr and cr.split("/")[-1].strip().isdigit():
                item.total_bytes = int(cr.split("/")[-1].strip())
            elif resp.headers.get("Content-Length", "").isdigit():
                item.total_bytes = existing_bytes + int(resp.headers["Content-Length"])

            downloaded = existing_bytes
            item.downloaded_bytes = downloaded
            db.session.commit()

            window_start = time.monotonic()
            window_bytes = 0
            last_killswitch_check = time.monotonic()

            def _all_chunks():
                yield from prefetched_chunks
                yield from chunk_iter

            with open(part_path, file_mode) as fp:
                for chunk in _all_chunks():
                    sig = self._pop_signal(item.id)
                    if sig == "pause":
                        fp.flush()
                        raise _UserPauseSignal()
                    if sig == "cancel":
                        raise _UserCancelSignal()
                    if sig == "restart":
                        raise _UserRestartSignal()

                    if not chunk:
                        continue

                    now = time.monotonic()
                    # Periodic mid-stream Tor Kill-Switch check every 4 seconds
                    if now - last_killswitch_check >= 4.0:
                        tor_service.ensure_download_transport(isolation_key=f"u{user.id}_pkg{pkg.id}")
                        last_killswitch_check = now

                    limit_kbps = Setting.get_int("global_speed_limit_kbps", 0)
                    if limit_kbps > 0:
                        self._limiter.consume(len(chunk), limit_kbps)

                    fp.write(chunk)
                    n = len(chunk)
                    downloaded += n
                    window_bytes += n

                    elapsed = now - window_start
                    if downloaded == n or elapsed >= 0.6:
                        spd = int(window_bytes / max(elapsed, 0.05))
                        item.downloaded_bytes = downloaded
                        item.speed_bps = spd
                        if item.error_message:
                            item.error_message = ""
                            pkg.error_message = ""
                        if spd > 0 and item.total_bytes > downloaded:
                            item.eta_seconds = int((item.total_bytes - downloaded) / spd)
                        else:
                            item.eta_seconds = None
                        db.session.commit()
                        window_start = now
                        window_bytes = 0
                        last_db_flush[0] = now
        except Exception:
            # Persist exact partial byte count on disk so resume picks up at the exact byte offset
            if part_path.exists():
                try:
                    item.downloaded_bytes = part_path.stat().st_size
                    db.session.commit()
                except Exception:
                    pass
            raise
        finally:
            resp.close()

        # Guard against silent Tor/TLS mid-stream truncation (EOF before expected Content-Length)
        actual_on_disk = part_path.stat().st_size if part_path.exists() else 0
        if item.total_bytes > 0 and actual_on_disk < item.total_bytes:
            item.downloaded_bytes = actual_on_disk
            db.session.commit()
            raise ConnectionError(
                f"Tor stream interrupted prematurely ({actual_on_disk}/{item.total_bytes} bytes received) "
                "— partial file preserved for Range resume."
            )

        # Quota check on actual final byte count
        quota_ok, quota_err = check_quota_available(user, additional_bytes=actual_on_disk)
        if not quota_ok:
            part_path.unlink(missing_ok=True)
            raise RuntimeError(quota_err)

        final_dest = _unique_destination_path(dest_dir, item.filename)
        shutil.move(str(part_path), str(final_dest))
        item.temp_path = ""
        return final_dest

    def _cleanup_part_file(self, item: DownloadItem) -> None:
        if item.temp_path:
            try:
                Path(item.temp_path).unlink(missing_ok=True)
            except OSError:
                pass
            item.temp_path = ""

    def _refresh_package_status(self, package_id: int) -> bool:
        pkg = db.session.get(DownloadPackage, package_id)
        if pkg is None:
            return False
        was_completed = pkg.status == "completed"
        just_completed = False
        statuses = [i.status for i in pkg.items]
        if not statuses or all(s == "completed" for s in statuses):
            # Completed packages automatically vanish from the active Downloads tab!
            pkg.status = "completed"
            pkg.completed_at = _utcnow()
            pkg.error_message = ""
            just_completed = bool(statuses) and not was_completed
        elif all(s == "cancelled" for s in statuses):
            pkg.status = "cancelled"
        elif any(s == "downloading" for s in statuses):
            pkg.status = "downloading"
        elif any(s == "extracting" for s in statuses):
            pkg.status = "extracting"
        elif any(s == "queued" for s in statuses):
            pkg.status = "queued"
        elif any(s == "waiting_password" for s in statuses):
            pkg.status = "waiting_password"
            first_err = next((i.error_message for i in pkg.items if i.error_message), "Password required.")
            pkg.error_message = first_err
        elif any(s == "waiting_captcha" for s in statuses):
            pkg.status = "waiting_captcha"
            first_err = next((i.error_message for i in pkg.items if i.error_message), "CAPTCHA verification required.")
            pkg.error_message = first_err
        elif any(s == "waiting_cooldown" for s in statuses):
            pkg.status = "waiting_cooldown"
            first_err = next((i.error_message for i in pkg.items if i.error_message), "Waiting for hoster free-tier cooldown.")
            pkg.error_message = first_err
            due_times = [i.retry_after for i in pkg.items if i.status == "waiting_cooldown" and i.retry_after]
            if due_times:
                pkg.retry_after = min(due_times)
        elif any(s == "error" for s in statuses):
            pkg.status = "error"
            first_err = next((i.error_message for i in pkg.items if i.error_message), "")
            pkg.error_message = first_err
        elif any(s == "paused" for s in statuses):
            pkg.status = "paused"
        db.session.commit()
        return just_completed


download_engine = DownloadEngine()
