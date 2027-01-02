"""
TorLoader - Tor Network Transport, RAG Status & Circuit Control Service
Routes HTTP/HTTPS & socket connections over SOCKS5h (remote DNS resolution via Tor),
supports per-package IsolateSOCKSAuth stream isolation, queries Stem ControlPort (9051),
executes live check.torproject.org verification probes, and enforces the Strict Kill-Switch.
"""
import ipaddress
import socket
import statistics
import threading
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import current_app, has_app_context
import requests
import socks

from app.extensions import db
from app.models.setting import Setting
from app.models.transfer_profile import TorAudit
from app.services.crypto_service import decrypt_secret
from app.services.geo_data import COUNTRY_GEO_FALLBACK

TOR_CHECK_API_URL = "https://check.torproject.org/api/ip"
TOR_FALLBACK_IP_URLS = (
    "https://api.ipify.org?format=json",
    "https://ident.me/json",
)
TOR_ONIONOO_SUMMARY_URL = "https://onionoo.torproject.org/summary?limit=1&search="
TOR_ONIONOO_DETAILS_URL = "https://onionoo.torproject.org/details?limit=1&search="
GEOJS_IP_GEO_URL = "https://get.geojs.io/v1/ip/geo/{ip}.json"
IPAPI_GEO_URL = "https://ipapi.co/{ip}/json/"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
)


class TorKillSwitchError(RuntimeError):
    """Raised when Strict Tor Kill-Switch blocks an outbound transfer because Tor is RED."""


SUBSYSTEM_ERROR_DECAY_SECONDS = 600.0  # 10 minutes
SUBSYSTEM_DEFS: tuple[dict, ...] = (
    {
        "id": "browser",
        "label": "Tor Browser",
        "iso_pattern": "browser_u<uid>_s<salt>",
        "isolation_mode": "isolated",
        "admin_only": False,
    },
    {
        "id": "downloader",
        "label": "Downloader",
        "iso_pattern": "u<uid>_pkg<id>",
        "isolation_mode": "isolated",
        "admin_only": False,
    },
    {
        "id": "linkgrabber",
        "label": "LinkGrabber",
        "iso_pattern": "lg_u<uid>",
        "isolation_mode": "isolated",
        "admin_only": False,
    },
    {
        "id": "sftp",
        "label": "SFTP / FTPS / FTP",
        "iso_pattern": "tlsftp_g<salt>",
        "isolation_mode": "isolated",
        "admin_only": False,
    },
    {
        "id": "proxy_bridge",
        "label": "Extension Bridge (:9052)",
        "iso_pattern": "tl_popup_gen<N>_g<salt>",
        "isolation_mode": "bridge",
        "admin_only": False,
    },
    {
        "id": "updates",
        "label": "Update Checker",
        "iso_pattern": "update_check",
        "isolation_mode": "isolated",
        "admin_only": True,
    },
)
SUBSYSTEM_BY_ID: dict[str, dict] = {d["id"]: d for d in SUBSYSTEM_DEFS}


def is_tor_transport_error(exc: BaseException | str) -> bool:
    """
    Distinguishes real Tor / SOCKS / Kill-Switch failures from ordinary remote HTTP 404/403 errors.
    """
    if isinstance(exc, TorKillSwitchError):
        return True
    if isinstance(exc, (requests.exceptions.ProxyError, socks.ProxyError)):
        return True
    msg = str(exc or "").lower()
    markers = (
        "socks",
        "kill-switch",
        "killswitch",
        "cannot connect to proxy",
        "proxyerror",
        "tor circuit",
        "tor network is not verified",
        "tor is red",
        "failed to establish a new connection",
    )
    return any(m in msg for m in markers)


def is_private_lan_host(host: str) -> bool:
    """Returns True ONLY for RFC1918 private LAN IPs (10/8, 172.16/12, 192.168/16) — NOT loopback or public hosts."""
    if not host:
        return False
    cleaned = host.strip().lower()
    if cleaned.endswith(".onion"):
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return (
            ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_link_local
            and not ip_obj.is_multicast
        )
    except ValueError:
        # Hostname: attempt local DNS check ONLY if it looks like a LAN .local / .lan hostname
        if cleaned.endswith((".local", ".lan", ".home", ".internal", ".fritz.box")):
            try:
                resolved = socket.gethostbyname(cleaned)
                ip_obj = ipaddress.ip_address(resolved)
                return ip_obj.is_private and not ip_obj.is_loopback
            except OSError:
                return False
        return False


class TorService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._probe_lock = threading.Lock()
        self._cached_status: dict | None = None
        self._last_probe_monotonic: float = 0.0
        self._ever_verified_tor_daemon: bool = False
        self._circuit_salt: int = 1
        self._geo_cache: dict[str, dict] = {}
        self._fp_geo_cache: dict[str, dict] = {}
        self._enable_network_geo_in_tests: bool = False
        self._latency_samples: deque[int] = deque(maxlen=5)
        self._latency_degraded: bool = False
        self._last_latency_note: str = ""
        self._subsystems: dict[str, dict] = {}

    def get_tor_settings(self) -> dict:
        ctrl_pw_enc = Setting.get_str("tor_control_password_enc", "")
        raw_lat = Setting.get_int("tor_high_latency_ms", 8000)
        high_lat = 0 if raw_lat <= 0 else max(1000, min(60000, raw_lat))
        return {
            "socks_host": Setting.get_str("tor_socks_host", "127.0.0.1").strip() or "127.0.0.1",
            "socks_port": Setting.get_int("tor_socks_port", 9050),
            "control_host": Setting.get_str("tor_control_host", "127.0.0.1").strip() or "127.0.0.1",
            "control_port": Setting.get_int("tor_control_port", 9051),
            "control_password": decrypt_secret(ctrl_pw_enc) if ctrl_pw_enc else "",
            "strict_killswitch": Setting.get_bool("tor_strict_killswitch", True),
            "admin_clearnet_override": Setting.get_bool("tor_admin_clearnet_override", False),
            "stream_isolation": Setting.get_bool("tor_stream_isolation", True),
            "auto_rotate_on_ratelimit": Setting.get_bool("tor_auto_rotate_on_ratelimit", True),
            "high_latency_ms": high_lat,
        }

    def _evaluate_latency_degraded(self, latency_ms: int | None, threshold_ms: int) -> tuple[bool, str]:
        """
        Rolling-window hysteresis so single normal Tor exit spikes do NOT spam AMBER:
        - Enter AMBER only on 2 consecutive probes > threshold OR median(last 3) > threshold.
        - Exit AMBER -> GREEN once latest probe drops below 0.8 * threshold.
        - threshold_ms == 0 disables latency-triggered AMBER completely.
        """
        with self._lock:
            if threshold_ms <= 0 or latency_ms is None:
                self._latency_degraded = False
                self._last_latency_note = ""
                return False, ""

            val = int(latency_ms)
            self._latency_samples.append(val)
            samples = list(self._latency_samples)
            clear_band = int(threshold_ms * 0.8)

            if self._latency_degraded:
                if val < clear_band:
                    self._latency_degraded = False
                    self._last_latency_note = ""
                    return False, ""
                self._last_latency_note = f"Sustained high relay latency ({val} ms; clears below {clear_band} ms)."
                return True, self._last_latency_note

            two_consec = len(samples) >= 2 and samples[-1] > threshold_ms and samples[-2] > threshold_ms
            med3_high = len(samples) >= 3 and statistics.median(samples[-3:]) > threshold_ms
            if two_consec or med3_high:
                self._latency_degraded = True
                med_val = int(statistics.median(samples[-3:])) if len(samples) >= 3 else val
                self._last_latency_note = (
                    f"Sustained high relay latency ({val} ms; 3-probe median {med_val} ms > {threshold_ms} ms)."
                )
                return True, self._last_latency_note

            if val > threshold_ms:
                self._last_latency_note = f"Single slow spike ({val} ms; normal for Tor unless sustained > {threshold_ms} ms)."
                return False, self._last_latency_note

            self._last_latency_note = ""
            return False, ""

    def record_subsystem_event(
        self,
        subsystem: str,
        ok: bool,
        via_tor: bool = True,
        exit_ip: str = "",
        isolation_key: str = "",
        latency_ms: int | None = None,
        error: str = "",
        detail: str = "",
        mode: str = "",
    ) -> None:
        if subsystem not in SUBSYSTEM_BY_ID:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic()
        with self._lock:
            entry = self._subsystems.setdefault(
                subsystem,
                {
                    "consecutive_errors": 0,
                    "last_ok_at": "",
                    "last_error_at": "",
                    "last_error_mono": 0.0,
                    "last_error": "",
                    "last_exit_ip": "",
                    "last_latency_ms": None,
                    "last_isolation_key": "",
                    "via_tor": True,
                    "mode": "",
                    "detail": "",
                    "ever_used": False,
                },
            )
            entry["ever_used"] = True
            if isolation_key:
                entry["last_isolation_key"] = str(isolation_key)[:64]
            if exit_ip:
                entry["last_exit_ip"] = str(exit_ip)[:64]
            if latency_ms is not None:
                entry["last_latency_ms"] = int(latency_ms)
            entry["via_tor"] = bool(via_tor)
            if mode:
                entry["mode"] = mode
            elif ok and not via_tor:
                entry["mode"] = "clearnet_override"
            elif ok and via_tor:
                entry["mode"] = "isolated" if subsystem != "proxy_bridge" else "bridge"
            elif not entry.get("mode"):
                entry["mode"] = "isolated" if subsystem != "proxy_bridge" else "bridge"

            if ok:
                entry["consecutive_errors"] = 0
                entry["last_ok_at"] = now_iso
                entry["last_error"] = ""
                entry["last_error_mono"] = 0.0
                if detail:
                    entry["detail"] = str(detail)[:220]
                elif mode == "direct_lan":
                    entry["detail"] = "Intentional Direct LAN transfer (non-Tor allowed by policy)."
                elif via_tor:
                    entry["detail"] = "Routed via Tor SOCKS5h."
                else:
                    entry["detail"] = "Bypassed Tor (Clearnet Override)."
            else:
                entry["consecutive_errors"] = int(entry.get("consecutive_errors", 0)) + 1
                entry["last_error_at"] = now_iso
                entry["last_error_mono"] = now_mono
                entry["last_error"] = str(error or "SOCKS routing error")[:240]
                if detail:
                    entry["detail"] = str(detail)[:220]

    def get_subsystems_snapshot(self, include_admin: bool = False) -> list[dict]:
        cfg = self.get_tor_settings()
        stream_iso = cfg.get("stream_isolation", True)
        now_mono = time.monotonic()

        bridge_running = None
        bridge_port = 9052
        bridge_endpoints: list[str] = []
        expect_bridge = False
        if has_app_context():
            expect_bridge = bool(
                not current_app.config.get("TESTING")
                and current_app.config.get("START_BACKGROUND_WORKERS", True)
            )
        try:
            from app.services.tor_proxy_bridge import tor_popup_bridge

            bridge_running = bool(tor_popup_bridge.is_running)
            bridge_port = int(getattr(tor_popup_bridge, "port", 9052) or 9052)
            bridge_endpoints = list(getattr(tor_popup_bridge, "bound_endpoints", []) or [])
        except Exception:
            bridge_running = False

        out: list[dict] = []
        with self._lock:
            snap_map = {k: dict(v) for k, v in self._subsystems.items()}

        for sdef in SUBSYSTEM_DEFS:
            sid = sdef["id"]
            if sdef["admin_only"] and not include_admin:
                continue
            entry = snap_map.get(sid) or {}
            ever_used = bool(entry.get("ever_used"))
            err_mono = float(entry.get("last_error_mono") or 0.0)
            has_fresh_err = bool(
                entry.get("consecutive_errors", 0) > 0
                and err_mono > 0.0
                and (now_mono - err_mono) < SUBSYSTEM_ERROR_DECAY_SECONDS
            )
            mode = entry.get("mode") or (
                "bridge" if sid == "proxy_bridge" else ("isolated" if stream_iso else "shared")
            )
            iso_mode = "bridge" if sid == "proxy_bridge" else ("isolated" if stream_iso else "shared")
            status = "IDLE"
            detail = entry.get("detail") or "Not used yet — click Test to verify circuit."
            last_error = entry.get("last_error", "") if has_fresh_err else ""

            if sid == "proxy_bridge":
                if expect_bridge and not bridge_running:
                    status = "RED"
                    detail = f"Bridge listener on port :{bridge_port} is stopped."
                    last_error = last_error or detail
                elif has_fresh_err:
                    status = "RED"
                elif bridge_running:
                    status = "GREEN"
                    ep_txt = ", ".join(bridge_endpoints[:2]) if bridge_endpoints else f"0.0.0.0:{bridge_port}"
                    detail = f"Listening (LAN-only) on {ep_txt} → Tor SOCKS5h."
                else:
                    status = "IDLE"
                    detail = f"Bridge standby (port :{bridge_port})."
            elif cfg["admin_clearnet_override"] and mode != "direct_lan":
                status = "BYPASSED"
                detail = "Admin Clearnet Override active — NOT protected by Tor."
            elif has_fresh_err:
                status = "RED"
            elif ever_used and mode == "clearnet_override":
                status = "BYPASSED"
                detail = "Public traffic bypassed Tor."
            elif ever_used and mode == "direct_lan":
                status = "DIRECT_LAN"
                detail = entry.get("detail") or "Intentional Direct LAN transfer (allowed by policy)."
            elif ever_used:
                status = "GREEN"
                detail = entry.get("detail") or "Routed via Tor SOCKS5h."

            out.append(
                {
                    "id": sid,
                    "label": sdef["label"],
                    "admin_only": bool(sdef["admin_only"]),
                    "status": status,
                    "via_tor": False if status in ("BYPASSED", "DIRECT_LAN") else (True if status == "GREEN" else bool(entry.get("via_tor", True))),
                    "isolation_mode": iso_mode,
                    "iso_pattern": sdef["iso_pattern"],
                    "last_isolation_key": entry.get("last_isolation_key", ""),
                    "last_exit_ip": entry.get("last_exit_ip", ""),
                    "last_latency_ms": entry.get("last_latency_ms"),
                    "last_ok_at": entry.get("last_ok_at", ""),
                    "last_error_at": entry.get("last_error_at", "") if has_fresh_err else "",
                    "last_error": last_error,
                    "detail": detail,
                }
            )
        return out

    def apply_subsystem_overlay(self, base_status: dict, include_admin: bool = False) -> dict:
        """
        Attaches live per-subsystem status and enforces the anonymity-first RAG aggregation:
        - Non-LAN clearnet bypass on any subsystem -> RED.
        - Core RED -> RED.
        - Core GREEN + >=1 subsystem error (within decay window) -> AMBER.
        - Intentional SFTP DIRECT_LAN or IDLE subsystems -> stay GREEN.
        """
        out = dict(base_status)
        subsystems = self.get_subsystems_snapshot(include_admin=include_admin)
        out["subsystems"] = subsystems
        degraded_labels = [s["label"] for s in subsystems if s["status"] == "RED"]
        bypassed_labels = [s["label"] for s in subsystems if s["status"] == "BYPASSED"]
        out["degraded_subsystems"] = degraded_labels
        out["bypassed_subsystems"] = bypassed_labels

        if bypassed_labels and not out.get("admin_clearnet_override"):
            out["rag_status"] = "RED"
            out["transport_via_tor"] = False
            out["transport_label"] = "Non-Tor Traffic Detected"
            out["message"] = (
                f"Anonymity warning: {', '.join(bypassed_labels)} routed outside Tor — open Diagnostics."
            )
        elif out.get("rag_status") == "GREEN" and degraded_labels:
            out["rag_status"] = "AMBER"
            out["message"] = (
                f"Core Tor active, but {', '.join(degraded_labels)} reported a SOCKS routing issue — open Diagnostics."
            )
        return out

    def probe_subsystem(self, subsystem: str, user_id: int | None = None) -> dict:
        sid = (subsystem or "").strip().lower()
        if sid not in SUBSYSTEM_BY_ID:
            raise ValueError(f"Unknown subsystem '{subsystem}'.")

        cfg = self.get_tor_settings()
        uid = int(user_id) if user_id is not None else 0

        if sid == "proxy_bridge":
            try:
                from app.services.tor_proxy_bridge import tor_popup_bridge

                running = bool(tor_popup_bridge.is_running)
                port = int(getattr(tor_popup_bridge, "port", 9052) or 9052)
                tcp_ok = running and self._check_tcp_reachable("127.0.0.1", port, timeout=0.6)
                iso_key = tor_popup_bridge.get_isolation_key()
                if tcp_ok:
                    self.record_subsystem_event(
                        "proxy_bridge",
                        ok=True,
                        via_tor=True,
                        isolation_key=iso_key,
                        detail=f"LAN proxy bridge reachable on :{port} → Tor SOCKS5h.",
                        mode="bridge",
                    )
                else:
                    self.record_subsystem_event(
                        "proxy_bridge",
                        ok=False,
                        via_tor=False,
                        isolation_key=iso_key,
                        error=f"Extension bridge port :{port} is not listening.",
                        mode="bridge",
                    )
            except Exception as exc:
                self.record_subsystem_event(
                    "proxy_bridge",
                    ok=False,
                    via_tor=False,
                    error=str(exc)[:200],
                    mode="bridge",
                )
            snaps = {s["id"]: s for s in self.get_subsystems_snapshot(include_admin=True)}
            return snaps[sid]

        iso_map = {
            "browser": f"browser_u{uid}_diag",
            "downloader": f"u{uid}_pkg_diag",
            "linkgrabber": f"lg_u{uid}_diag",
            "sftp": "tlsftp_diag",
            "updates": "update_check_diag",
        }
        iso_key = iso_map[sid]

        if cfg["admin_clearnet_override"]:
            self.record_subsystem_event(
                sid,
                ok=True,
                via_tor=False,
                isolation_key=iso_key,
                detail="Admin Clearnet Override active — bypassing Tor.",
                mode="clearnet_override",
            )
            snaps = {s["id"]: s for s in self.get_subsystems_snapshot(include_admin=True)}
            return snaps[sid]

        if not self._check_tcp_reachable(cfg["socks_host"], cfg["socks_port"], timeout=1.0):
            self.record_subsystem_event(
                sid,
                ok=False,
                via_tor=False,
                isolation_key=iso_key,
                error=f"Tor SOCKS5h ({cfg['socks_host']}:{cfg['socks_port']}) unreachable.",
            )
            snaps = {s["id"]: s for s in self.get_subsystems_snapshot(include_admin=True)}
            return snaps[sid]

        is_tor, _, outbound_ip, latency_ms, probe_note = self._probe_via_socks(cfg, isolation_key=iso_key)
        if is_tor:
            self.record_subsystem_event(
                sid,
                ok=True,
                via_tor=True,
                exit_ip=outbound_ip,
                isolation_key=iso_key,
                latency_ms=latency_ms,
                detail=probe_note or f"Verified isolated Tor circuit (Exit {outbound_ip}).",
            )
        else:
            self.record_subsystem_event(
                sid,
                ok=False,
                via_tor=False,
                exit_ip=outbound_ip,
                isolation_key=iso_key,
                latency_ms=latency_ms,
                error=probe_note or "Subsystem circuit could not be verified as Tor.",
            )
        snaps = {s["id"]: s for s in self.get_subsystems_snapshot(include_admin=True)}
        return snaps[sid]

    def build_socks5h_url(self, isolation_key: str | None = None, cfg: dict | None = None) -> str:
        cfg = cfg or self.get_tor_settings()
        host = cfg["socks_host"]
        port = cfg["socks_port"]
        # '__unauthenticated__' intentionally omits SOCKS5 auth so DownloadEngine shares the
        # exact same default Tor exit IP as the Companion Extension's Chrome PAC SOCKS5 popup
        # (required for hosters that bind unlocked download URLs to the CAPTCHA-solving IP).
        if isolation_key == "__unauthenticated__":
            return f"socks5h://{host}:{port}"
        if isolation_key and isolation_key.startswith("raw_user:"):
            raw_u = isolation_key.split(":", 1)[1][:48]
            return f"socks5h://{raw_u}:torloader@{host}:{port}"
        if cfg.get("stream_isolation", True) and isolation_key:
            safe_user = f"tl_{isolation_key}_g{self._circuit_salt}"[:48]
            return f"socks5h://{safe_user}:torloader@{host}:{port}"
        if cfg.get("stream_isolation", True):
            return f"socks5h://tl_shared_g{self._circuit_salt}:torloader@{host}:{port}"
        return f"socks5h://{host}:{port}"

    def _check_tcp_reachable(self, host: str, port: int, timeout: float = 1.2) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _lookup_relay_by_fingerprint(
        self,
        fingerprint: str,
        cfg: dict,
        via_tor: bool = True,
        allow_network: bool | None = None,
    ) -> dict:
        """
        Cached, strictly Tor-routed Onionoo fingerprint lookup used when Tor's local
        consensus lacks an address for Guard/Relay hops. Never issues clearnet requests.
        """
        fp = (fingerprint or "").strip().upper()
        if not fp or not via_tor:
            return {}
        if allow_network is None:
            try:
                from flask import current_app, has_app_context
                allow_network = (
                    True
                    if (not has_app_context() or not current_app.config.get("TESTING"))
                    else self._enable_network_geo_in_tests
                )
            except Exception:
                allow_network = True
        if not allow_network:
            return {}

        now_mono = time.monotonic()
        with self._lock:
            cached = self._fp_geo_cache.get(fp)
            if cached and (now_mono - cached.get("_ts", 0.0)) < cached.get("_ttl", 1800.0):
                return dict(cached["data"])

        out: dict = {}
        sess = requests.Session()
        sess.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
        proxy_url = self.build_socks5h_url(isolation_key="geolookup", cfg=cfg)
        sess.proxies = {"http": proxy_url, "https": proxy_url}
        try:
            resp = sess.get(f"https://onionoo.torproject.org/details?lookup={fp}", timeout=4.5)
            if resp.status_code == 200:
                relays = resp.json().get("relays") or []
                if relays:
                    rel = relays[0]
                    or_addrs = rel.get("or_addresses") or []
                    picked_ip = ""
                    for raw_addr in or_addrs:
                        addr_str = str(raw_addr or "").strip()
                        if not addr_str:
                            continue
                        if addr_str.startswith("["):
                            if not picked_ip and "]:" in addr_str:
                                picked_ip = addr_str[1:].split("]:", 1)[0]
                        elif ":" in addr_str:
                            picked_ip = addr_str.rsplit(":", 1)[0]
                            break
                    cc = str(rel.get("country") or "").strip().upper()
                    c_name = str(rel.get("country_name") or "").strip()
                    lat = float(rel["latitude"]) if rel.get("latitude") is not None else None
                    lon = float(rel["longitude"]) if rel.get("longitude") is not None else None
                    if (lat is None or lon is None) and cc in COUNTRY_GEO_FALLBACK:
                        fb_name, fb_lat, fb_lon = COUNTRY_GEO_FALLBACK[cc]
                        c_name = c_name or fb_name
                        lat = fb_lat if lat is None else lat
                        lon = fb_lon if lon is None else lon
                    out = {
                        "nickname": str(rel.get("nickname") or "").strip(),
                        "ip": picked_ip,
                        "country_code": cc,
                        "country_name": c_name,
                        "lat": round(lat, 4) if lat is not None else None,
                        "lon": round(lon, 4) if lon is not None else None,
                    }
        except Exception:
            out = {}
        finally:
            try:
                sess.close()
            except Exception:
                pass

        with self._lock:
            self._fp_geo_cache[fp] = {
                "_ts": now_mono,
                "_ttl": 1800.0 if out else 300.0,
                "data": dict(out),
            }
        return out

    @staticmethod
    def _resolve_control_host(host: str) -> str:
        """Pass IP literals straight through; resolve Docker/Podman hostnames (e.g. 'tor') for Stem."""
        raw = (host or "127.0.0.1").strip() or "127.0.0.1"
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            try:
                return socket.gethostbyname(raw)
            except OSError:
                return raw

    def _query_control_port(self, cfg: dict, exit_ip: str = "", via_tor: bool = True) -> dict:
        meta = {
            "control_reachable": False,
            "control_error": "",
            "hop_status": "",
            "bootstrap_pct": None,
            "bootstrap_summary": "",
            "exit_nickname": "",
            "exit_fingerprint": "",
            "exit_country": "",
            "matched_exit_ip": False,
            "circuit_count": 0,
            "circuit_hops": [],
        }
        ctrl_addr = f"{cfg['control_host']}:{cfg['control_port']}"
        if not self._check_tcp_reachable(cfg["control_host"], cfg["control_port"], timeout=0.8):
            meta["control_error"] = (
                f"TCP {ctrl_addr} unreachable (enable ControlPort in /etc/tor/torrc or verify TOR_CONTROL_HOST)."
            )
            meta["hop_status"] = "ControlPort unreachable — only Exit IP can be geolocated."
            return meta

        try:
            from stem import CircStatus
            from stem.control import Controller
        except Exception as exc:
            meta["control_error"] = f"stem library unavailable: {exc}"
            meta["hop_status"] = "Install 'stem' in venv to read Guard/Relay hops."
            return meta

        try:
            ctrl_ip = self._resolve_control_host(cfg["control_host"])
            with Controller.from_port(address=ctrl_ip, port=cfg["control_port"]) as ctrl:
                if cfg["control_password"]:
                    ctrl.authenticate(password=cfg["control_password"])
                else:
                    ctrl.authenticate()
                meta["control_reachable"] = True

                phase = ctrl.get_info("status/bootstrap-phase", "")
                if "PROGRESS=" in phase:
                    try:
                        pct_str = phase.split("PROGRESS=")[1].split(" ")[0]
                        meta["bootstrap_pct"] = int(pct_str)
                    except (IndexError, ValueError):
                        pass
                meta["bootstrap_summary"] = phase

                built_circuits = [c for c in ctrl.get_circuits() if c.status == CircStatus.BUILT and c.path]
                meta["circuit_count"] = len(built_circuits)

                chosen_circ = None
                first_general = None
                if exit_ip:
                    for circ in built_circuits:
                        if circ.purpose == "GENERAL" and first_general is None:
                            first_general = circ
                        try:
                            c_fp = circ.path[-1][0]
                            c_ns = ctrl.get_network_status(c_fp, None)
                            c_addr = str(c_ns.address).strip() if (c_ns and c_ns.address) else ""
                            if c_addr == exit_ip:
                                chosen_circ = circ
                                meta["matched_exit_ip"] = True
                                if circ.purpose == "GENERAL":
                                    break
                        except Exception:
                            pass
                if chosen_circ is None:
                    chosen_circ = first_general or (built_circuits[0] if built_circuits else None)

                chosen_fp = ""
                chosen_nick = ""
                if chosen_circ and chosen_circ.path:
                    chosen_fp, chosen_nick = chosen_circ.path[-1]

                if chosen_fp:
                    meta["exit_fingerprint"] = chosen_fp[:12]
                    meta["exit_nickname"] = chosen_nick or "TorExitRelay"
                    try:
                        ns = ctrl.get_network_status(chosen_fp, None)
                        if ns and ns.address and not exit_ip:
                            exit_ip = ns.address
                    except Exception:
                        pass

                if exit_ip:
                    try:
                        cc = ctrl.get_info(f"ip-to-country/{exit_ip}", "").strip().upper()
                        if cc and cc != "??":
                            meta["exit_country"] = cc
                    except Exception:
                        pass

                if chosen_circ and chosen_circ.path:
                    path_len = len(chosen_circ.path)
                    hops = []
                    for idx, (h_fp, h_nick) in enumerate(chosen_circ.path):
                        if path_len == 1 or idx == path_len - 1:
                            role = "Exit"
                        elif idx == 0:
                            role = "Guard"
                        else:
                            role = "Relay"

                        h_ip = exit_ip if (role == "Exit" and exit_ip) else ""
                        geo_source = "unresolved"
                        if not h_ip:
                            try:
                                h_ns = ctrl.get_network_status(h_fp, None)
                                if h_ns and h_ns.address:
                                    h_ip = str(h_ns.address).strip()
                            except Exception:
                                pass

                        h_cc = meta["exit_country"] if (role == "Exit" and meta["exit_country"]) else ""
                        if not h_cc and h_ip:
                            try:
                                raw_cc = ctrl.get_info(f"ip-to-country/{h_ip}", "").strip().upper()
                                if raw_cc and raw_cc != "??":
                                    h_cc = raw_cc
                            except Exception:
                                pass

                        h_country_name = ""
                        h_lat = None
                        h_lon = None
                        if h_cc and h_cc in COUNTRY_GEO_FALLBACK:
                            h_country_name, h_lat, h_lon = COUNTRY_GEO_FALLBACK[h_cc]
                            geo_source = "tor-geoip"

                        # Fingerprint-based Tor-routed Onionoo fallback when consensus lacks IP/GeoIP
                        if (not h_ip or h_lat is None) and h_fp and via_tor:
                            fp_geo = self._lookup_relay_by_fingerprint(h_fp, cfg=cfg, via_tor=True)
                            if fp_geo:
                                h_ip = h_ip or fp_geo.get("ip", "")
                                h_nick = h_nick or fp_geo.get("nickname", "")
                                if not h_cc and fp_geo.get("country_code"):
                                    h_cc = fp_geo["country_code"]
                                if not h_country_name and fp_geo.get("country_name"):
                                    h_country_name = fp_geo["country_name"]
                                if h_lat is None and fp_geo.get("lat") is not None:
                                    h_lat = fp_geo["lat"]
                                    h_lon = fp_geo["lon"]
                                    geo_source = "onionoo-fp"

                        # IP-based Tor-routed Onionoo/GeoJS fallback when Tor's local GeoIP DB is absent
                        if h_lat is None and h_ip and via_tor:
                            hop_geo = self._geolocate_exit_ip(
                                exit_ip=h_ip,
                                cfg=cfg,
                                via_tor=True,
                                fallback_cc=h_cc,
                            )
                            if hop_geo:
                                h_cc = h_cc or hop_geo.get("country_code", "")
                                h_country_name = hop_geo.get("country_name", "") or h_country_name
                                if hop_geo.get("lat") is not None:
                                    h_lat = hop_geo["lat"]
                                    h_lon = hop_geo["lon"]
                                    geo_source = "onionoo-ip"

                        hops.append({
                            "role": role,
                            "nickname": h_nick or role,
                            "fingerprint": h_fp[:12] if h_fp else "",
                            "ip": h_ip,
                            "country": h_cc,
                            "country_name": h_country_name,
                            "lat": h_lat,
                            "lon": h_lon,
                            "geo_source": geo_source,
                        })
                    meta["circuit_hops"] = hops
                    resolved_hops = [h for h in hops if h.get("lat") is not None and h.get("lon") is not None]
                    chain = " → ".join((h.get("country") or "??") for h in hops)
                    if len(resolved_hops) == len(hops) and len(hops) >= 2:
                        base_status = f"{len(resolved_hops)}/{len(hops)} hops mapped ({chain})"
                        meta["hop_status"] = (
                            base_status
                            if (meta["matched_exit_ip"] or not exit_ip)
                            else f"{base_status} • sample circuit (exit {exit_ip} used a different/closed circuit)"
                        )
                    elif len(hops) == 1:
                        meta["hop_status"] = "Selected BUILT circuit reported only 1 hop."
                    else:
                        missing = [h["role"] for h in hops if h.get("lat") is None or h.get("lon") is None]
                        meta["hop_status"] = (
                            f"{len(resolved_hops)}/{len(hops)} hops mapped ({chain}); "
                            f"missing IP/GeoIP for {', '.join(missing)}"
                        )
                else:
                    meta["hop_status"] = "No BUILT circuits returned by ControlPort."
        except Exception as exc:
            err_name = type(exc).__name__
            err_msg = str(exc).strip()
            meta["control_error"] = (
                f"ControlPort {ctrl_addr} auth/query failed ({err_name}): {err_msg}"[:260]
                if err_msg
                else f"ControlPort {ctrl_addr} auth/query failed ({err_name})."
            )
            meta["hop_status"] = "ControlPort query failed — Guard/Relay hops unavailable."
        return meta

    def _probe_via_socks(
        self, cfg: dict, isolation_key: str | None = None
    ) -> tuple[bool, bool, str, int | None, str]:
        """
        Executes resilient Tor verification over socks5h:// without concurrent TLS stampedes:
        Returns (is_tor, explicitly_not_tor, outbound_ip, latency_ms, error_or_note).
        """
        last_err = ""
        # Two attempts against check.torproject.org using distinct stream-isolation circuits
        for attempt_idx in (1, 2):
            if isolation_key:
                iso_key = isolation_key if attempt_idx == 1 else f"{isolation_key}_r{attempt_idx}"
            else:
                iso_key = "healthprobe" if attempt_idx == 1 else f"healthprobe_r{int(time.monotonic() * 1000) % 99999}"
            proxy_url = self.build_socks5h_url(isolation_key=iso_key, cfg=cfg)
            sess = requests.Session()
            sess.proxies = {"http": proxy_url, "https": proxy_url}
            sess.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
            t0 = time.perf_counter()
            try:
                resp = sess.get(TOR_CHECK_API_URL, timeout=14)
                latency_ms = int((time.perf_counter() - t0) * 1000)
                if resp.status_code == 200:
                    payload = resp.json()
                    is_tor = bool(payload.get("IsTor", False))
                    outbound_ip = str(payload.get("IP", "")).strip()
                    return is_tor, (not is_tor), outbound_ip, latency_ms, ""
                last_err = f"check.torproject.org returned HTTP {resp.status_code}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
            finally:
                sess.close()

        # Fallback: check.torproject.org dropped TLS (e.g. SSLEOFError / rate-limit on busy exit).
        # Verify tunnel reachability via fallback IP echo strictly through the Tor socks5h:// proxy.
        fallback_proxy = self.build_socks5h_url(
            isolation_key=f"healthfallback_{int(time.monotonic() * 1000) % 99999}",
            cfg=cfg,
        )
        sess = requests.Session()
        sess.proxies = {"http": fallback_proxy, "https": fallback_proxy}
        sess.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
        try:
            for fb_url in TOR_FALLBACK_IP_URLS:
                t0 = time.perf_counter()
                try:
                    r = sess.get(fb_url, timeout=12)
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                    if r.status_code == 200:
                        data = r.json()
                        ip_val = str(data.get("ip") or "").strip()
                        if ip_val:
                            # Confirm relay against Onionoo directory over Tor if reachable
                            try:
                                oo = sess.get(f"{TOR_ONIONOO_SUMMARY_URL}{ip_val}", timeout=6)
                                if oo.status_code == 200 and oo.json().get("relays"):
                                    return True, False, ip_val, latency_ms, ""
                            except Exception:
                                pass
                            if self._ever_verified_tor_daemon:
                                return (
                                    True,
                                    False,
                                    ip_val,
                                    latency_ms,
                                    "Tor SOCKS5h tunnel active (check.torproject.org transient TLS reset bypassed)",
                                )
                except Exception:
                    continue
        finally:
            sess.close()

        return False, False, "", None, f"Tor circuit probe failed ({last_err})"

    def _geolocate_exit_ip(
        self,
        exit_ip: str,
        cfg: dict,
        via_tor: bool = True,
        fallback_cc: str = "",
        allow_network: bool | None = None,
    ) -> dict:
        """
        Resolves exit node geolocation (country, city, region, lat/lon, ASN, and Onionoo relay metadata)
        strictly routed through Tor socks5h:// when via_tor=True, backed by an in-memory IP cache
        and offline Natural Earth country centroids.
        """
        empty = {
            "country_code": (fallback_cc or "").strip().upper(),
            "country_name": "",
            "city": "",
            "region": "",
            "lat": None,
            "lon": None,
            "asn": "",
            "nickname": "",
            "fingerprint": "",
            "location_label": "",
        }
        cleaned_ip = (exit_ip or "").strip()
        valid_public_ip = False
        if cleaned_ip:
            try:
                ip_obj = ipaddress.ip_address(cleaned_ip)
                valid_public_ip = ip_obj.is_global
            except ValueError:
                valid_public_ip = False

        if valid_public_ip:
            with self._lock:
                cached = self._geo_cache.get(cleaned_ip)
                if cached is not None:
                    res = dict(cached)
                    if not res["country_code"] and fallback_cc:
                        res["country_code"] = fallback_cc.strip().upper()
                    return self._apply_offline_geo_fallback(res)

        if allow_network is None:
            is_testing = has_app_context() and bool(current_app.config.get("TESTING"))
            allow_network = (not is_testing) or self._enable_network_geo_in_tests

        res = dict(empty)
        if valid_public_ip and allow_network:
            sess = requests.Session()
            sess.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
            if via_tor:
                proxy_url = self.build_socks5h_url(isolation_key="geolookup", cfg=cfg)
                sess.proxies = {"http": proxy_url, "https": proxy_url}
            try:
                # 1. Official Tor Project Onionoo relay details (country, ASN, nickname, fingerprint)
                try:
                    oo = sess.get(f"{TOR_ONIONOO_DETAILS_URL}{cleaned_ip}", timeout=4.5)
                    if oo.status_code == 200:
                        relays = oo.json().get("relays") or []
                        if relays:
                            rel = relays[0]
                            res["nickname"] = str(rel.get("nickname") or "").strip()
                            res["fingerprint"] = str(rel.get("fingerprint") or "").strip()[:12]
                            cc_val = str(rel.get("country") or "").strip().upper()
                            if cc_val:
                                res["country_code"] = cc_val
                            c_name = str(rel.get("country_name") or "").strip()
                            if c_name:
                                res["country_name"] = c_name
                            city_val = str(rel.get("city_name") or "").strip()
                            if city_val:
                                res["city"] = city_val
                            reg_val = str(rel.get("region_name") or "").strip()
                            if reg_val:
                                res["region"] = reg_val
                            if rel.get("latitude") is not None and rel.get("longitude") is not None:
                                res["lat"] = round(float(rel["latitude"]), 4)
                                res["lon"] = round(float(rel["longitude"]), 4)
                            asn_num = str(rel.get("as") or "").strip()
                            asn_org = str(rel.get("as_name") or "").strip()
                            res["asn"] = " ".join(p for p in (asn_num, asn_org) if p).strip()
                except Exception:
                    pass

                # 2. Keyless HTTPS GeoIP enrichment over Tor for city-level coordinates when Onionoo omits lat/lon
                if res["lat"] is None or not res["city"]:
                    try:
                        gj = sess.get(GEOJS_IP_GEO_URL.format(ip=cleaned_ip), timeout=4.0)
                        if gj.status_code == 200:
                            g = gj.json()
                            if not res["country_code"] and g.get("country_code"):
                                res["country_code"] = str(g["country_code"]).strip().upper()
                            if not res["country_name"] and g.get("country"):
                                res["country_name"] = str(g["country"]).strip()
                            if not res["city"] and g.get("city"):
                                res["city"] = str(g["city"]).strip()
                            if not res["region"] and g.get("region"):
                                res["region"] = str(g["region"]).strip()
                            lat_raw, lon_raw = g.get("latitude"), g.get("longitude")
                            if res["lat"] is None and lat_raw not in (None, "", "nil") and lon_raw not in (None, "", "nil"):
                                res["lat"] = round(float(lat_raw), 4)
                                res["lon"] = round(float(lon_raw), 4)
                            if not res["asn"]:
                                g_asn = f"AS{g['asn']}" if g.get("asn") else ""
                                g_org = str(g.get("organization_name") or g.get("organization") or "").strip()
                                res["asn"] = " ".join(p for p in (g_asn, g_org) if p).strip()
                    except Exception:
                        pass

                # 3. Secondary HTTPS GeoIP fallback if coordinates are still unavailable
                if res["lat"] is None:
                    try:
                        ia = sess.get(IPAPI_GEO_URL.format(ip=cleaned_ip), timeout=3.5)
                        if ia.status_code == 200:
                            g = ia.json()
                            if not res["country_code"] and g.get("country_code"):
                                res["country_code"] = str(g["country_code"]).strip().upper()
                            if not res["country_name"] and g.get("country_name"):
                                res["country_name"] = str(g["country_name"]).strip()
                            if not res["city"] and g.get("city"):
                                res["city"] = str(g["city"]).strip()
                            if not res["region"] and g.get("region"):
                                res["region"] = str(g["region"]).strip()
                            if g.get("latitude") is not None and g.get("longitude") is not None:
                                res["lat"] = round(float(g["latitude"]), 4)
                                res["lon"] = round(float(g["longitude"]), 4)
                            if not res["asn"]:
                                res["asn"] = " ".join(
                                    p for p in (str(g.get("asn") or "").strip(), str(g.get("org") or "").strip()) if p
                                ).strip()
                    except Exception:
                        pass
            finally:
                sess.close()

        res = self._apply_offline_geo_fallback(res)
        if valid_public_ip and (res["country_code"] or res["lat"] is not None):
            with self._lock:
                if len(self._geo_cache) >= 128:
                    self._geo_cache.pop(next(iter(self._geo_cache)), None)
                self._geo_cache[cleaned_ip] = dict(res)
        return res

    @staticmethod
    def _apply_offline_geo_fallback(res: dict) -> dict:
        cc = (res.get("country_code") or "").strip().upper()
        if cc and cc in COUNTRY_GEO_FALLBACK:
            fb_name, fb_lat, fb_lon = COUNTRY_GEO_FALLBACK[cc]
            if not res.get("country_name"):
                res["country_name"] = fb_name
            if res.get("lat") is None or res.get("lon") is None:
                res["lat"] = fb_lat
                res["lon"] = fb_lon
        loc_parts = [p for p in (res.get("city") or "", res.get("country_name") or cc) if p]
        res["location_label"] = ", ".join(loc_parts)
        return res

    def probe_tor_connection(self, force: bool = False, trigger: str = "auto") -> dict:
        cfg = self.get_tor_settings()

        # Fast-path cache check before acquiring single-flight network lock
        if not force:
            with self._lock:
                if self._cached_status is not None:
                    age = time.monotonic() - self._last_probe_monotonic
                    cached_rag = self._cached_status.get("rag_status")
                    ttl = 60.0 if cached_rag == "GREEN" else 10.0
                    if age < ttl:
                        # Instant <1ms local TCP sanity check so local Tor daemon stop is caught immediately
                        if cached_rag == "GREEN" and not cfg["admin_clearnet_override"]:
                            if self._check_tcp_reachable(cfg["socks_host"], cfg["socks_port"], timeout=0.5):
                                return dict(self._cached_status)
                        else:
                            return dict(self._cached_status)

        # Serialize network probes so concurrent pollers & workers never stampede check.torproject.org
        with self._probe_lock:
            if not force:
                with self._lock:
                    if self._cached_status is not None:
                        age = time.monotonic() - self._last_probe_monotonic
                        ttl = 60.0 if self._cached_status.get("rag_status") == "GREEN" else 10.0
                        if age < ttl:
                            return dict(self._cached_status)

            cfg = self.get_tor_settings()
            checked_at = datetime.now(timezone.utc).isoformat()

            # If Admin explicitly turned ON Clearnet Override, anonymity is NOT given -> RED!
            if cfg["admin_clearnet_override"]:
                status = {
                    "rag_status": "RED",
                    "is_tor": False,
                    "socks_reachable": self._check_tcp_reachable(cfg["socks_host"], cfg["socks_port"], timeout=0.8),
                    "control_reachable": False,
                    "control_error": "Bypassed (Admin Clearnet Override active).",
                    "hop_status": "",
                    "outbound_ip": "Clearnet (Direct Host IP)",
                    "exit_nickname": "Bypassed (Admin Override)",
                    "exit_fingerprint": "",
                    "exit_country": "",
                    "exit_country_name": "",
                    "exit_city": "",
                    "exit_region": "",
                    "exit_lat": None,
                    "exit_lon": None,
                    "exit_asn": "",
                    "exit_location_label": "Direct Host Connection (Tor Bypassed)",
                    "latency_ms": None,
                    "bootstrap_pct": None,
                    "circuit_count": 0,
                    "circuit_hops": [],
                    "strict_killswitch": cfg["strict_killswitch"],
                    "admin_clearnet_override": True,
                    "stream_isolation": cfg["stream_isolation"],
                    "high_latency_ms": cfg["high_latency_ms"],
                    "latency_note": "",
                    "transport_via_tor": False,
                    "transport_label": "Traffic is NOT protected by Tor",
                    "message": "RED — Admin Clearnet Override is ACTIVE: outbound traffic is NOT protected by Tor.",
                    "checked_at": checked_at,
                }
                self._save_status(status, trigger=trigger, force_audit=(trigger != "auto"))
                return status

            socks_ok = self._check_tcp_reachable(cfg["socks_host"], cfg["socks_port"], timeout=1.2)
            if not socks_ok:
                self._ever_verified_tor_daemon = False
                status = {
                    "rag_status": "RED",
                    "is_tor": False,
                    "socks_reachable": False,
                    "control_reachable": False,
                    "control_error": f"SOCKS5 {cfg['socks_host']}:{cfg['socks_port']} unreachable.",
                    "hop_status": "Tor offline — no circuit hops.",
                    "outbound_ip": "",
                    "exit_nickname": "",
                    "exit_fingerprint": "",
                    "exit_country": "",
                    "exit_country_name": "",
                    "exit_city": "",
                    "exit_region": "",
                    "exit_lat": None,
                    "exit_lon": None,
                    "exit_asn": "",
                    "exit_location_label": "",
                    "latency_ms": None,
                    "bootstrap_pct": 0,
                    "circuit_count": 0,
                    "circuit_hops": [],
                    "strict_killswitch": cfg["strict_killswitch"],
                    "admin_clearnet_override": False,
                    "stream_isolation": cfg["stream_isolation"],
                    "transport_via_tor": False,
                    "transport_label": "Tor Disconnected (Kill-Switch Active)" if cfg["strict_killswitch"] else "Tor Unreachable",
                    "message": (
                        f"Tor SOCKS5h proxy ({cfg['socks_host']}:{cfg['socks_port']}) is unreachable. "
                        + ("Strict Kill-Switch is blocking all outbound transfers." if cfg["strict_killswitch"] else "Downloads paused.")
                    ),
                    "checked_at": checked_at,
                }
                self._save_status(status, trigger=trigger, force_audit=(trigger != "auto"))
                return status

            # SOCKS5 port is open -> run serialized multi-attempt verification through socks5h://
            is_tor, explicitly_not_tor, outbound_ip, latency_ms, probe_note = self._probe_via_socks(cfg)
            ctrl_meta = self._query_control_port(cfg, exit_ip=outbound_ip, via_tor=is_tor)
            bootstrap_pct = ctrl_meta["bootstrap_pct"]

            # If ControlPort confirms built Tor circuits (100% bootstrapped) and check.torproject.org only had a TLS hiccup
            if not is_tor and not explicitly_not_tor and ctrl_meta["control_reachable"] and (bootstrap_pct == 100 or ctrl_meta["circuit_count"] > 0):
                is_tor = True
                probe_note = "Verified via local Tor ControlPort (check.torproject.org TLS reset bypassed)."

            geo_meta = self._geolocate_exit_ip(
                exit_ip=outbound_ip,
                cfg=cfg,
                via_tor=is_tor,
                fallback_cc=ctrl_meta["exit_country"],
            )
            exit_country = ctrl_meta["exit_country"] or geo_meta["country_code"]
            if exit_country and not geo_meta["country_code"]:
                geo_meta["country_code"] = exit_country
                geo_meta = self._apply_offline_geo_fallback(geo_meta)

            if ctrl_meta.get("matched_exit_ip"):
                exit_nickname = (
                    ctrl_meta["exit_nickname"]
                    or geo_meta["nickname"]
                    or ("VerifiedTorExit" if is_tor else "")
                )
                exit_fingerprint = ctrl_meta["exit_fingerprint"] or geo_meta["fingerprint"]
            else:
                exit_nickname = (
                    geo_meta["nickname"]
                    or ctrl_meta["exit_nickname"]
                    or ("VerifiedTorExit" if is_tor else "")
                )
                exit_fingerprint = geo_meta["fingerprint"] or ctrl_meta["exit_fingerprint"]
                if ctrl_meta["circuit_hops"]:
                    exit_hop = ctrl_meta["circuit_hops"][-1]
                    if exit_nickname:
                        exit_hop["nickname"] = exit_nickname
                    if exit_fingerprint:
                        exit_hop["fingerprint"] = exit_fingerprint
                    if exit_country:
                        exit_hop["country"] = exit_country
                    if geo_meta.get("country_name"):
                        exit_hop["country_name"] = geo_meta["country_name"]

            latency_note = ""
            if is_tor:
                self._ever_verified_tor_daemon = True
                loc_suffix = f" [{geo_meta['location_label']}]" if geo_meta["location_label"] else ""
                lat_degraded, latency_note = self._evaluate_latency_degraded(latency_ms, cfg["high_latency_ms"])
                if bootstrap_pct is not None and bootstrap_pct < 100:
                    rag = "AMBER"
                    msg = f"Tor bootstrapping ({bootstrap_pct}%) — circuit active via {outbound_ip}{loc_suffix}."
                elif lat_degraded:
                    rag = "AMBER"
                    msg = f"Secured via Tor ({outbound_ip}{loc_suffix}). {latency_note}"
                else:
                    rag = "GREEN"
                    msg = probe_note or f"Secured via Tor network (Exit IP {outbound_ip}{loc_suffix}). Remote DNS (socks5h) verified."
            else:
                if bootstrap_pct is not None and 0 < bootstrap_pct < 100:
                    rag = "AMBER"
                    msg = f"Tor daemon is bootstrapping ({bootstrap_pct}%). Waiting for full circuit readiness."
                else:
                    rag = "RED"
                    msg = probe_note or "Outbound traffic could NOT be verified as routed over Tor. Kill-Switch engaged."

            status = {
                "rag_status": rag,
                "is_tor": is_tor,
                "socks_reachable": True,
                "control_reachable": ctrl_meta["control_reachable"],
                "control_error": ctrl_meta["control_error"],
                "hop_status": ctrl_meta["hop_status"],
                "outbound_ip": outbound_ip,
                "exit_nickname": exit_nickname,
                "exit_fingerprint": exit_fingerprint,
                "exit_country": exit_country,
                "exit_country_name": geo_meta["country_name"],
                "exit_city": geo_meta["city"],
                "exit_region": geo_meta["region"],
                "exit_lat": geo_meta["lat"],
                "exit_lon": geo_meta["lon"],
                "exit_asn": geo_meta["asn"],
                "exit_location_label": geo_meta["location_label"],
                "latency_ms": latency_ms,
                "high_latency_ms": cfg["high_latency_ms"],
                "latency_note": latency_note,
                "bootstrap_pct": bootstrap_pct if bootstrap_pct is not None else (100 if is_tor else 0),
                "circuit_count": ctrl_meta["circuit_count"],
                "circuit_hops": ctrl_meta["circuit_hops"],
                "strict_killswitch": cfg["strict_killswitch"],
                "admin_clearnet_override": False,
                "stream_isolation": cfg["stream_isolation"],
                "transport_via_tor": is_tor,
                "transport_label": "Traffic is routed through Tor" if is_tor else "Tor Unverified / Blocked",
                "message": msg,
                "checked_at": checked_at,
            }
            self._save_status(status, trigger=trigger, force_audit=(trigger != "auto"))
            return status

    def _save_status(self, status: dict, trigger: str = "auto", force_audit: bool = False) -> None:
        prev_rag = None
        with self._lock:
            if self._cached_status:
                prev_rag = self._cached_status.get("rag_status")
            self._cached_status = dict(status)
            self._last_probe_monotonic = time.monotonic()

        if force_audit or (prev_rag != status["rag_status"]):
            try:
                audit = TorAudit(
                    rag_status=status["rag_status"],
                    is_tor=bool(status["is_tor"]),
                    outbound_ip=status.get("outbound_ip", "") or "",
                    exit_nickname=status.get("exit_nickname", "") or "",
                    exit_fingerprint=status.get("exit_fingerprint", "") or "",
                    exit_country=status.get("exit_country", "") or "",
                    latency_ms=status.get("latency_ms"),
                    bootstrap_pct=status.get("bootstrap_pct"),
                    trigger=trigger,
                    message=(status.get("message", "") or "")[:250],
                )
                db.session.add(audit)
                db.session.commit()
            except Exception:
                db.session.rollback()

    def invalidate_cache(self) -> None:
        with self._lock:
            self._last_probe_monotonic = 0.0
            self._latency_samples.clear()
            self._latency_degraded = False
            self._last_latency_note = ""

    def probe_unauthenticated_exit_ip(self, isolation_key: str = "__unauthenticated__") -> str:
        """
        Probes the current outbound IP of a specific Tor SOCKS5 circuit (defaulting to unauthenticated
        or a TorPopupProxyBridge `raw_user:...` circuit) used by the Companion Extension popup.
        """
        cfg = self.get_tor_settings()
        if not self._check_tcp_reachable(cfg["socks_host"], cfg["socks_port"], timeout=1.2):
            return ""
        proxy_url = self.build_socks5h_url(isolation_key=isolation_key, cfg=cfg)
        sess = requests.Session()
        sess.proxies = {"http": proxy_url, "https": proxy_url}
        sess.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Connection": "close"})
        try:
            try:
                r = sess.get(TOR_CHECK_API_URL, timeout=10)
                if r.status_code == 200:
                    ip_val = str(r.json().get("IP") or "").strip()
                    if ip_val:
                        return ip_val
            except Exception:
                pass
            for fb_url in TOR_FALLBACK_IP_URLS:
                try:
                    r2 = sess.get(fb_url, timeout=8)
                    if r2.status_code == 200:
                        ip_val = str(r2.json().get("ip") or "").strip()
                        if ip_val:
                            return ip_val
                except Exception:
                    continue
        finally:
            sess.close()
        return ""

    def rotate_circuit_newnym(
        self,
        wait_for_newnym: bool = False,
        close_general_circuits: bool = False,
    ) -> dict:
        """
        Requests a fresh Tor exit circuit via Stem ControlPort (SIGNAL NEWNYM) if available,
        optionally waiting out Tor's <=10s NEWNYM cooldown and closing active GENERAL circuits
        (forcing persistent browser SOCKS5 connections onto a brand-new exit relay), AND
        increments the IsolateSOCKSAuth generation salt.
        """
        cfg = self.get_tor_settings()
        newnym_sent = False
        closed_circuits = 0
        control_note = ""

        with self._lock:
            self._circuit_salt += 1

        if self._check_tcp_reachable(cfg["control_host"], cfg["control_port"], timeout=1.2):
            try:
                from stem import Signal
                from stem.control import Controller

                ctrl_ip = self._resolve_control_host(cfg["control_host"])
                with Controller.from_port(address=ctrl_ip, port=cfg["control_port"]) as ctrl:
                    if cfg["control_password"]:
                        ctrl.authenticate(password=cfg["control_password"])
                    else:
                        ctrl.authenticate()

                    if not ctrl.is_newnym_available() and wait_for_newnym:
                        wait_s = min(10.5, max(0.4, float(ctrl.get_newnym_wait() or 0.0) + 0.3))
                        time.sleep(wait_s)

                    if close_general_circuits:
                        try:
                            for circ in list(ctrl.get_circuits()):
                                if getattr(circ, "purpose", "") == "GENERAL":
                                    try:
                                        ctrl.close_circuit(circ.id)
                                        closed_circuits += 1
                                    except Exception:
                                        pass
                        except Exception:
                            pass

                    if ctrl.is_newnym_available():
                        ctrl.signal(Signal.NEWNYM)
                        newnym_sent = True
                        control_note = (
                            f"NEWNYM accepted & {closed_circuits} old circuit(s) closed."
                            if closed_circuits
                            else "NEWNYM signal accepted by Tor ControlPort & stream isolation salt rotated."
                        )
                    else:
                        wait_s = ctrl.get_newnym_wait()
                        control_note = (
                            f"Closed {closed_circuits} active circuit(s) (NEWNYM cooldown {int(wait_s)}s)."
                            if closed_circuits
                            else f"ControlPort NEWNYM cooldown ({int(wait_s)}s); rotated SOCKS5h stream isolation credentials."
                        )
            except Exception as exc:
                control_note = f"ControlPort NEWNYM unavailable ({exc}); rotated SOCKS5h stream isolation credentials."
        else:
            control_note = "Rotated SOCKS5h stream isolation credentials to request a fresh Tor circuit."

        status = self.probe_tor_connection(force=True, trigger="newnym")
        status["newnym_sent"] = newnym_sent or (closed_circuits > 0)
        status["closed_circuits"] = closed_circuits
        status["rotation_note"] = control_note
        return status

    def ensure_download_transport(self, isolation_key: str | None = None) -> dict:
        """
        Validates whether an outbound HTTP/media download or LinkGrabber probe may proceed.
        Returns {"via_tor": bool, "proxy_url": str | None, "transport_label": str, "exit_ip": str}.
        Raises TorKillSwitchError if Tor is RED/unverified and Admin Clearnet Override is OFF.
        """
        cfg = self.get_tor_settings()
        if cfg["admin_clearnet_override"]:
            return {
                "via_tor": False,
                "proxy_url": None,
                "transport_label": "Traffic is NOT protected by Tor",
                "exit_ip": "Clearnet",
            }

        status = self.probe_tor_connection(force=False, trigger="auto")
        if status["rag_status"] == "RED" or not status["is_tor"]:
            if cfg["strict_killswitch"] or not status["socks_reachable"]:
                raise TorKillSwitchError(
                    status.get("message")
                    or "Strict Tor Kill-Switch active: Tor circuit is not verified."
                )

        proxy_url = self.build_socks5h_url(isolation_key=isolation_key, cfg=cfg)
        return {
            "via_tor": True,
            "proxy_url": proxy_url,
            "transport_label": "Traffic is routed through Tor",
            "exit_ip": status.get("outbound_ip", ""),
        }

    def build_http_session(
        self,
        isolation_key: str | None = None,
        extra_headers: dict | None = None,
    ) -> tuple[requests.Session, dict]:
        """Returns (requests.Session configured with Tor socks5h or clearnet override, transport_meta)."""
        transport = self.ensure_download_transport(isolation_key=isolation_key)
        sess = requests.Session()
        sess.headers.update({"User-Agent": DEFAULT_USER_AGENT})
        if extra_headers:
            sess.headers.update(extra_headers)
        if transport["proxy_url"]:
            sess.proxies = {
                "http": transport["proxy_url"],
                "https": transport["proxy_url"],
            }
        return sess, transport

    def evaluate_remote_transfer_routing(self, host: str) -> dict:
        """
        Determines routing & transport security badge for SFTP / FTPS / FTP connections:
        - Private RFC1918 LAN IPs (e.g. 192.168.x.x): allowed directly ONLY if Admin enabled
          `allow_lan_direct_transfer`, explicitly labeled "Traffic is not protected by Tor (Direct LAN)".
        - Public internet hosts or .onion addresses: routed through Tor SOCKS5h by default
          (labeled "Traffic is routed through Tor"), unless Admin Clearnet Override is enabled.
        """
        cleaned_host = (host or "").strip()
        if not cleaned_host:
            raise ValueError("Remote server host is required.")

        if is_private_lan_host(cleaned_host):
            allow_lan = Setting.get_bool("allow_lan_direct_transfer", True)
            if not allow_lan:
                raise TorKillSwitchError(
                    "Direct connections to private LAN hosts are disabled by the Administrator."
                )
            return {
                "via_tor": False,
                "is_lan": True,
                "transport_label": "Traffic is not protected by Tor (Direct LAN)",
                "socks_host": None,
                "socks_port": None,
            }

        cfg = self.get_tor_settings()
        if cfg["admin_clearnet_override"] and not cleaned_host.lower().endswith(".onion"):
            return {
                "via_tor": False,
                "is_lan": False,
                "transport_label": "Traffic is not protected by Tor (Admin Clearnet Override)",
                "socks_host": None,
                "socks_port": None,
            }

        status = self.probe_tor_connection(force=False, trigger="auto")
        if status["rag_status"] == "RED" or not status["is_tor"]:
            raise TorKillSwitchError(
                "Strict Tor Kill-Switch blocked remote connection: Tor network is not verified."
            )

        return {
            "via_tor": True,
            "is_lan": False,
            "transport_label": "Traffic is routed through Tor",
            "socks_host": cfg["socks_host"],
            "socks_port": cfg["socks_port"],
        }

    def open_routed_socket(self, target_host: str, target_port: int, timeout: float = 20.0) -> tuple[socket.socket, dict]:
        """Creates a connected TCP socket either tunnelled over Tor SOCKS5h (rdns=True) or direct LAN."""
        try:
            routing = self.evaluate_remote_transfer_routing(target_host)
        except TorKillSwitchError as exc:
            self.record_subsystem_event("sftp", ok=False, via_tor=False, error=str(exc))
            raise

        if routing["via_tor"]:
            iso_user = f"tlsftp_g{self._circuit_salt}"
            sock = socks.socksocket()
            sock.set_proxy(
                proxy_type=socks.SOCKS5,
                addr=routing["socks_host"],
                port=routing["socks_port"],
                rdns=True,
                username=iso_user,
                password="torloader",
            )
            sock.settimeout(timeout)
            try:
                sock.connect((target_host, int(target_port)))
                self.record_subsystem_event(
                    "sftp",
                    ok=True,
                    via_tor=True,
                    isolation_key=iso_user,
                    detail=f"Connected to {target_host}:{target_port} via Tor SOCKS5h.",
                    mode="isolated",
                )
                return sock, routing
            except Exception as exc:
                try:
                    sock.close()
                except OSError:
                    pass
                if is_tor_transport_error(exc):
                    self.record_subsystem_event(
                        "sftp",
                        ok=False,
                        via_tor=False,
                        isolation_key=iso_user,
                        error=f"SOCKS5h connect error: {exc}",
                        mode="isolated",
                    )
                raise

        sock = socket.create_connection((target_host, int(target_port)), timeout=timeout)
        if routing.get("is_lan"):
            self.record_subsystem_event(
                "sftp",
                ok=True,
                via_tor=False,
                detail=f"Intentional Direct LAN connection ({target_host}:{target_port}).",
                mode="direct_lan",
            )
        else:
            self.record_subsystem_event(
                "sftp",
                ok=True,
                via_tor=False,
                detail=f"Admin Clearnet Override active ({target_host}:{target_port}).",
                mode="clearnet_override",
            )
        return sock, routing


tor_service = TorService()
