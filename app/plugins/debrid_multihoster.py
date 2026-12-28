"""
TorLoader Plugin - Multi-Hoster Debrid Bridge (Real-Debrid, AllDebrid, TorBox, Premiumize, Debrid-Link)
Unlocks 100+ commercial One-Click Hosters (Rapidgator, Nitroflare, Katfile, Turbobit,
DDownload, Keep2Share, Filefactory, 1fichier, Mega, etc.) over Tor SOCKS5h using
either the user's personal encrypted Debrid token or an Admin shared fallback token.
Dynamically syncs live supported hoster domains every 6 hours strictly over Tor.
"""
import threading
import time
from urllib.parse import urlparse

from flask import current_app, has_app_context
import requests

from app.plugins.base import BaseHosterPlugin, PluginResolvedLink, filename_from_url, guess_package_name

ALL_DEBRID_PROVIDERS = ("real_debrid", "alldebrid", "torbox", "premiumize", "debrid_link")

COMMERCIAL_OCH_DOMAINS = (
    "rapidgator.net",
    "rg.to",
    "nitroflare.com",
    "katfile.com",
    "turbobit.net",
    "ddownload.com",
    "ddl.to",
    "k2s.cc",
    "keep2share.cc",
    "filefactory.com",
    "1fichier.com",
    "alfafile.net",
    "hitfile.net",
    "filer.net",
    "uploadgig.com",
    "mega.nz",
    "mega.co.nz",
    "mediafire.com",
    "uptobox.com",
    "send.cm",
    "clicknupload.space",
    "clicknupload.click",
    "clicknupload.download",
    "clicknupload.link",
    "clicknupload.name",
    "clicknupload.vip",
    "clicknupload.org",
    "clickndownload.click",
    "clickndownload.space",
    "clickndownload.link",
    "clickndownload.org",
    "rapidrar.cr",
    "rapidrar.com",
    "mexashare.com",
    "fikper.com",
    "filejoker.net",
    "tezfiles.com",
    "hexupload.net",
    "drop.download",
)

_SYNC_TTL_SECONDS = 6 * 3600


def _normalize_domain(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if "://" in val:
        val = (urlparse(val).hostname or "").lower()
    val = val.split("/")[0].lstrip("*.").strip()
    if val.startswith("www."):
        val = val[4:]
    if "." in val and " " not in val and len(val) <= 120:
        return val
    return ""


class DebridMultiHosterPlugin(BaseHosterPlugin):
    plugin_id = "debrid_multihoster"
    name = "Multi-Hoster Debrid Bridge (100+ OCHs)"
    version = "1.2.0"
    category = "debrid"
    priority = 95
    description = (
        "Resolves commercial One-Click Hosters (Rapidgator, Nitroflare, Katfile, Turbobit, "
        "DDownload, Keep2Share, 1fichier, Mega, etc.) through Real-Debrid, AllDebrid, TorBox, "
        "Premiumize.me, or Debrid-Link APIs over Tor with live dynamic /hosts domain sync."
    )
    supported_domains = list(COMMERCIAL_OCH_DOMAINS)
    config_schema = [
        {
            "key": "preferred_provider",
            "label": "Preferred Debrid Provider Order",
            "type": "select",
            "options": list(ALL_DEBRID_PROVIDERS),
            "default": "real_debrid",
        },
        {
            "key": "dynamic_host_sync",
            "label": "Auto-Sync Supported Domains from Provider /hosts APIs (6h TTL over Tor)",
            "type": "bool",
            "default": True,
        },
    ]
    shared_secret_schema = [
        {"key": "real_debrid_token", "label": "Shared Fallback Real-Debrid API Token"},
        {"key": "alldebrid_token", "label": "Shared Fallback AllDebrid API Key"},
        {"key": "torbox_token", "label": "Shared Fallback TorBox API Key"},
        {"key": "premiumize_token", "label": "Shared Fallback Premiumize.me API Key"},
        {"key": "debrid_link_token", "label": "Shared Fallback Debrid-Link API Key"},
    ]

    def __init__(self) -> None:
        self._domain_lock = threading.RLock()
        self._dynamic_domains: set[str] = set()
        self._last_sync_at: float = 0.0
        self._sync_in_flight: bool = False
        self.supported_domains = list(COMMERCIAL_OCH_DOMAINS)

    def _get_available_tokens(self, context: dict) -> list[tuple[str, str]]:
        """Returns ordered list of (provider, token) prioritizing user's personal vault over Admin fallback."""
        user_creds = context.get("credentials", {})
        shared = context.get("shared_secrets", {})
        preferred = context.get("plugin_config", {}).get("preferred_provider", "real_debrid")
        order = [preferred] + [p for p in ALL_DEBRID_PROVIDERS if p != preferred]

        tokens = []
        for prov in order:
            u_tok = (user_creds.get(prov) or {}).get("secret", "").strip()
            if u_tok:
                tokens.append((prov, u_tok))
                continue
            s_tok = str(shared.get(f"{prov}_token", "")).strip()
            if s_tok:
                tokens.append((prov, s_tok))
        return tokens

    def get_all_supported_domains(self) -> set[str]:
        with self._domain_lock:
            return set(COMMERCIAL_OCH_DOMAINS) | set(self._dynamic_domains)

    def sync_supported_domains(
        self,
        session: requests.Session,
        context: dict,
        force: bool = False,
    ) -> list[str]:
        """Fetches live supported OCH domains over Tor from configured Debrid providers (6h cache)."""
        now = time.time()
        with self._domain_lock:
            if not force and self._last_sync_at and (now - self._last_sync_at) < _SYNC_TTL_SECONDS:
                return sorted(self.get_all_supported_domains())

        discovered: set[str] = set()
        tokens = self._get_available_tokens(context)
        if not tokens:
            return sorted(self.get_all_supported_domains())

        for provider, token in tokens:
            try:
                if provider == "real_debrid":
                    r = session.get("https://api.real-debrid.com/rest/1.0/hosts/domains", timeout=15)
                    if r.status_code == 200 and isinstance(r.json(), list):
                        for item in r.json():
                            d = _normalize_domain(item)
                            if d:
                                discovered.add(d)

                elif provider == "alldebrid":
                    r = session.get(
                        "https://api.alldebrid.com/v4/hosts/domains",
                        params={"agent": "TorLoader"},
                        timeout=15,
                    )
                    if r.status_code == 200:
                        data = (r.json() or {}).get("data") or {}
                        for item in (data.get("hosts") or []) + (data.get("streams") or []):
                            d = _normalize_domain(item)
                            if d:
                                discovered.add(d)

                elif provider == "torbox":
                    r = session.get(
                        "https://api.torbox.app/v1/api/webdl/hosters",
                        headers={"Authorization": f"Bearer {token}"},
                        timeout=15,
                    )
                    if r.status_code == 200:
                        items = (r.json() or {}).get("data") or []
                        for item in items:
                            if isinstance(item, str):
                                d = _normalize_domain(item)
                                if d:
                                    discovered.add(d)
                            elif isinstance(item, dict):
                                raw_list = item.get("domains") or ([item.get("domain")] if item.get("domain") else [])
                                for dom in raw_list:
                                    d = _normalize_domain(dom)
                                    if d:
                                        discovered.add(d)

                elif provider == "premiumize":
                    r = session.get(
                        "https://www.premiumize.me/api/services/list",
                        params={"apikey": token},
                        timeout=15,
                    )
                    if r.status_code == 200:
                        payload = r.json() or {}
                        for key in ("directdl", "cache", "fairusefactor"):
                            val = payload.get(key)
                            if isinstance(val, list):
                                for item in val:
                                    d = _normalize_domain(item)
                                    if d:
                                        discovered.add(d)
                            elif isinstance(val, dict):
                                for k in val.keys():
                                    d = _normalize_domain(k)
                                    if d:
                                        discovered.add(d)
                        aliases = payload.get("aliases") or {}
                        if isinstance(aliases, dict):
                            for k, arr in aliases.items():
                                dk = _normalize_domain(k)
                                if dk:
                                    discovered.add(dk)
                                if isinstance(arr, list):
                                    for a in arr:
                                        da = _normalize_domain(a)
                                        if da:
                                            discovered.add(da)

                elif provider == "debrid_link":
                    r = session.get("https://debrid-link.com/api/v2/downloader/domains", timeout=15)
                    if r.status_code == 200:
                        vals = (r.json() or {}).get("value") or []
                        for item in vals:
                            d = _normalize_domain(item)
                            if d:
                                discovered.add(d)
            except Exception:
                continue

        with self._domain_lock:
            if discovered:
                self._dynamic_domains.update(discovered)
            self._last_sync_at = time.time()
            merged = sorted(set(COMMERCIAL_OCH_DOMAINS) | self._dynamic_domains)
            self.supported_domains = merged
            return merged

    def _maybe_schedule_background_sync(self, context: dict) -> None:
        if not context.get("plugin_config", {}).get("dynamic_host_sync", True):
            return
        if has_app_context() and current_app.config.get("TESTING"):
            return
        now = time.time()
        with self._domain_lock:
            if self._sync_in_flight or (self._last_sync_at and (now - self._last_sync_at) < _SYNC_TTL_SECONDS):
                return
            self._sync_in_flight = True

        app_obj = current_app._get_current_object() if has_app_context() else None

        def _worker():
            try:
                if app_obj is not None:
                    with app_obj.app_context():
                        from app.services.tor_service import tor_service

                        session, _ = tor_service.build_http_session(isolation_key="debrid_hosts_sync")
                        try:
                            self.sync_supported_domains(session, context, force=True)
                        finally:
                            session.close()
            except Exception:
                pass
            finally:
                with self._domain_lock:
                    self._sync_in_flight = False

        t = threading.Thread(target=_worker, name="DebridHostsSync", daemon=True)
        t.start()

    def can_handle(self, url: str, context: dict) -> bool:
        tokens = self._get_available_tokens(context)
        if not tokens:
            return False
        self._maybe_schedule_background_sync(context)
        host = (urlparse(url or "").hostname or "").lower()
        if not host:
            return False
        all_domains = self.get_all_supported_domains()
        return any(host == d or host.endswith("." + d) for d in all_domains)

    def _unrestrict_link(self, url: str, session: requests.Session, context: dict) -> dict:
        pw = context.get("link_password", "") or ""
        last_err = "No active Debrid token succeeded"
        for provider, token in self._get_available_tokens(context):
            try:
                if provider == "real_debrid":
                    resp = session.post(
                        "https://api.real-debrid.com/rest/1.0/unrestrict/link",
                        headers={"Authorization": f"Bearer {token}"},
                        data={"link": url, "password": pw} if pw else {"link": url},
                        timeout=20,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        return {
                            "ok": True,
                            "provider": "Real-Debrid",
                            "download_url": data.get("download", ""),
                            "filename": data.get("filename") or filename_from_url(url),
                            "filesize": int(data["filesize"]) if str(data.get("filesize", "")).isdigit() else None,
                        }
                    last_err = f"Real-Debrid HTTP {resp.status_code}"

                elif provider == "alldebrid":
                    params = {"agent": "TorLoader", "apikey": token, "link": url}
                    if pw:
                        params["password"] = pw
                    resp = session.get("https://api.alldebrid.com/v4/link/unlock", params=params, timeout=20)
                    if resp.status_code == 200:
                        payload = resp.json()
                        if payload.get("status") == "success":
                            info = payload.get("data", {})
                            return {
                                "ok": True,
                                "provider": "AllDebrid",
                                "download_url": info.get("link", ""),
                                "filename": info.get("filename") or filename_from_url(url),
                                "filesize": int(info["filesize"]) if str(info.get("filesize", "")).isdigit() else None,
                            }
                    last_err = "AllDebrid unlock failed"

                elif provider == "torbox":
                    create_resp = session.post(
                        "https://api.torbox.app/v1/api/webdl/createwebdownload",
                        headers={"Authorization": f"Bearer {token}"},
                        data={"link": url, "password": pw} if pw else {"link": url},
                        timeout=20,
                    )
                    if create_resp.status_code == 200 and create_resp.json().get("success"):
                        web_id = (create_resp.json().get("data") or {}).get("webdownload_id")
                        dl_resp = session.get(
                            "https://api.torbox.app/v1/api/webdl/requestdl",
                            params={"token": token, "web_id": web_id},
                            timeout=20,
                        )
                        if dl_resp.status_code == 200 and dl_resp.json().get("data"):
                            dl_link = dl_resp.json()["data"]
                            return {
                                "ok": True,
                                "provider": "TorBox",
                                "download_url": dl_link,
                                "filename": filename_from_url(dl_link, filename_from_url(url)),
                                "filesize": None,
                            }
                    last_err = "TorBox unlock failed"

                elif provider == "premiumize":
                    form = {"src": url}
                    if pw:
                        form["password"] = pw
                    resp = session.post(
                        "https://www.premiumize.me/api/transfer/directdl",
                        params={"apikey": token},
                        data=form,
                        timeout=20,
                    )
                    if resp.status_code == 200:
                        payload = resp.json() or {}
                        if payload.get("status") == "success":
                            dl_link = payload.get("location") or ""
                            fname = payload.get("filename") or ""
                            fsize = payload.get("filesize")
                            if not dl_link and isinstance(payload.get("content"), list) and payload["content"]:
                                first = payload["content"][0]
                                dl_link = first.get("link") or first.get("stream_link") or ""
                                fname = fname or first.get("path") or ""
                                fsize = fsize or first.get("size")
                            if dl_link:
                                return {
                                    "ok": True,
                                    "provider": "Premiumize.me",
                                    "download_url": dl_link,
                                    "filename": fname.split("/")[-1] if fname else filename_from_url(dl_link, filename_from_url(url)),
                                    "filesize": int(fsize) if str(fsize or "").isdigit() else None,
                                }
                    last_err = f"Premiumize HTTP {resp.status_code}"

                elif provider == "debrid_link":
                    form = {"url": url}
                    if pw:
                        form["password"] = pw
                    resp = session.post(
                        "https://debrid-link.com/api/v2/downloader/add",
                        headers={"Authorization": f"Bearer {token}"},
                        data=form,
                        timeout=20,
                    )
                    if resp.status_code == 200:
                        payload = resp.json() or {}
                        if payload.get("success"):
                            val = payload.get("value")
                            if isinstance(val, list) and val:
                                val = val[0]
                            if isinstance(val, dict) and val.get("downloadUrl"):
                                dl_link = val["downloadUrl"]
                                return {
                                    "ok": True,
                                    "provider": "Debrid-Link",
                                    "download_url": dl_link,
                                    "filename": val.get("name") or filename_from_url(dl_link, filename_from_url(url)),
                                    "filesize": int(val["size"]) if str(val.get("size", "")).isdigit() else None,
                                }
                    last_err = f"Debrid-Link HTTP {resp.status_code}"
            except Exception as exc:
                last_err = f"{provider}: {type(exc).__name__}"
        return {"ok": False, "error": last_err}

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        res = self._unrestrict_link(url, session, context)
        if res.get("ok"):
            fname = res["filename"]
            return [
                PluginResolvedLink(
                    url=url,
                    resolved_url=res["download_url"],
                    filename=fname,
                    file_size_bytes=res.get("filesize"),
                    availability="online",
                    package_name=context.get("package_name") or guess_package_name(fname),
                    plugin_id=self.plugin_id,
                    plugin_name=f"{self.name} ({res['provider']})",
                    status_note=f"Unlocked via {res['provider']}",
                )
            ]

        fname = filename_from_url(url)
        return [
            PluginResolvedLink(
                url=url,
                filename=fname,
                availability="unverified",
                package_name=context.get("package_name") or guess_package_name(fname),
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                status_note=res.get("error", "Debrid unlock deferred"),
            )
        ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        res = self._unrestrict_link(url, session, context)
        if not res.get("ok") or not res.get("download_url"):
            raise RuntimeError(res.get("error") or "Debrid link unlock failed")
        return res["download_url"], {}, res.get("filename")
