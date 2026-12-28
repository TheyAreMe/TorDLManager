"""
TorLoader Plugin - Universal Resumable HTTP/HTTPS & .onion Direct Downloader
"""
from urllib.parse import urlparse
import requests

from app.plugins.base import (
    BasePlugin,
    PluginResolvedLink,
    filename_from_url,
    guess_package_name,
    parse_content_disposition_filename,
)


class DirectHttpPlugin(BasePlugin):
    plugin_id = "direct_http"
    name = "Direct HTTP/HTTPS & .onion"
    version = "1.0.0"
    category = "core"
    priority = 10
    description = (
        "Universal resumable HTTP/HTTPS and Tor .onion v3 file downloader with "
        "Range header resume, Content-Disposition parsing, and Basic Auth support."
    )
    supported_domains = ["http://*", "https://*", "*.onion"]
    config_schema = [
        {"key": "custom_user_agent", "label": "Custom User-Agent (optional)", "type": "text", "default": ""},
        {"key": "verify_tls", "label": "Verify SSL/TLS Certificates", "type": "bool", "default": True},
    ]

    def can_handle(self, url: str, context: dict) -> bool:
        parsed = urlparse(url or "")
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        cfg = context.get("plugin_config", {})
        verify_tls = cfg.get("verify_tls", True)
        headers = {}
        if cfg.get("custom_user_agent"):
            headers["User-Agent"] = str(cfg["custom_user_agent"])

        fname = filename_from_url(url)
        size_bytes = None
        availability = "unverified"
        resolved_url = url
        note = ""

        try:
            resp = session.head(url, allow_redirects=True, timeout=15, headers=headers, verify=verify_tls)
            if resp.status_code in (405, 403, 400) or "content-length" not in {k.lower() for k in resp.headers}:
                resp.close()
                resp = session.get(
                    url,
                    stream=True,
                    allow_redirects=True,
                    timeout=15,
                    headers={**headers, "Range": "bytes=0-0"},
                    verify=verify_tls,
                )

            resolved_url = resp.url or url
            if 200 <= resp.status_code < 400:
                availability = "online"
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                fname = cd_name or filename_from_url(resolved_url, fallback=fname)

                cr = resp.headers.get("Content-Range", "")
                if "/" in cr:
                    total_part = cr.split("/")[-1].strip()
                    if total_part.isdigit():
                        size_bytes = int(total_part)
                if size_bytes is None:
                    cl = resp.headers.get("Content-Length", "")
                    if cl.isdigit():
                        val = int(cl)
                        if resp.status_code != 206 or val > 1:
                            size_bytes = val
                ctype = resp.headers.get("Content-Type", "").split(";")[0].strip()
                note = f"HTTP {resp.status_code}" + (f" • {ctype}" if ctype else "")
            elif resp.status_code in (404, 410):
                availability = "offline"
                note = f"HTTP {resp.status_code} Not Found"
            else:
                availability = "unverified"
                note = f"HTTP {resp.status_code}"
            resp.close()
        except Exception as exc:
            availability = "unverified"
            note = f"Probe deferred ({type(exc).__name__})"

        return [
            PluginResolvedLink(
                url=url,
                resolved_url=resolved_url,
                filename=fname,
                file_size_bytes=size_bytes,
                availability=availability,
                package_name=context.get("package_name") or guess_package_name(fname),
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                extra_headers=headers,
                status_note=note,
            )
        ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        cfg = context.get("plugin_config", {})
        headers = {}
        if cfg.get("custom_user_agent"):
            headers["User-Agent"] = str(cfg["custom_user_agent"])
        return url, headers, None
