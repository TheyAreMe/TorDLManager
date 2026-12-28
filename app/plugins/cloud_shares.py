"""
TorLoader Plugin - Cloud Storage Share Resolver
Resolves Google Drive (including large-file virus-scan confirmation), Dropbox,
OneDrive / SharePoint, and GitHub / GitLab release & raw asset links over Tor.
"""
import base64
import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import requests

from app.plugins.base import (
    BaseHosterPlugin,
    PluginResolvedLink,
    filename_from_url,
    guess_package_name,
    parse_content_disposition_filename,
)

GDRIVE_ID_RE = re.compile(r"(?:/file/d/|/d/|[?&]id=)([A-Za-z0-9_-]{15,64})")


class CloudSharesPlugin(BaseHosterPlugin):
    plugin_id = "cloud_shares"
    name = "Cloud Shares (GDrive, Dropbox, OneDrive)"
    version = "1.0.0"
    category = "cloud"
    priority = 85
    description = (
        "Resolves direct binary streams for Google Drive (including large-file confirmation), "
        "Dropbox (?dl=1), Microsoft OneDrive / 1drv.ms shares, and GitHub/GitLab raw links."
    )
    supported_domains = [
        "drive.google.com",
        "docs.google.com",
        "dropbox.com",
        "dl.dropboxusercontent.com",
        "onedrive.live.com",
        "1drv.ms",
        "github.com",
        "gitlab.com",
    ]

    def can_handle(self, url: str, context: dict) -> bool:
        host = (urlparse(url or "").hostname or "").lower()
        if any(
            host == d or host.endswith("." + d)
            for d in ("drive.google.com", "docs.google.com", "dropbox.com", "onedrive.live.com", "1drv.ms")
        ):
            return True
        if host in ("github.com", "www.github.com") and "/blob/" in (url or ""):
            return True
        if host in ("gitlab.com", "www.gitlab.com") and "/-/blob/" in (url or ""):
            return True
        return False

    def _transform_url(self, url: str) -> str:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        # Dropbox -> force dl=1
        if "dropbox.com" in host:
            qs = parse_qs(parsed.query)
            qs["dl"] = ["1"]
            new_query = urlencode(qs, doseq=True)
            return urlunparse(parsed._replace(query=new_query))

        # GitHub blob -> raw
        if host in ("github.com", "www.github.com") and "/blob/" in parsed.path:
            return url.replace("github.com/", "raw.githubusercontent.com/").replace("/blob/", "/")

        # GitLab blob -> raw
        if host in ("gitlab.com", "www.gitlab.com") and "/-/blob/" in parsed.path:
            return url.replace("/-/blob/", "/-/raw/")

        # Google Drive -> usercontent confirm=t download endpoint
        if "drive.google.com" in host or "docs.google.com" in host:
            m = GDRIVE_ID_RE.search(url)
            if m:
                fid = m.group(1)
                return f"https://drive.usercontent.google.com/download?id={fid}&export=download&confirm=t"

        # OneDrive -> append download=1 or shares API
        if "1drv.ms" in host or "onedrive.live.com" in host:
            b64 = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
            return f"https://api.onedrive.com/v1.0/shares/u!{b64}/root/content"

        return url

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        direct_url = self._transform_url(url)
        fname = filename_from_url(url, fallback="cloud_share.bin")
        size_bytes = None
        availability = "unverified"
        note = "Cloud Share Resolved"

        try:
            resp = session.get(
                direct_url,
                stream=True,
                allow_redirects=True,
                timeout=16,
                headers={"Range": "bytes=0-0"},
            )
            if 200 <= resp.status_code < 400:
                availability = "online"
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                fname = cd_name or filename_from_url(resp.url or direct_url, fallback=fname)
                cr = resp.headers.get("Content-Range", "")
                if "/" in cr and cr.split("/")[-1].strip().isdigit():
                    size_bytes = int(cr.split("/")[-1].strip())
                elif resp.headers.get("Content-Length", "").isdigit():
                    cl = int(resp.headers["Content-Length"])
                    if resp.status_code != 206 or cl > 1:
                        size_bytes = cl
            elif resp.status_code in (404, 410):
                availability = "offline"
                note = f"HTTP {resp.status_code}"
            resp.close()
        except Exception as exc:
            note = f"Probe deferred ({type(exc).__name__})"

        return [
            PluginResolvedLink(
                url=url,
                resolved_url=direct_url,
                filename=fname,
                file_size_bytes=size_bytes,
                availability=availability,
                package_name=context.get("package_name") or guess_package_name(fname, "Cloud Share"),
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                status_note=note,
            )
        ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        return self._transform_url(url), {}, None
