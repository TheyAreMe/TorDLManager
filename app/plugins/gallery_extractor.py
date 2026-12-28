"""
TorLoader Plugins - Gallery Extractor (gallery-dl), Deep HTML/Open-Directory Scraper,
and Batch Container / Manifest Parser (.txt, .m3u, .m3u8, .sha256, .dlc/CNL payloads)
"""
from functools import lru_cache
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests

from app.plugins.base import (
    BaseDecrypterPlugin,
    BasePlugin,
    PluginResolvedLink,
    filename_from_url,
    guess_package_name,
)
from app.services.storage_service import sanitize_filename

GALLERY_DOMAINS = (
    "imgur.com",
    "flickr.com",
    "deviantart.com",
    "artstation.com",
    "pixiv.net",
    "danbooru.donmai.us",
    "pinterest.com",
    "tumblr.com",
    "cyberdrop.me",
    "bunkr.si",
    "bunkr.is",
)


@lru_cache(maxsize=2048)
def _matches_gallery_dl_site(url: str) -> bool:
    try:
        from gallery_dl import extractor as gdl_extractor
        ex = gdl_extractor.find(url)
        if ex is None:
            return False
        cat = str(getattr(ex, "category", "") or "").lower()
        return cat not in ("", "directlink", "generic", "noop")
    except Exception:
        return False


class GalleryExtractorPlugin(BasePlugin):
    plugin_id = "gallery_extractor"
    name = "Gallery & Album Extractor (gallery-dl)"
    version = "1.0.0"
    category = "media"
    priority = 70
    description = (
        "Extracts multi-image albums, galleries, and cyberlocker collections via gallery-dl "
        "routed through Tor SOCKS5h."
    )
    supported_domains = list(GALLERY_DOMAINS)

    def is_dependency_available(self) -> tuple[bool, str]:
        try:
            import gallery_dl  # noqa: F401
            return True, "gallery-dl ready"
        except ImportError:
            return False, "gallery-dl not installed"

    def can_handle(self, url: str, context: dict) -> bool:
        ok, _ = self.is_dependency_available()
        if not ok:
            return False
        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        host = (parsed.hostname or "").lower()
        if any(host == d or host.endswith("." + d) for d in GALLERY_DOMAINS):
            return True
        path_low = (parsed.path or "").lower()
        if path_low in ("", "/") and not parsed.query:
            return False
        return _matches_gallery_dl_site(url)

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        host = (urlparse(url).hostname or "gallery").lower()
        pkg = context.get("package_name") or f"Gallery_{host.split('.')[0]}"
        fname = sanitize_filename(filename_from_url(url, "gallery_item"))
        return [
            PluginResolvedLink(
                url=url,
                filename=fname,
                availability="online",
                package_name=pkg,
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                status_note="Gallery Album Queued via gallery-dl",
            )
        ]

    def custom_download(
        self,
        item_ctx: dict,
        transport: dict,
        dest_dir: Path,
        progress_cb,
        cancel_check_cb,
    ) -> Path | None:
        import gallery_dl
        from gallery_dl import config as gdl_config, job as gdl_job

        dest_dir.mkdir(parents=True, exist_ok=True)
        gdl_config.clear()
        gdl_config.set(("extractor",), "base-directory", str(dest_dir))
        gdl_config.set(("extractor",), "directory", [])
        if transport.get("proxy_url"):
            gdl_config.set(("extractor",), "proxy", transport["proxy_url"])

        dl_job = gdl_job.DownloadJob(item_ctx["url"])
        dl_job.run()

        files = [p for p in dest_dir.iterdir() if p.is_file() and p.name != ".gitkeep"]
        if files:
            newest = max(files, key=lambda p: p.stat().st_mtime)
            tot = sum(p.stat().st_size for p in files)
            progress_cb(tot, tot, 0)
            return newest
        raise RuntimeError("gallery-dl completed without downloading media files.")
