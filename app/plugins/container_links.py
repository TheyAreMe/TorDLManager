"""
TorLoader Plugin - Batch Link-List, .m3u/.m3u8, .metalink/.meta4 & .rss/.atom Container Parser
Includes obfuscated URL de-fanging (hxxp://, h**p://, [.]).
"""
import re
from urllib.parse import urljoin, urlparse
import defusedxml.ElementTree as DET
import requests

from app.plugins.base import BaseDecrypterPlugin, PluginResolvedLink, filename_from_url, guess_package_name

# Matches normal http(s):// as well as forum-defanged hxxp(s):// and h**p(s)://
OBFUSCATED_URL_RE = re.compile(r"(?:https?|hxxps?|h\*\*ps?)://[^\s<>\"'`]+", re.IGNORECASE)


def deobfuscate_url(raw_url: str) -> str:
    s = (raw_url or "").strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = re.sub(r"^h\*\*ps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^h\*\*p://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".")
    s = s.rstrip(".,;)]}")
    return s


def extract_urls_from_text(raw_text: str) -> list[str]:
    if not raw_text:
        return []
    seen = set()
    urls = []
    for match in OBFUSCATED_URL_RE.findall(raw_text):
        cleaned = deobfuscate_url(match)
        parsed = urlparse(cleaned)
        if parsed.scheme in ("http", "https") and parsed.netloc and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def parse_metalink_xml(xml_text: str, default_pkg: str = "Metalink") -> list[PluginResolvedLink]:
    """Parses RFC 5854 Metalink v4 (.meta4) and v3 (.metalink) XML download manifests."""
    out: list[PluginResolvedLink] = []
    try:
        root = DET.fromstring(xml_text.encode("utf-8", errors="ignore"))
    except Exception:
        return out

    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()

    for elem in root.iter():
        if _local(elem.tag) != "file":
            continue
        fname = (elem.attrib.get("name") or "").strip()
        fsize = None
        checksum = ""
        best_url = ""
        for child in elem.iter():
            ltag = _local(child.tag)
            txt = (child.text or "").strip()
            if ltag == "size" and txt.isdigit():
                fsize = int(txt)
            elif ltag == "hash" and txt and not checksum:
                htype = (child.attrib.get("type") or "sha256").lower()
                checksum = f"{htype}:{txt}"
            elif ltag == "url" and txt.startswith(("http://", "https://")) and not best_url:
                best_url = txt
        if best_url:
            clean_name = fname or filename_from_url(best_url)
            out.append(
                PluginResolvedLink(
                    url=best_url,
                    resolved_url=best_url,
                    filename=clean_name,
                    file_size_bytes=fsize,
                    availability="online",
                    package_name=default_pkg,
                    plugin_id="direct_http",
                    plugin_name="Metalink Container",
                    checksum_expected=checksum,
                    status_note="Extracted from Metalink manifest",
                )
            )
    return out


def parse_rss_atom_xml(xml_text: str, default_pkg: str = "Feed") -> list[PluginResolvedLink]:
    """Extracts downloadable enclosures and links from RSS / Atom feeds."""
    out: list[PluginResolvedLink] = []
    try:
        root = DET.fromstring(xml_text.encode("utf-8", errors="ignore"))
    except Exception:
        return out

    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()

    seen = set()
    feed_title = default_pkg
    for child in root.iter():
        if _local(child.tag) == "title" and (child.text or "").strip():
            feed_title = (child.text or "").strip()[:120]
            break

    for elem in root.iter():
        ltag = _local(elem.tag)
        url = ""
        fsize = None
        if ltag == "enclosure":
            url = (elem.attrib.get("url") or "").strip()
            length = (elem.attrib.get("length") or "").strip()
            if length.isdigit():
                fsize = int(length)
        elif ltag == "link" and (elem.attrib.get("rel") or "").lower() == "enclosure":
            url = (elem.attrib.get("href") or "").strip()
            length = (elem.attrib.get("length") or "").strip()
            if length.isdigit():
                fsize = int(length)

        if url.startswith(("http://", "https://")) and url not in seen:
            seen.add(url)
            fname = filename_from_url(url)
            out.append(
                PluginResolvedLink(
                    url=url,
                    resolved_url=url,
                    filename=fname,
                    file_size_bytes=fsize,
                    availability="online",
                    package_name=feed_title,
                    plugin_id="direct_http",
                    plugin_name="RSS/Atom Enclosure",
                    status_note="Extracted from RSS/Atom feed",
                )
            )
    return out


def parse_container_file_content(content: str, filename: str = "", default_pkg: str = "") -> tuple[list[PluginResolvedLink], list[str]]:
    """
    Parses uploaded container content (.metalink, .meta4, .rss, .atom, .m3u, .txt, .urls).
    Returns (pre_resolved_links, raw_urls_to_crawl).
    """
    lower_fn = (filename or "").lower()
    pkg = default_pkg or (filename.rsplit(".", 1)[0] if "." in filename else filename) or "Container"

    if lower_fn.endswith((".metalink", ".meta4")) or "<metalink" in (content or "")[:600].lower():
        parsed = parse_metalink_xml(content, default_pkg=pkg)
        if parsed:
            return parsed, []

    if lower_fn.endswith((".rss", ".atom", ".xml")) or "<rss" in (content or "")[:600].lower() or "<feed" in (content or "")[:600].lower():
        parsed = parse_rss_atom_xml(content, default_pkg=pkg)
        if parsed:
            return parsed, []

    return [], extract_urls_from_text(content)


class ContainerLinksPlugin(BaseDecrypterPlugin):
    plugin_id = "container_links"
    name = "Container & Playlist Decrypter (.txt, .m3u, .metalink, .rss)"
    version = "1.2.0"
    category = "decrypter"
    priority = 65
    description = (
        "Expands remote or uploaded .txt link lists, .m3u / .m3u8 playlists, "
        ".metalink / .meta4 XML manifests, and .rss / .atom enclosure feeds into staged downloads."
    )
    supported_domains = ["*.m3u", "*.urls.txt", "*.metalink", "*.meta4", "*.rss"]

    def can_handle(self, url: str, context: dict) -> bool:
        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https"):
            return False
        path = (parsed.path or "").lower()
        return path.endswith((".m3u", ".urls", ".metalink", ".meta4", ".rss", ".atom"))

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        resp = session.get(url, timeout=18)
        resp.raise_for_status()
        pkg = context.get("package_name") or guess_package_name(filename_from_url(url), "Container")
        path = (urlparse(url).path or "").lower()

        if path.endswith((".metalink", ".meta4")):
            return parse_metalink_xml(resp.text, default_pkg=pkg)
        if path.endswith((".rss", ".atom")):
            return parse_rss_atom_xml(resp.text, default_pkg=pkg)

        items = []
        for line in resp.text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            child_url = urljoin(url, s) if not s.startswith(("http://", "https://")) else s
            fname = filename_from_url(child_url)
            items.append(
                PluginResolvedLink(
                    url=child_url,
                    resolved_url=child_url,
                    filename=fname,
                    availability="online",
                    package_name=pkg,
                    plugin_id="direct_http",
                    plugin_name="Direct HTTP (Playlist)",
                    status_note="Expanded from M3U/URLs container",
                )
            )
        return items
