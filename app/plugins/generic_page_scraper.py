"""
TorLoader Plugin - Deep HTML & Open-Directory File Crawler
Scans web pages, forum/release posts, and Apache/Nginx open directory indexes over Tor to extract:
1. Direct binary assets (archives, split archives, installers, ISOs, videos, audio, documents, torrents)
   across href, download attributes, media tags, data-url attributes, query params (?file=foo.zip),
   GitHub/GitLab release endpoints, and plain-text URLs inside <pre>/<code>/text blocks.
2. Any embedded links belonging to registered TorLoader hoster, cloud-share, Debrid, media, or
   community template plugins (Mega, GoFile, Pixeldrain, MediaFire, Rapidgator, GDrive, XFS, etc.).
"""
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from urllib.parse import parse_qsl, unquote, urljoin, urlparse
from bs4 import BeautifulSoup
from flask import current_app, has_app_context
import requests

from app.plugins.base import (
    BaseDecrypterPlugin,
    PluginResolvedLink,
    detect_html_challenge_kind,
    filename_from_url,
    guess_package_name,
    parse_content_disposition_filename,
)
from app.plugins.container_links import deobfuscate_url

DEFAULT_CRAWL_EXTENSIONS = (
    # Archives & multi-part split archives
    ".zip", ".7z", ".rar", ".tar", ".gz", ".xz", ".bz2", ".tgz", ".tbz2", ".txz", ".zst", ".lz4", ".cab",
    ".001", ".002", ".003", ".r00", ".r01",
    # Disk images, packages & executables
    ".iso", ".img", ".dmg", ".pkg", ".exe", ".msi", ".msix", ".deb", ".rpm", ".apk", ".ipa", ".appimage", ".bin", ".run",
    # Video & audio streams/files
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".wmv", ".flv", ".m4v", ".ts", ".m3u8", ".mpd",
    ".mp3", ".flac", ".ogg", ".opus", ".wav", ".m4a", ".aac",
    # Documents, ebooks, comics, datasets & torrents
    ".pdf", ".epub", ".mobi", ".azw3", ".cbz", ".cbr", ".djvu",
    ".csv", ".tsv", ".json", ".parquet", ".sql", ".sqlite", ".torrent",
)

IMAGE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif", ".svg")

PLAIN_URL_RE = re.compile(r"(?:https?|hxxps?|h\*\*ps?)://[^\s\"'<>()\[\]{}]+", re.IGNORECASE)
JSON_ESCAPED_URL_RE = re.compile(r"https?:\\/\\/[^\s\"'<>]+", re.IGNORECASE)
SSE_LINK_RE = re.compile(r"<!--sse-->(.*?)<!--/sse-->", re.IGNORECASE | re.DOTALL)
ONCLICK_URL_RE = re.compile(
    r"""(?:window\.open|location\.href\s*=|location\.assign|location\.replace)\s*\(?\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_HOSTER_NON_DOWNLOAD_PATH_RE = re.compile(
    r"(?:^|/)(?:payments?|premium|buy|resellers?|upgrade|pricing|login|register|signup|"
    r"my_account|account|contact|terms|tos|privacy|dmca|faq|help|support|abuse|copyright|"
    r"guides?(?:\.html?|\.php)?)(?:/|$|\?)",
    re.IGNORECASE,
)
_HOSTER_NON_DOWNLOAD_QUERY_KEYS = {"webmaster", "affiliate", "aff", "ref"}
_HOSTER_NON_DOWNLOAD_OPS = {"payments", "payment", "login", "registration", "register", "my_account", "forgot_pass", "contact"}


def _is_hoster_non_download_url(full_url: str) -> bool:
    """Rejects hoster billing/affiliate/account links (e.g. nitroflare.com/payment?webmaster=..., ?op=payments)."""
    parsed = urlparse(full_url or "")
    if _HOSTER_NON_DOWNLOAD_PATH_RE.search(parsed.path or ""):
        return True
    if parsed.query:
        qpairs = parse_qsl(parsed.query, keep_blank_values=True)
        for qk, qv in qpairs:
            kl = qk.lower()
            if kl in _HOSTER_NON_DOWNLOAD_QUERY_KEYS:
                return True
            if kl == "op" and qv.lower() in _HOSTER_NON_DOWNLOAD_OPS:
                return True
    return False

REDIRECT_PARAM_KEYS = {"url", "u", "uddg", "redirect", "redir", "target", "to", "link", "goto", "out", "dest", "r"}
NOISE_SCRIPT_DOMAINS = (
    "w3.org",
    "schema.org",
    "googleapis.com",
    "gstatic.com",
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "googlesyndication.com",
    "facebook.com",
    "twitter.com",
    "x.com",
    "cloudflare.com",
    "recaptcha.net",
    "hcaptcha.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
)
NOISE_ASSET_EXTS = (".js", ".mjs", ".css", ".woff", ".woff2", ".ttf", ".eot", ".ico")

EXPLICIT_DOWNLOAD_PATH_RE = re.compile(
    r"(?:/releases/download/|/archive/refs/|/(?:download|getfile|dl|attachment|get|fetch|file|files|d|f|go|out|links?|mirror)(?:\.php|/|\?)|"
    r"[?&](?:download|dl|wpdmdl|file|attachment)=|[?&]action=download)",
    re.IGNORECASE,
)
_SKIP_SUBPAGE_PATH_RE = re.compile(
    r"(?:/(?:login|logout|signin|signup|register|account|profile|privacy|terms|tos|dmca|contact|about|faq|help|"
    r"search|tags?|author|categor(?:y|ies)|page/\d+|feed|rss|wp-admin|wp-login|wp-json|cdn-cgi|cart|checkout|"
    r"donate|rules|cookie)(?:/|$|\.php|\.html))",
    re.IGNORECASE,
)
_SUBPAGE_HINT_RE = re.compile(
    r"(?:download|mirror|links?|file|part|episode|s\d{2}e\d{2}|getfile|/go/|/out/|redir|redirect|release|"
    r"folder|server|free|rapidgator|nitroflare|clicknupload|katfile|1fichier|turbobit|ddownload|mega|"
    r"gofile|pixeldrain|mediafire|filecrypt|keeplinks|ouo|paste)",
    re.IGNORECASE,
)
_CONTENT_REGION_CLASSES = ("content", "entry-content", "post-content", "post-body", "release", "downloads", "mirrors", "article")
_NAV_CHROME_TAGS = {"nav", "header", "footer", "aside"}

MAX_LIVE_HOSTER_SUBPROBES = 18
MAX_LIVE_DIRECT_SUBPROBES = 12
MAX_SUBPROBE_WORKERS = 6
MAX_SUBPAGE_WORKERS = 4
MAX_RECURSIVE_SUBPAGES = 10
MAX_TOTAL_EXTRACTED = 250
MAX_HTML_READ_BYTES = 2 * 1024 * 1024


def _normalize_site_host(host: str | None) -> str:
    return (host or "").strip().lower().removeprefix("www.")


def _is_same_site(host_a: str | None, host_b: str | None) -> bool:
    ha = _normalize_site_host(host_a)
    hb = _normalize_site_host(host_b)
    return bool(ha and hb and ha == hb)


def _anchor_region_score(tag) -> tuple[bool, bool]:
    """Returns (in_content_region, in_nav_chrome)."""
    in_content = False
    in_nav = False
    parent = getattr(tag, "parent", None)
    steps = 0
    while parent is not None and steps < 8:
        name = (getattr(parent, "name", None) or "").lower()
        if name in _NAV_CHROME_TAGS:
            in_nav = True
        if name in ("main", "article", "pre", "table"):
            in_content = True
        else:
            attrs = getattr(parent, "attrs", None) or {}
            tokens = " ".join(
                [str(attrs.get("id") or "")]
                + (attrs.get("class") if isinstance(attrs.get("class"), list) else [str(attrs.get("class") or "")])
            ).lower()
            if any(tok in tokens for tok in _CONTENT_REGION_CLASSES):
                in_content = True
        parent = getattr(parent, "parent", None)
        steps += 1
    return in_content, in_nav


def _classify_crawlable_subpage(
    full_url: str,
    page_url: str,
    tag,
    text_low: str,
    visited_pages: set[str],
    normalized_self: str,
) -> tuple[str, int] | None:
    """
    Classifies a same-site <a> link as either:
    - ('open_dir', 100): child subdirectory inside an Apache/Nginx open-directory index
    - ('same_site', score): crawlable content/download/mirror subpage when root page has no direct links
    Returns None for navigation boilerplate, sort links, parent directories, external sites, and static assets.
    """
    parsed = urlparse(full_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    canonical = full_url.split("#", 1)[0]
    norm = canonical.rstrip("/")
    if not norm or norm == normalized_self or norm in visited_pages:
        return None

    page_parsed = urlparse(page_url)
    if not _is_same_site(parsed.hostname, page_parsed.hostname):
        return None
    host_low = (parsed.hostname or "").lower()
    if any(host_low == nd or host_low.endswith("." + nd) for nd in NOISE_SCRIPT_DOMAINS):
        return None

    sub_path = parsed.path or "/"
    sub_path_low = sub_path.lower()
    if sub_path_low.endswith(NOISE_ASSET_EXTS) or sub_path_low.endswith(IMAGE_EXTENSIONS):
        return None
    if sub_path in ("", "/") and not parsed.query:
        return None
    if _SKIP_SUBPAGE_PATH_RE.search(sub_path):
        return None

    if parsed.query:
        qkeys = {k.lower() for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}
        # Skip directory-listing sort links (?C=N;O=D), WP search (?s=...), and pagination noise
        if qkeys & {"c", "o", "sort", "order", "s"}:
            return None

    base_path = page_parsed.path or "/"
    # Open-directory child folder (strictly deeper than base_path, never '../' parent)
    if (
        base_path.endswith("/")
        and sub_path.endswith("/")
        and sub_path.startswith(base_path)
        and len(sub_path) > len(base_path)
        and "parent directory" not in text_low
    ):
        return ("open_dir", 100)

    if EXPLICIT_DOWNLOAD_PATH_RE.search(full_url):
        return ("same_site", 90)

    in_content, in_nav = _anchor_region_score(tag)
    if in_nav and not in_content:
        return None
    hint_hit = bool(_SUBPAGE_HINT_RE.search(f"{sub_path} {text_low}"))
    if hint_hit:
        return ("same_site", 65 if in_content else 55)
    if in_content:
        return ("same_site", 40)
    return ("same_site", 20)


def _clone_requests_session(session: requests.Session | None) -> requests.Session | None:
    """Creates a lightweight thread-safe Session cloning proxies, headers, and cookies (zero DB hits)."""
    if not isinstance(session, requests.Session):
        return None
    cloned = requests.Session()
    cloned.proxies = dict(session.proxies or {})
    cloned.headers.update(dict(session.headers or {}))
    try:
        cloned.cookies.update(session.cookies)
    except Exception:
        pass
    return cloned


def _is_cancelled(context: dict) -> bool:
    ev = context.get("cancel_event")
    return bool(ev is not None and ev.is_set())


def _emit_found_link(link: PluginResolvedLink, context: dict, found: list[PluginResolvedLink]) -> None:
    found.append(link)
    cb = context.get("on_link_found")
    if callable(cb):
        try:
            cb(link)
        except Exception:
            pass


def read_bounded_html(resp: requests.Response, max_bytes: int = MAX_HTML_READ_BYTES) -> str:
    """Safely reads up to max_bytes of HTML from a streaming requests.Response without hanging on large binaries."""
    chunks: list[bytes] = []
    total = 0
    if hasattr(resp, "iter_content"):
        for chunk in resp.iter_content(chunk_size=32768):
            if not chunk or not isinstance(chunk, (bytes, bytearray)):
                continue
            chunks.append(bytes(chunk))
            total += len(chunk)
            if total >= max_bytes:
                break
    if not chunks:
        raw_txt = getattr(resp, "text", None)
        if isinstance(raw_txt, str) and raw_txt:
            return raw_txt[:max_bytes]
        return ""
    raw_enc = getattr(resp, "encoding", None)
    enc = raw_enc if isinstance(raw_enc, str) and raw_enc else "utf-8"
    try:
        return b"".join(chunks).decode(enc, errors="replace")
    except LookupError:
        return b"".join(chunks).decode("utf-8", errors="replace")

_GENERIC_SLUG_EXTS = (".php", ".aspx", ".asp", ".jsp", ".cgi", ".do", ".html", ".htm", ".cfm")
_GENERIC_SLUG_NAMES = {"download", "dl", "get", "getfile", "file", "attachment", "index", "download.bin", "link"}


def _looks_like_generic_link_name(fname: str) -> bool:
    low = (fname or "").strip().lower()
    if not low or low in _GENERIC_SLUG_NAMES:
        return True
    if low.endswith(_GENERIC_SLUG_EXTS):
        return True
    # No file extension at all (e.g. /download/a8f92k3)
    if "." not in low:
        return True
    ext = low.rsplit(".", 1)[-1]
    if len(ext) < 2 or len(ext) > 6 or not ext.isalnum():
        return True
    return False


def _probe_direct_candidate(
    canonical: str,
    session: requests.Session,
    page_url: str,
    fallback_name: str,
) -> tuple[str, str, int | None, bool]:
    """
    Lightweight Tor HEAD / Range:0-0 probe to resolve the real filename (Content-Disposition or
    post-redirect URL), file size, and detect whether the link is actually an HTML landing page.
    Returns (resolved_url, real_filename, size_bytes, is_html_without_attachment).
    """
    hdrs = {"Referer": page_url}
    resolved_url = canonical
    real_fname = fallback_name
    size_bytes: int | None = None
    is_html = False
    try:
        resp = session.head(canonical, allow_redirects=True, timeout=8, headers=hdrs)
        has_cd = bool(resp.headers.get("Content-Disposition"))
        has_cl = "content-length" in {k.lower() for k in resp.headers}
        head_ctype = (resp.headers.get("Content-Type") or "").lower()
        head_is_html = ("text/html" in head_ctype or "application/xhtml" in head_ctype) and not has_cd
        is_html = head_is_html
        # Many download scripts only send binary Content-Type / Content-Disposition on GET, not HEAD
        if resp.status_code in (405, 403, 400) or head_is_html or (not has_cd and not has_cl):
            resp.close()
            resp = session.get(
                canonical,
                stream=True,
                allow_redirects=True,
                timeout=8,
                headers={**hdrs, "Range": "bytes=0-0"},
            )
        try:
            if 200 <= resp.status_code < 400:
                resolved_url = resp.url or canonical
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if cd_name:
                    real_fname = cd_name
                else:
                    redir_name = filename_from_url(resolved_url, fallback="")
                    if redir_name and not _looks_like_generic_link_name(redir_name):
                        real_fname = redir_name
                cr = resp.headers.get("Content-Range", "")
                if "/" in cr and cr.split("/")[-1].strip().isdigit():
                    size_bytes = int(cr.split("/")[-1].strip())
                elif resp.headers.get("Content-Length", "").isdigit():
                    cl_val = int(resp.headers["Content-Length"])
                    if resp.status_code != 206 or cl_val > 1:
                        size_bytes = cl_val
                is_html = ("text/html" in ctype or "application/xhtml" in ctype) and not cd_name
        finally:
            resp.close()
    except Exception:
        pass
    return resolved_url, real_fname, size_bytes, is_html


def _clean_extracted_url(raw: str) -> str:
    val = deobfuscate_url(raw)
    val = val.replace("\\/", "/").replace("\\u0026", "&").replace("\\u003d", "=")
    while val and val[-1] in ".,;:!?)>]}'\"\\":
        val = val[:-1]
    return val


def unwrap_redirector_url(full_url: str) -> str:
    """
    Unwraps common interstitial/redirector query links like ?url=https%3A%2F%2Fmega.nz...
    or base64-encoded ?to=aHR0cHM6Ly8... cleanly to the real destination URL.
    """
    parsed = urlparse(full_url or "")
    if not parsed.query:
        return full_url
    for qk, qv in parse_qsl(parsed.query, keep_blank_values=False):
        if qk.lower() not in REDIRECT_PARAM_KEYS:
            continue
        val = unquote(qv or "").strip()
        if val.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")):
            cand = _clean_extracted_url(val)
            p2 = urlparse(cand)
            if p2.scheme in ("http", "https") and p2.netloc:
                return cand
        # Try URL-safe base64 decoded URL (common on link-protector pages)
        if 16 <= len(val) <= 512 and re.match(r"^[A-Za-z0-9_\-+=]+$", val):
            try:
                padded = val + "=" * (-len(val) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="strict").strip()
                if decoded.lower().startswith(("http://", "https://")):
                    cand = _clean_extracted_url(decoded)
                    p2 = urlparse(cand)
                    if p2.scheme in ("http", "https") and p2.netloc:
                        return cand
            except Exception:
                pass
    return full_url


def url_matches_download_extension(full_url: str, allowed_exts: tuple[str, ...]) -> tuple[bool, str]:
    """
    Checks whether a URL's path (including SourceForge/MediaFire '.../file.zip/download' paths)
    or any of its query parameter values ends with an allowed downloadable file extension.
    Returns (matched, inferred_filename).
    """
    parsed = urlparse(full_url)
    path_unquoted = unquote(parsed.path or "")
    path_lower = path_unquoted.lower()
    if any(path_lower.endswith(ext) for ext in allowed_exts):
        return True, filename_from_url(full_url)

    # Match paths like /projects/app/files/setup-2.0.exe/download or /file/id/archive.zip/file
    segments = [seg for seg in path_unquoted.split("/") if seg]
    if len(segments) >= 2 and segments[-1].lower() in ("download", "file", "dl", "raw"):
        prev_seg = segments[-2]
        if any(prev_seg.lower().endswith(ext) for ext in allowed_exts):
            return True, prev_seg[:200]

    # Also check query parameters such as ?file=archive.zip&token=123 or ?filename=setup.exe
    for qk, qv in parse_qsl(parsed.query, keep_blank_values=False):
        val_unq = unquote(qv or "").strip()
        val_low = val_unq.lower()
        if any(val_low.endswith(ext) for ext in allowed_exts):
            clean_name = val_unq.replace("\\", "/").split("/")[-1]
            return True, clean_name or filename_from_url(full_url)

    return False, ""


class GenericPageScraperPlugin(BaseDecrypterPlugin):
    plugin_id = "generic_page_scraper"
    name = "Deep HTML & Open-Directory Crawler"
    version = "1.2.0"
    category = "decrypter"
    priority = 40
    description = (
        "Crawls web pages, release posts, and open directories over Tor to extract all downloadable "
        "files, query-param downloads, plain-text URLs, and supported file-hoster/cloud links."
    )
    supported_domains = ["Open Directories (Index of /)", "Deep-Scan HTML Pages"]
    config_schema = [
        {
            "key": "extensions_csv",
            "label": "Allowed File Extensions (comma-separated)",
            "type": "text",
            "default": ",".join(DEFAULT_CRAWL_EXTENSIONS),
        },
        {
            "key": "include_images",
            "label": "Also Include Direct Image Links (.jpg, .png, .webp)",
            "type": "bool",
            "default": False,
        },
    ]

    def can_handle(self, url: str, context: dict) -> bool:
        parsed = urlparse(url or "")
        if not url or parsed.scheme not in ("http", "https"):
            return False
        if context.get("deep_scan", False):
            return True
        # Automatically crawl explicit open-directory URLs ending with '/' (excluding bare domain root)
        path = parsed.path or ""
        return len(path) > 1 and path.endswith("/")

    def extract_from_html(
        self,
        html_text: str,
        page_url: str,
        session: requests.Session | None,
        context: dict,
        depth: int = 0,
        max_depth: int = 2,
        visited_pages: set[str] | None = None,
    ) -> list[PluginResolvedLink]:
        from app.services.plugin_manager import plugin_manager

        if visited_pages is None:
            visited_pages = set()
        normalized_self = page_url.split("#", 1)[0].rstrip("/")
        visited_pages.add(normalized_self)

        cfg = context.get("plugin_config", {})
        raw_exts = cfg.get("extensions_csv", ",".join(DEFAULT_CRAWL_EXTENSIONS))
        allowed_exts = tuple(
            e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}"
            for e in raw_exts.split(",")
            if e.strip()
        )
        if cfg.get("include_images"):
            allowed_exts = allowed_exts + IMAGE_EXTENSIONS

        soup = BeautifulSoup(html_text or "", "html.parser")
        page_title = (
            " ".join(soup.title.string.split())
            if (soup.title and soup.title.string)
            else ""
        ) or (urlparse(page_url).hostname or "Scraped_Page")
        pkg_name = (context.get("package_name") or page_title)[:120]
        user_id = int(context.get("user_id") or 0)

        # Auto-detect XFileSharingPro CMS download forms (<input name="op" value="download1|download2">)
        # on ANY domain (even domains not listed in DEFAULT_XFS_DOMAINS)!
        if depth == 0 and session is not None:
            op_inp = soup.find("input", attrs={"name": "op", "value": re.compile(r"^download[012]$", re.I)})
            id_inp = soup.find("input", attrs={"name": "id", "value": re.compile(r"^[A-Za-z0-9]{8,32}$")})
            if op_inp and id_inp:
                try:
                    from app.plugins.xfilesharing_family import probe_xfilesharing_url
                    xfs_plugin = plugin_manager.get_plugin("xfilesharing_family")
                    xfs_links = probe_xfilesharing_url(
                        page_url,
                        session=session,
                        context=context,
                        plugin_id=xfs_plugin.plugin_id,
                        plugin_name=xfs_plugin.name,
                    )
                    if xfs_links:
                        return xfs_links
                except Exception:
                    pass

        # Collect (candidate_url, forced_download_name, is_explicit_dl_anchor)
        raw_candidates: list[tuple[str, str, bool]] = []
        recursive_subpages: list[str] = []
        open_dir_subpages: list[str] = []
        same_site_candidates: list[tuple[int, str]] = []
        seen_subpage_norms: set[str] = set()
        html_dl_subpages: list[str] = []

        # Extract <!--sse-->...<!--/sse--> links first (used by rmz.cr / rapidmoviez and similar sites,
        # including multi-line or <br>-separated mirror lists inside a single sse block)
        for m_sse in SSE_LINK_RE.finditer(html_text or ""):
            for m_url in PLAIN_URL_RE.finditer(m_sse.group(1) or ""):
                cleaned_sse = _clean_extracted_url(m_url.group(0))
                if cleaned_sse:
                    raw_candidates.append((cleaned_sse, "", False))

        # Check OpenGraph / Schema.org embedded media meta tags (og:video, og:audio, contentUrl)
        for m_attr, m_val in (
            ("property", "og:video"),
            ("property", "og:video:url"),
            ("property", "og:video:secure_url"),
            ("property", "og:audio"),
            ("itemprop", "contentUrl"),
        ):
            for m_tag in soup.find_all("meta", attrs={m_attr: m_val, "content": True}):
                c_val = str(m_tag.get("content") or "").strip()
                if c_val.startswith(("http://", "https://")):
                    raw_candidates.append((c_val, "", False))

        # Check <meta http-equiv="refresh" content="0;url=..."> redirectors
        for meta in soup.find_all("meta"):
            if (meta.get("http-equiv") or "").strip().lower() == "refresh":
                m_ref = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", meta.get("content") or "", re.IGNORECASE)
                if m_ref:
                    target = urljoin(page_url, m_ref.group(1).strip())
                    raw_candidates.append((target, "", False))
                    if depth + 1 < max_depth:
                        recursive_subpages.append(target)

        for a in soup.find_all(["a", "area"], href=True):
            href = (a.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            dl_attr = str(a.get("download") or "").strip() if a.has_attr("download") else ""
            has_dl_attr = a.has_attr("download")
            cls_str = " ".join(a.get("class") or []) if isinstance(a.get("class"), list) else str(a.get("class") or "")
            txt_str = (a.get_text(" ", strip=True) or "").lower()
            cls_low = cls_str.lower()
            has_dl_class = any(k in cls_low for k in ("download", "dl-btn", "btn-dl", "dl_btn", "download-btn"))
            has_dl_text = any(
                k in txt_str
                for k in (
                    "download",
                    "direct download",
                    "free download",
                    "herunterladen",
                    "telecharger",
                    "mirror",
                    ".zip",
                    ".rar",
                    ".7z",
                    ".iso",
                    ".exe",
                    ".apk",
                    ".pdf",
                    ".mp4",
                    ".mkv",
                    ".avi",
                    ".webm",
                    ".mp3",
                    ".flac",
                )
            )
            looks_like_dl_btn = (
                has_dl_attr
                or "/releases/download/" in href.lower()
                or "/archive/refs/" in href.lower()
                or (bool(EXPLICIT_DOWNLOAD_PATH_RE.search(href)) and (has_dl_class or has_dl_text))
                or (has_dl_class and has_dl_text)
            )
            raw_candidates.append((href, dl_attr, looks_like_dl_btn))

            # Collect crawlable open-directory subfolders & same-site subpages for depth+1 crawling
            if depth + 1 < max_depth:
                full_sub = _clean_extracted_url(urljoin(page_url, href)).split("#", 1)[0]
                cls_res = _classify_crawlable_subpage(
                    full_sub, page_url, a, txt_str, visited_pages, normalized_self
                )
                if cls_res is not None:
                    kind, score = cls_res
                    norm_sub = full_sub.rstrip("/")
                    if norm_sub not in seen_subpage_norms:
                        seen_subpage_norms.add(norm_sub)
                        if kind == "open_dir":
                            open_dir_subpages.append(full_sub)
                        elif depth == 0:
                            same_site_candidates.append((score, full_sub))

        for tag in soup.find_all(["source", "video", "audio", "embed", "iframe"], src=True):
            raw_src = tag["src"].strip()
            raw_candidates.append((raw_src, "", False))
            if tag.name == "iframe" and depth + 1 < max_depth:
                iframe_full = _clean_extracted_url(urljoin(page_url, raw_src)).split("#", 1)[0]
                if_parsed = urlparse(iframe_full)
                if_host = (if_parsed.hostname or "").lower()
                if (
                    if_parsed.scheme in ("http", "https")
                    and if_host
                    and not any(if_host == nd or if_host.endswith("." + nd) for nd in NOISE_SCRIPT_DOMAINS)
                    and not any(k in iframe_full.lower() for k in ("recaptcha", "hcaptcha", "turnstile", "captcha"))
                    and iframe_full.rstrip("/") not in visited_pages
                ):
                    recursive_subpages.append(iframe_full)

        # Extract inline onclick redirect/popup URLs (e.g. onclick="window.open('/go/123')")
        for el in soup.find_all(attrs={"onclick": True}):
            oc_val = str(el.get("onclick") or "")
            for m_oc in ONCLICK_URL_RE.finditer(oc_val):
                raw_candidates.append((m_oc.group(1).strip(), "", False))

        # Check data-href / data-download / data-url / data-file attributes used by download buttons
        for attr_name in ("data-download", "data-file", "data-href", "data-url"):
            for el in soup.find_all(attrs={attr_name: True}):
                val = str(el.get(attr_name) or "").strip()
                if val:
                    raw_candidates.append((val, "", attr_name in ("data-download", "data-file")))

        # Sort prioritized same-site subpages (explicit /go/, /download/, /file/ links first, then hinted content links)
        if same_site_candidates:
            same_site_candidates.sort(key=lambda pair: -pair[0])
            for _, sub_u in same_site_candidates[: MAX_RECURSIVE_SUBPAGES * 2]:
                if sub_u not in recursive_subpages:
                    recursive_subpages.append(sub_u)

        # Extract URLs embedded inside <script> JSON payloads (__NEXT_DATA__, window.__INITIAL_STATE__, downloadUrl)
        for script_tag in soup.find_all("script"):
            stext = script_tag.string or script_tag.get_text() or ""
            if not stext or len(stext) > 400_000:
                continue
            for m in JSON_ESCAPED_URL_RE.finditer(stext):
                cleaned = _clean_extracted_url(m.group(0))
                if cleaned:
                    raw_candidates.append((cleaned, "", False))
            for m in PLAIN_URL_RE.finditer(stext):
                cleaned = _clean_extracted_url(m.group(0))
                if cleaned:
                    raw_candidates.append((cleaned, "", False))

        # Extract plain-text & hxxp-defanged URLs from visible page text / <pre> / <code>
        for text_block in [soup.get_text("\n")]:
            for m in PLAIN_URL_RE.finditer(text_block):
                cleaned = _clean_extracted_url(m.group(0))
                if cleaned:
                    raw_candidates.append((cleaned, "", False))

        seen: set[str] = set()
        found: list[PluginResolvedLink] = []
        direct_probe_queue: list[tuple[str, str, bool]] = []
        hoster_probe_queue: list[tuple[str, object]] = []
        hoster_probes_used = 0
        direct_probes_used = 0
        page_host = urlparse(page_url).hostname
        is_testing = has_app_context() and bool(current_app.config.get("TESTING"))
        use_parallel = isinstance(session, requests.Session) and (not is_testing)
        app_obj = current_app._get_current_object() if (use_parallel and has_app_context()) else None
        url_matcher = (
            plugin_manager.build_url_matcher(user_id=user_id, extra_ctx={"package_name": pkg_name})
            if user_id > 0
            else None
        )

        # Pass 1: Classify all candidates & emit instant direct/stream links immediately (zero network wait!)
        for raw_ref, dl_name, explicit_dl in raw_candidates:
            if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                break
            full = _clean_extracted_url(urljoin(page_url, raw_ref))
            full = unwrap_redirector_url(full)
            parsed = urlparse(full)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue
            host_low = (parsed.hostname or "").lower()
            if any(host_low == nd or host_low.endswith("." + nd) for nd in NOISE_SCRIPT_DOMAINS):
                continue
            if (parsed.path or "").lower().endswith(NOISE_ASSET_EXTS):
                continue

            canonical = full.split("#", 1)[0] if "#" in full and "mega." not in host_low else full
            if canonical.rstrip("/") == normalized_self:
                continue
            if canonical in seen:
                continue
            if _is_hoster_non_download_url(canonical):
                continue

            # 1. Check direct downloadable extension (in path or query parameters)
            ext_matched, ext_fname = url_matches_download_extension(canonical, allowed_exts)
            is_stream_manifest = (parsed.path or "").lower().endswith((".m3u8", ".mpd"))
            if is_stream_manifest:
                yt_plugin = plugin_manager.get_plugin("ytdlp_media")
                yt_ok, _ = yt_plugin.is_dependency_available()
                if yt_ok and yt_plugin.plugin_id == "ytdlp_media":
                    seen.add(canonical)
                    from app.services.storage_service import sanitize_filename as _san_fn
                    stream_fname = _san_fn(f"{pkg_name}.mp4")
                    _emit_found_link(
                        PluginResolvedLink(
                            url=canonical,
                            resolved_url=canonical,
                            filename=stream_fname,
                            availability="online",
                            package_name=pkg_name,
                            plugin_id="ytdlp_media",
                            plugin_name="yt-dlp (HLS/DASH Stream)",
                            status_note=f"Stream discovered on {page_host}",
                        ),
                        context,
                        found,
                    )
                    continue

            # 2. Check dedicated TorLoader Hoster / Cloud / Debrid / Media / Template plugins BEFORE
            # direct-extension / download-button heuristics, so commercial hoster links ending in
            # .mkv/.rar/.zip (e.g. nitroflare.com/.../Show.mkv) or wrapped in "Download" buttons are
            # never hijacked as direct_http without hoster metadata or CAPTCHA detection.
            if url_matcher is not None:
                matched = url_matcher(canonical)
                if matched.plugin_id not in ("direct_http", "generic_page_scraper"):
                    seen.add(canonical)
                    if session is not None and hoster_probes_used < MAX_LIVE_HOSTER_SUBPROBES:
                        hoster_probes_used += 1
                        hoster_probe_queue.append((canonical, matched))
                    else:
                        fname = filename_from_url(canonical, f"{matched.plugin_id}_item")
                        _emit_found_link(
                            PluginResolvedLink(
                                url=canonical,
                                resolved_url="",
                                filename=fname,
                                availability="online",
                                package_name=pkg_name or guess_package_name(fname),
                                plugin_id=matched.plugin_id,
                                plugin_name=matched.name,
                                status_note=f"Discovered on {page_host}",
                            ),
                            context,
                            found,
                        )
                    continue

            # 3. Direct downloadable extension (in path or query parameters) or explicit download button
            if ext_matched or explicit_dl:
                seen.add(canonical)
                fname = dl_name or ext_fname or filename_from_url(canonical, "download.bin")
                needs_probe = (
                    session is not None
                    and direct_probes_used < MAX_LIVE_DIRECT_SUBPROBES
                    and (explicit_dl or _looks_like_generic_link_name(fname))
                )
                if needs_probe:
                    direct_probes_used += 1
                    direct_probe_queue.append((canonical, fname, ext_matched))
                else:
                    _emit_found_link(
                        PluginResolvedLink(
                            url=canonical,
                            resolved_url=canonical,
                            filename=fname,
                            file_size_bytes=None,
                            availability="online",
                            package_name=pkg_name,
                            plugin_id="direct_http",
                            plugin_name="Direct HTTP (Scraped)",
                            status_note=f"Discovered on {page_host}",
                        ),
                        context,
                        found,
                    )
                continue

        # Pass 2: Evaluate queued direct-endpoint & hoster sub-probes (parallelized in prod, sequential in tests)
        def _eval_direct_item(canonical: str, fname: str, ext_matched: bool, s_obj) -> tuple[list[PluginResolvedLink], str | None]:
            resolved_target, real_fname, file_size, is_html_target = _probe_direct_candidate(
                canonical, s_obj, page_url, fname
            )
            if is_html_target:
                if user_id > 0:
                    redir_matched = plugin_manager.match_plugin_for_url(
                        resolved_target,
                        user_id=user_id,
                        extra_ctx={"package_name": pkg_name},
                    )
                    if redir_matched.plugin_id not in ("direct_http", "generic_page_scraper"):
                        sub_ctx = plugin_manager.build_context(
                            user_id=user_id,
                            plugin_id=redir_matched.plugin_id,
                            extra={"package_name": pkg_name, "link_password": context.get("link_password", "")},
                        )
                        try:
                            return redir_matched.probe(resolved_target, s_obj, sub_ctx), None
                        except Exception:
                            rf = filename_from_url(resolved_target, f"{redir_matched.plugin_id}_item")
                            return [
                                PluginResolvedLink(
                                    url=resolved_target,
                                    resolved_url="",
                                    filename=rf,
                                    availability="online",
                                    package_name=pkg_name or guess_package_name(rf),
                                    plugin_id=redir_matched.plugin_id,
                                    plugin_name=redir_matched.name,
                                    status_note=f"Discovered on {page_host}",
                                )
                            ], None
                return [], resolved_target if (depth + 1 < max(max_depth, 3)) else None
            return [
                PluginResolvedLink(
                    url=canonical,
                    resolved_url=resolved_target,
                    filename=real_fname,
                    file_size_bytes=file_size,
                    availability="online",
                    package_name=pkg_name,
                    plugin_id="direct_http",
                    plugin_name="Direct HTTP (Scraped)",
                    status_note=f"Discovered on {page_host}",
                )
            ], None

        def _eval_hoster_item(canonical: str, matched, s_obj) -> tuple[list[PluginResolvedLink], str | None]:
            try:
                sub_ctx = plugin_manager.build_context(
                    user_id=user_id,
                    plugin_id=matched.plugin_id,
                    extra={"package_name": pkg_name, "link_password": context.get("link_password", "")},
                )
                sub_links = matched.probe(canonical, s_obj, sub_ctx)
                for sl in sub_links:
                    if not context.get("package_name") and page_title:
                        sl.package_name = sl.package_name or pkg_name
                return sub_links, None
            except Exception:
                fname = filename_from_url(canonical, f"{matched.plugin_id}_item")
                return [
                    PluginResolvedLink(
                        url=canonical,
                        resolved_url="",
                        filename=fname,
                        availability="online",
                        package_name=pkg_name or guess_package_name(fname),
                        plugin_id=matched.plugin_id,
                        plugin_name=matched.name,
                        status_note=f"Discovered on {page_host}",
                    )
                ], None

        total_subtasks = len(direct_probe_queue) + len(hoster_probe_queue)
        if total_subtasks > 0 and not _is_cancelled(context):
            if use_parallel and total_subtasks > 1:
                def _run_in_worker(kind: str, payload):
                    if _is_cancelled(context):
                        return [], None
                    w_sess = _clone_requests_session(session) or session
                    try:
                        if app_obj is not None:
                            with app_obj.app_context():
                                try:
                                    if kind == "direct":
                                        return _eval_direct_item(payload[0], payload[1], payload[2], w_sess)
                                    return _eval_hoster_item(payload[0], payload[1], w_sess)
                                finally:
                                    from app.extensions import db
                                    db.session.remove()
                        if kind == "direct":
                            return _eval_direct_item(payload[0], payload[1], payload[2], w_sess)
                        return _eval_hoster_item(payload[0], payload[1], w_sess)
                    finally:
                        if w_sess is not session:
                            w_sess.close()

                with ThreadPoolExecutor(max_workers=min(MAX_SUBPROBE_WORKERS, total_subtasks)) as pool:
                    futures = []
                    for item_args in direct_probe_queue:
                        futures.append(pool.submit(_run_in_worker, "direct", item_args))
                    for item_args in hoster_probe_queue:
                        futures.append(pool.submit(_run_in_worker, "hoster", item_args))
                    for fut in as_completed(futures):
                        if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                            for pending in futures:
                                pending.cancel()
                            break
                        try:
                            emitted_list, sub_html_url = fut.result()
                        except Exception:
                            continue
                        for sl in emitted_list:
                            if len(found) >= MAX_TOTAL_EXTRACTED:
                                break
                            _emit_found_link(sl, context, found)
                        if sub_html_url and sub_html_url not in html_dl_subpages:
                            html_dl_subpages.append(sub_html_url)
            else:
                for canonical, fname, ext_matched in direct_probe_queue:
                    if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                        break
                    emitted_list, sub_html_url = _eval_direct_item(canonical, fname, ext_matched, session)
                    for sl in emitted_list:
                        _emit_found_link(sl, context, found)
                    if sub_html_url and sub_html_url not in html_dl_subpages:
                        html_dl_subpages.append(sub_html_url)
                for canonical, matched in hoster_probe_queue:
                    if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                        break
                    emitted_list, _ = _eval_hoster_item(canonical, matched, session)
                    for sl in emitted_list:
                        _emit_found_link(sl, context, found)

        # Pass 3: Level-2/3 recursive crawl for HTML download-button subpages, open-directory
        # subfolders, meta-refresh redirectors, iframes, and (when root yielded no links) same-site subpages.
        explicit_subpages: set[str] = set()
        subpages_to_crawl: list[str] = []
        for u in html_dl_subpages:
            if u not in subpages_to_crawl:
                subpages_to_crawl.append(u)
                explicit_subpages.add(u)
        for u in open_dir_subpages:
            if u not in subpages_to_crawl:
                subpages_to_crawl.append(u)
        if not found:
            for u in recursive_subpages:
                if u not in subpages_to_crawl:
                    subpages_to_crawl.append(u)

        subpages_batch = [
            sub_u for sub_u in subpages_to_crawl
            if (sub_u.split("#", 1)[0].rstrip("/") not in visited_pages)
        ][:MAX_RECURSIVE_SUBPAGES]

        if session is not None and not _is_cancelled(context) and subpages_batch:
            def _fetch_and_extract_subpage(sub_u: str, s_obj) -> list[PluginResolvedLink]:
                if _is_cancelled(context):
                    return []
                next_max_depth = max(max_depth, 3) if sub_u in explicit_subpages else max_depth
                if depth + 1 >= next_max_depth:
                    return []
                norm_sub = sub_u.split("#", 1)[0].rstrip("/")
                if norm_sub in visited_pages:
                    return []
                local_found: list[PluginResolvedLink] = []
                try:
                    sr = s_obj.get(sub_u, stream=True, allow_redirects=True, timeout=12, headers={"Referer": page_url})
                    try:
                        if 200 <= sr.status_code < 400:
                            s_ctype = (sr.headers.get("Content-Type") or "").lower()
                            s_cd = parse_content_disposition_filename(sr.headers.get("Content-Disposition"))
                            s_final = sr.url or sub_u
                            if ("text/html" not in s_ctype and "application/xhtml" not in s_ctype) or s_cd:
                                s_fname = s_cd or filename_from_url(s_final, "download.bin")
                                s_cl = sr.headers.get("Content-Length", "")
                                _emit_found_link(
                                    PluginResolvedLink(
                                        url=sub_u,
                                        resolved_url=s_final,
                                        filename=s_fname,
                                        file_size_bytes=int(s_cl) if s_cl.isdigit() else None,
                                        availability="online",
                                        package_name=pkg_name,
                                        plugin_id="direct_http",
                                        plugin_name="Direct HTTP (Scraped)",
                                        status_note=f"Resolved via {page_host}",
                                    ),
                                    context,
                                    local_found,
                                )
                            else:
                                # If redirected directly to a dedicated hoster/media plugin URL, probe it directly
                                if user_id > 0 and s_final != sub_u:
                                    redir_plugin = plugin_manager.match_plugin_for_url(
                                        s_final, user_id=user_id, extra_ctx={"package_name": pkg_name}
                                    )
                                    if redir_plugin.plugin_id not in ("direct_http", "generic_page_scraper"):
                                        sub_ctx = plugin_manager.build_context(
                                            user_id=user_id,
                                            plugin_id=redir_plugin.plugin_id,
                                            extra={"package_name": pkg_name, "link_password": context.get("link_password", "")},
                                        )
                                        for sl in redir_plugin.probe(s_final, s_obj, sub_ctx):
                                            _emit_found_link(sl, context, local_found)
                                        return local_found
                                sub_html = read_bounded_html(sr)
                                sub_found = self.extract_from_html(
                                    sub_html,
                                    s_final,
                                    session=s_obj,
                                    context=context,
                                    depth=depth + 1,
                                    max_depth=next_max_depth,
                                    visited_pages=set(visited_pages) | {norm_sub},
                                )
                                if sub_found:
                                    # Links were already emitted via on_link_found inside recursive call;
                                    # only extend local_found so the returned aggregate list stays complete.
                                    local_found.extend(sub_found)
                                else:
                                    ch_kind, ch_msg = detect_html_challenge_kind(sub_html, s_final)
                                    if ch_kind in ("password", "captcha"):
                                        ch_fname = filename_from_url(s_final, "protected_download")
                                        _emit_found_link(
                                            PluginResolvedLink(
                                                url=s_final,
                                                resolved_url=s_final,
                                                filename=ch_fname,
                                                availability=f"{ch_kind}_required",
                                                package_name=pkg_name,
                                                plugin_id="direct_http",
                                                plugin_name="Protected Download",
                                                status_note=f"🔒 {ch_msg}" if ch_kind == "password" else f"🛡️ {ch_msg}",
                                            ),
                                            context,
                                            local_found,
                                        )
                    finally:
                        sr.close()
                except Exception:
                    return []
                return local_found

            existing_urls = {f.url for f in found}
            if use_parallel and len(subpages_batch) > 1:
                def _run_subpage_worker(sub_u: str):
                    if _is_cancelled(context):
                        return []
                    w_sess = _clone_requests_session(session) or session
                    try:
                        if app_obj is not None:
                            with app_obj.app_context():
                                try:
                                    return _fetch_and_extract_subpage(sub_u, w_sess)
                                finally:
                                    from app.extensions import db
                                    db.session.remove()
                        return _fetch_and_extract_subpage(sub_u, w_sess)
                    finally:
                        if w_sess is not session:
                            w_sess.close()

                with ThreadPoolExecutor(max_workers=min(MAX_SUBPAGE_WORKERS, len(subpages_batch))) as pool:
                    futures = [pool.submit(_run_subpage_worker, u) for u in subpages_batch]
                    for fut in as_completed(futures):
                        if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                            for pending in futures:
                                pending.cancel()
                            break
                        try:
                            sub_list = fut.result()
                        except Exception:
                            continue
                        for sl in sub_list:
                            if len(found) >= MAX_TOTAL_EXTRACTED:
                                break
                            if sl.url not in existing_urls:
                                existing_urls.add(sl.url)
                                found.append(sl)
            else:
                for sub_u in subpages_batch:
                    if _is_cancelled(context) or len(found) >= MAX_TOTAL_EXTRACTED:
                        break
                    for sl in _fetch_and_extract_subpage(sub_u, session):
                        if len(found) >= MAX_TOTAL_EXTRACTED:
                            break
                        if sl.url not in existing_urls:
                            existing_urls.add(sl.url)
                            found.append(sl)
                    visited_pages.add(sub_u.split("#", 1)[0].rstrip("/"))

        return found

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        cfg = context.get("plugin_config", {})
        raw_exts = cfg.get("extensions_csv", ",".join(DEFAULT_CRAWL_EXTENSIONS))
        allowed_exts = tuple(
            e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}"
            for e in raw_exts.split(",")
            if e.strip()
        )

        resp = None
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                resp = session.get(url, stream=True, allow_redirects=True, timeout=25)
                last_exc = None
                break
            except Exception as exc:
                last_exc = exc
                if attempt == 0 and isinstance(
                    exc,
                    (
                        requests.exceptions.SSLError,
                        requests.exceptions.ConnectionError,
                        requests.exceptions.Timeout,
                    ),
                ):
                    continue
                break

        if resp is None:
            exc = last_exc or RuntimeError("Connection failed")
            ext_ok, ext_fn = url_matches_download_extension(url, allowed_exts)
            if ext_ok:
                fn = ext_fn or filename_from_url(url, "download.bin")
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=url,
                        filename=fn,
                        availability="unverified",
                        package_name=(context.get("package_name") or guess_package_name(fn))[:120],
                        plugin_id="direct_http",
                        plugin_name="Direct HTTP/HTTPS",
                        status_note=f"Probe deferred ({type(exc).__name__})",
                    )
                ]
            err_list = context.get("probe_errors")
            if isinstance(err_list, list):
                host_label = urlparse(url).hostname or url
                err_list.append(
                    f"Could not reach {host_label} over Tor ({type(exc).__name__}) — retry or rotate Tor exit."
                )
            return []

        try:
            if resp.status_code in (404, 410):
                return []
            final_url = resp.url or url
            ctype = (resp.headers.get("Content-Type") or "").lower()
            cdisp = (resp.headers.get("Content-Disposition") or "").lower()
            cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
            server_hdr = (resp.headers.get("Server") or "").lower()
            cf_mitigated = (resp.headers.get("cf-mitigated") or "").lower()

            # Cloudflare / WAF / anti-bot gates frequently return HTTP 403, 429, or 503 with an HTML
            # challenge or Tor-exit block page. Inspect BEFORE raise_for_status() so LinkGrabber
            # surfaces the interactive Verify / Rotate Tor Exit workflow instead of "Nothing found".
            if resp.status_code in (403, 429, 503):
                ch_html = read_bounded_html(resp) if (not ctype or "html" in ctype or "text/" in ctype) else ""
                ch_kind, ch_msg = detect_html_challenge_kind(ch_html, final_url)
                is_cf_or_waf = (
                    ch_kind in ("password", "captcha")
                    or cf_mitigated == "challenge"
                    or ("cloudflare" in server_hdr)
                    or any(
                        m in (ch_html or "")[:32000].lower()
                        for m in ("cloudflare", "captcha", "access denied", "you have been blocked", "ddos-guard", "security check")
                    )
                )
                if is_cf_or_waf:
                    ch_fname = filename_from_url(final_url, "protected_webpage")
                    resolved_kind = ch_kind if ch_kind in ("password", "captcha") else "captcha"
                    resolved_msg = (
                        ch_msg
                        or f"Cloudflare / WAF blocked or challenged this Tor exit (HTTP {resp.status_code})."
                    )
                    return [
                        PluginResolvedLink(
                            url=final_url,
                            resolved_url=final_url,
                            filename=ch_fname,
                            availability=f"{resolved_kind}_required",
                            package_name=(context.get("package_name") or guess_package_name(ch_fname))[:120],
                            plugin_id="generic_page_scraper",
                            plugin_name="Protected Webpage",
                            status_note=f"🔒 {resolved_msg}" if resolved_kind == "password" else f"🛡️ {resolved_msg}",
                        )
                    ]

            if resp.status_code >= 400:
                err_list = context.get("probe_errors")
                if isinstance(err_list, list):
                    host_label = urlparse(final_url).hostname or final_url
                    err_list.append(
                        f"{host_label} returned HTTP {resp.status_code} over Tor — retry or rotate Tor exit."
                    )
                return []

            # 1. Direct binary file or explicit attachment -> close stream immediately (0 body download!)
            if ("text/html" not in ctype and "application/xhtml" not in ctype) or "attachment" in cdisp or cd_name:
                fname = cd_name or filename_from_url(final_url, "download.bin")
                cl = resp.headers.get("Content-Length", "")
                fsize = int(cl) if cl.isdigit() else None
                return [
                    PluginResolvedLink(
                        url=final_url,
                        resolved_url=final_url,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability="online",
                        package_name=(context.get("package_name") or guess_package_name(fname))[:120],
                        plugin_id="direct_http",
                        plugin_name="Direct HTTP/HTTPS",
                        status_note=(
                            "Direct Attachment"
                            if ("attachment" in cdisp or cd_name)
                            else (f"HTTP {resp.status_code} • {ctype.split(';')[0].strip()}" if ctype else f"HTTP {resp.status_code}")
                        ),
                    )
                ]

            # 2. If redirected to a dedicated hoster/media plugin URL, let that plugin resolve it!
            user_id = int(context.get("user_id") or 0)
            if final_url != url and user_id > 0:
                from app.services.plugin_manager import plugin_manager
                redir_plugin = plugin_manager.match_plugin_for_url(
                    final_url,
                    user_id=user_id,
                    extra_ctx={"package_name": context.get("package_name", "")},
                )
                if redir_plugin.plugin_id not in ("direct_http", "generic_page_scraper"):
                    resp.close()
                    sub_ctx = plugin_manager.build_context(user_id=user_id, plugin_id=redir_plugin.plugin_id, extra=context)
                    return redir_plugin.probe(final_url, session, sub_ctx)

            html_text = read_bounded_html(resp)
        finally:
            resp.close()

        extracted = self.extract_from_html(html_text, final_url, session=session, context=context)
        if extracted:
            return extracted

        # If the root page itself is gated behind a CAPTCHA or password prompt, surface it interactively!
        ch_kind, ch_msg = detect_html_challenge_kind(html_text, final_url)
        if ch_kind in ("password", "captcha"):
            ch_fname = filename_from_url(final_url, "protected_webpage")
            return [
                PluginResolvedLink(
                    url=final_url,
                    resolved_url=final_url,
                    filename=ch_fname,
                    availability=f"{ch_kind}_required",
                    package_name=(context.get("package_name") or guess_package_name(ch_fname))[:120],
                    plugin_id="generic_page_scraper",
                    plugin_name="Protected Webpage",
                    status_note=f"🔒 {ch_msg}" if ch_kind == "password" else f"🛡️ {ch_msg}",
                )
            ]
        return []
