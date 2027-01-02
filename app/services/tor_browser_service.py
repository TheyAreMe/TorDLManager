"""
TorLoader - Zero-Leak Tor Browser Proxy Service ("Tor Safest Mode")
Fetches public HTTP(S) and .onion webpages strictly through Tor SOCKS5h with:
- Strict SSRF protection (blocks localhost, loopback, RFC1918 LAN, link-local, non-HTTP schemes, and redirect hops)
- Per-user ephemeral isolated CookieJars + Tor circuit isolation salts (with instant New Identity reset)
- Zero-leak HTML/CSS rewriting (strips all remote <script>, on* handlers, javascript: URIs, preconnect/dns-prefetch)
- Preserves clean original remote URLs via data-tl-orig-href / data-tl-orig-src for clipboard copying & LinkGrabber
- Binary download interception with inline Send-to-LinkGrabber / Copy-URL / Download-Now card
"""
from collections import OrderedDict
from dataclasses import dataclass, field
import html as html_lib
import ipaddress
import re
import threading
import time
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup
from flask import current_app
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
import requests

from app.plugins.base import filename_from_url, parse_content_disposition_filename
from app.plugins.generic_page_scraper import (
    DEFAULT_CRAWL_EXTENSIONS,
    EXPLICIT_DOWNLOAD_PATH_RE,
    PLAIN_URL_RE,
    _clean_extracted_url,
    unwrap_redirector_url,
    url_matches_download_extension,
)
from app.services.tor_service import TorKillSwitchError, is_tor_transport_error, tor_service

TOR_BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
DEFAULT_SEARCH_ENGINE_URL = "https://lite.duckduckgo.com/lite/"

MAX_HTML_BYTES = 5 * 1024 * 1024     # 5 MB cap for HTML/text pages
MAX_ASSET_BYTES = 10 * 1024 * 1024   # 10 MB cap for CSS/images/fonts
MAX_REDIRECTS = 8
SESSION_TTL_SECONDS = 30 * 60        # 30-minute idle TTL per user session

# Per-user short-lived in-memory static asset cache (CSS, images, icons, JS)
ASSET_CACHE_TTL_SECONDS = 300        # 5 minutes
ASSET_CACHE_MAX_ITEMS = 120
ASSET_CACHE_MAX_ITEM_BYTES = 1024 * 1024       # 1 MB per cached asset
ASSET_CACHE_MAX_TOTAL_BYTES = 16 * 1024 * 1024 # 16 MB per user

# Per-user keep-alive HTTP session pool (isolated by user_id + isolation_salt + origin)
HTTP_POOL_MAX_PER_ORIGIN = 2
HTTP_POOL_MAX_ORIGINS = 12

# Server-side ad/tracker domain blocklist (skips round-trips over Tor completely)
TRACKER_DOMAINS = frozenset(
    {
        "doubleclick.net",
        "googlesyndication.com",
        "google-analytics.com",
        "googletagmanager.com",
        "googleadservices.com",
        "adservice.google.com",
        "connect.facebook.net",
        "pixel.facebook.com",
        "scorecardresearch.com",
        "quantserve.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "criteo.net",
        "adnxs.com",
        "pubmatic.com",
        "rubiconproject.com",
        "openx.net",
        "adsrvr.org",
        "moatads.com",
        "hotjar.com",
        "mixpanel.com",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "sentry.io",
        "newrelic.com",
        "nr-data.net",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "exoclick.com",
        "juicyads.com",
        "trafficjunky.net",
        "adsterra.com",
        "mgid.com",
        "revcontent.com",
        "mc.yandex.ru",
        "bat.bing.com",
        "clarity.ms",
        "ads-twitter.com",
        "analytics.twitter.com",
        "analytics.tiktok.com",
        "amazon-adsystem.com",
    }
)


def is_blocked_tracker_url(url: str) -> bool:
    """Returns True if URL belongs to a known ad/tracker domain (blocked before hitting Tor)."""
    if not url:
        return False
    try:
        host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
    except Exception:
        return False
    if not host:
        return False
    if host in TRACKER_DOMAINS:
        return True
    parts = host.split(".")
    for i in range(1, len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in TRACKER_DOMAINS:
            return True
    return False

BROWSER_RENDER_CSP = (
    "default-src 'none'; "
    "script-src 'none'; "
    "img-src 'self' data: blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "font-src 'self' data:; "
    "media-src 'self' data: blob:; "
    "form-action 'self'; "
    "frame-ancestors 'self'; "
    "base-uri 'none'; "
    "object-src 'none'; "
    "connect-src 'none'"
)

BROWSER_ASSET_CSP = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:"
)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
}

DOWNLOAD_EXT_RE = re.compile(
    r"\.(zip|rar|7z|tar|gz|bz2|xz|iso|img|dmg|exe|msi|apk|deb|rpm|mp4|mkv|avi|mov|mp3|flac|wav|pdf|epub|torrent)(\?|$)",
    re.IGNORECASE,
)

BINARY_MIME_PREFIXES = (
    "application/zip",
    "application/x-zip",
    "application/x-rar",
    "application/x-7z",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/octet-stream",
    "application/x-iso9660",
    "application/vnd.android.package-archive",
    "application/x-msdownload",
    "application/pdf",
    "video/",
    "audio/",
)

CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)(.*?)\1\s*\)", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"@import\s+(?:url\(\s*)?(['\"])(.*?)\1\s*\)?", re.IGNORECASE)


class BrowserUrlError(ValueError):
    """Raised when a target URL is unsafe, non-HTTP(S), or points to an internal/private host."""


def normalize_user_input_to_url(raw_input: str) -> str:
    """Converts address-bar input into a safe URL, or routes non-URL queries to DuckDuckGo Lite."""
    text = (raw_input or "").strip()
    if not text:
        raise BrowserUrlError("Please enter a URL or search query.")

    lower = text.lower()
    if re.match(r"^(javascript|vbscript|data|file|ftp|gopher|blob|about|chrome|edge):", lower):
        raise BrowserUrlError(f"Unsupported or blocked URL scheme in '{text[:64]}'.")

    if lower.startswith(("http://", "https://")):
        return validate_target_url(text)

    # Search phrase if it contains whitespace or doesn't look like a domain
    if any(ch.isspace() for ch in text) or "." not in text:
        return f"{DEFAULT_SEARCH_ENGINE_URL}?q={quote_plus(text)}"

    # Hostname/domain entered without scheme: default .onion to http://, clearnet to https://
    first_seg = text.split("/", 1)[0].split(":", 1)[0].lower()
    scheme = "http" if first_seg.endswith(".onion") else "https"
    return validate_target_url(f"{scheme}://{text}")


def validate_target_url(url: str) -> str:
    """Strict SSRF guard allowing only public HTTP(S) domains and .onion hidden services."""
    raw = (url or "").strip()
    if not raw:
        raise BrowserUrlError("Target URL is required.")
    if len(raw) > 4096:
        raise BrowserUrlError("URL exceeds maximum allowed length (4096 chars).")

    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise BrowserUrlError(f"Only http:// and https:// URLs are allowed (got '{parsed.scheme or 'none'}').")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise BrowserUrlError("URL must contain a valid hostname.")

    if host in BLOCKED_HOSTNAMES or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        raise BrowserUrlError(f"Access to internal or local host '{host}' is blocked for security.")

    # Explicitly allow Tor v3 / v2 .onion hidden services (resolved strictly inside Tor via socks5h://)
    if host.endswith(".onion"):
        return raw

    # Reject raw IP addresses that are private, loopback, link-local, multicast, reserved, or unspecified
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise BrowserUrlError(f"Access to private/internal IP '{host}' is blocked for security.")
    elif "." not in host:
        # Regular domain name: ensure it has a dot (prevents single-label intranet hostnames like http://nas/)
        raise BrowserUrlError(f"Single-label local hostname '{host}' is blocked for security.")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise BrowserUrlError(f"Invalid port in URL: {exc}") from exc

    return raw


BROWSER_SECURITY_MODES = ("safest", "medium")
BROWSER_MEDIA_TOKEN_SALT = "tl-browser-media-v1"
BROWSER_MEDIA_TOKEN_MAX_AGE = 3600  # 1 hour


def make_browser_media_token(user_id: int) -> str:
    """Mints a short-lived HMAC-signed token scoped ONLY to Tor Browser asset/script/proxy routes."""
    s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=BROWSER_MEDIA_TOKEN_SALT)
    return s.dumps({"uid": int(user_id)})


def verify_browser_media_token(token: str) -> int | None:
    """Validates a scoped Tor Browser media token and returns the user_id, or None."""
    if not token:
        return None
    try:
        s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=BROWSER_MEDIA_TOKEN_SALT)
        data = s.loads(token, max_age=BROWSER_MEDIA_TOKEN_MAX_AGE)
        uid = int(data.get("uid", 0))
        return uid if uid > 0 else None
    except (BadSignature, SignatureExpired, ValueError, TypeError):
        return None


def normalize_security_mode(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    return val if val in BROWSER_SECURITY_MODES else "safest"


def build_render_csp(mode: str, app_origin: str = "") -> str:
    norm = normalize_security_mode(mode)
    if norm == "medium":
        origin = (app_origin or "").strip().rstrip("/")
        if origin and re.match(r"^https?://[A-Za-z0-9.\-:\[\]]+$", origin):
            src = origin
        else:
            src = "'self'"
        return (
            "default-src 'none'; "
            f"script-src {src} 'unsafe-inline' 'unsafe-eval'; "
            f"connect-src {src}; "
            f"img-src {src} data: blob:; "
            f"style-src {src} 'unsafe-inline'; "
            f"font-src {src} data:; "
            "media-src 'none'; "
            "frame-src 'none'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            f"form-action {src}; "
            "frame-ancestors 'self'"
        )
    return BROWSER_RENDER_CSP


def _proxy_render_href(abs_url: str, mode: str = "safest", media_token: str = "") -> str:
    norm = normalize_security_mode(mode)
    tok_qs = f"&__tl_tok={quote(media_token, safe='')}" if (norm == "medium" and media_token) else ""
    if norm == "medium":
        return f"/api/browser/render?mode=medium&url={quote(abs_url, safe='')}{tok_qs}"
    return f"/api/browser/render?url={quote(abs_url, safe='')}"


def _proxy_asset_href(abs_url: str, media_token: str = "") -> str:
    tok_qs = f"&__tl_tok={quote(media_token, safe='')}" if media_token else ""
    return f"/api/browser/asset?url={quote(abs_url, safe='')}{tok_qs}"


def _proxy_script_href(abs_url: str, media_token: str = "") -> str:
    tok_qs = f"&__tl_tok={quote(media_token, safe='')}" if media_token else ""
    return f"/api/browser/script?url={quote(abs_url, safe='')}{tok_qs}"


def _is_safe_proxied_http_url(url: str) -> bool:
    try:
        validate_target_url(url)
        return True
    except BrowserUrlError:
        return False


def rewrite_css_content(css_text: str, base_url: str, media_token: str = "") -> str:
    """Rewrites CSS url(...) and @import rules to route strictly through /api/browser/asset."""
    if not css_text:
        return ""

    def _repl_url(m: re.Match) -> str:
        quote_ch = m.group(1) or ""
        raw_ref = (m.group(2) or "").strip()
        if not raw_ref or raw_ref.startswith(("#", "data:", "blob:", "/api/browser/")):
            return m.group(0)
        if raw_ref.lower().startswith(("javascript:", "vbscript:")):
            return "url('')"
        abs_url = urljoin(base_url, raw_ref)
        if not _is_safe_proxied_http_url(abs_url) or is_blocked_tracker_url(abs_url):
            return "url('')"
        return f"url({quote_ch}{_proxy_asset_href(abs_url, media_token)}{quote_ch})"

    def _repl_import(m: re.Match) -> str:
        quote_ch = m.group(1)
        raw_ref = (m.group(2) or "").strip()
        if not raw_ref or raw_ref.startswith(("data:", "blob:", "/api/browser/")):
            return m.group(0)
        abs_url = urljoin(base_url, raw_ref)
        if not _is_safe_proxied_http_url(abs_url) or is_blocked_tracker_url(abs_url):
            return ""
        return f"@import url({quote_ch}{_proxy_asset_href(abs_url, media_token)}{quote_ch})"

    rewritten = CSS_IMPORT_RE.sub(_repl_import, css_text)
    rewritten = CSS_URL_RE.sub(_repl_url, rewritten)
    return rewritten


def _rewrite_srcset(srcset_val: str, base_url: str, media_token: str = "") -> str:
    parts = []
    for candidate in (srcset_val or "").split(","):
        item = candidate.strip()
        if not item:
            continue
        tokens = item.split(None, 1)
        raw_u = tokens[0]
        descriptor = f" {tokens[1]}" if len(tokens) > 1 else ""
        if raw_u.startswith(("data:", "blob:")):
            parts.append(f"{raw_u}{descriptor}")
            continue
        abs_u = urljoin(base_url, raw_u)
        if _is_safe_proxied_http_url(abs_u):
            parts.append(f"{_proxy_asset_href(abs_u, media_token)}{descriptor}")
    return ", ".join(parts)


def _is_probable_download_url(abs_u: str, has_download_attr: bool = False, user_id: int = 0) -> bool:
    if has_download_attr or DOWNLOAD_EXT_RE.search(abs_u) or EXPLICIT_DOWNLOAD_PATH_RE.search(abs_u):
        return True
    matched_ext, _ = url_matches_download_extension(abs_u, DEFAULT_CRAWL_EXTENSIONS)
    if matched_ext:
        return True
    if user_id > 0:
        try:
            from app.services.plugin_manager import plugin_manager

            mp = plugin_manager.match_plugin_for_url(abs_u, user_id=user_id)
            if mp.plugin_id not in ("direct_http", "generic_page_scraper", "container_links"):
                return True
        except Exception:
            pass
    return False


def _build_medium_mode_shim(
    final_url: str,
    page_title: str,
    via_tor: bool,
    exit_ip: str,
    app_origin: str,
    media_token: str = "",
) -> str:
    """
    Lightweight first-run JS shim injected in Medium (JS Proxied) mode.
    Runs inside an opaque-origin sandbox (no allow-same-origin) so remote scripts
    cannot access TorLoader's session cookies/DOM while still routing fetch/XHR
    strictly through TorLoader's Tor SOCKS5h proxy and blocking WebRTC/WS leaks.
    """
    import json

    meta_json = json.dumps(
        {
            "finalUrl": final_url,
            "title": page_title,
            "viaTor": bool(via_tor),
            "exitIp": exit_ip or "",
            "mode": "medium",
            "appOrigin": (app_origin or "").rstrip("/"),
            "mediaToken": media_token or "",
        }
    )
    return f"""(function(){{
  var __TL = {meta_json};
  var BASE = __TL.finalUrl || "";
  var TOK_QS = __TL.mediaToken ? ("&__tl_tok=" + encodeURIComponent(__TL.mediaToken)) : "";
  var PROXY_BASE = (__TL.appOrigin || "") + "/api/browser/proxy?url=";
  var RENDER_BASE = (__TL.appOrigin || "") + "/api/browser/render?mode=medium&url=";
  var ASSET_BASE = (__TL.appOrigin || "") + "/api/browser/asset?url=";
  var SCRIPT_BASE = (__TL.appOrigin || "") + "/api/browser/script?url=";
  function absHttp(u){{
    if (!u || typeof u !== "string") return "";
    var s = u.trim();
    if (!s || s.indexOf("data:") === 0 || s.indexOf("blob:") === 0 || s.indexOf("javascript:") === 0 || s.indexOf("mailto:") === 0 || s[0] === "#") return "";
    if (__TL.appOrigin && s.indexOf(__TL.appOrigin + "/api/browser/") === 0) return "";
    if (s.indexOf("/api/browser/") === 0) return "";
    try {{
      var resolved = new URL(s, BASE).href;
      if (resolved.indexOf("http://") === 0 || resolved.indexOf("https://") === 0) return resolved;
    }} catch(_) {{}}
    return "";
  }}
  function toProxy(u){{ var a = absHttp(u); return a ? (PROXY_BASE + encodeURIComponent(a) + TOK_QS) : u; }}
  function toAsset(u){{ var a = absHttp(u); return a ? (ASSET_BASE + encodeURIComponent(a) + TOK_QS) : u; }}
  function toScript(u){{ var a = absHttp(u); return a ? (SCRIPT_BASE + encodeURIComponent(a) + TOK_QS) : u; }}
  function post(type, payload){{
    try {{ window.parent.postMessage(Object.assign({{type:type}}, payload || {{}}), __TL.appOrigin || "*"); }} catch(_) {{}}
  }}
  // Block non-HTTP leak vectors (WebRTC, WebSockets, EventSource, Service Workers)
  try {{ window.RTCPeerConnection = undefined; }} catch(_) {{}}
  try {{ window.webkitRTCPeerConnection = undefined; }} catch(_) {{}}
  try {{ window.mozRTCPeerConnection = undefined; }} catch(_) {{}}
  try {{ window.WebSocket = function(){{ throw new Error("WebSocket disabled in TorLoader Medium Mode"); }}; }} catch(_) {{}}
  try {{ window.EventSource = function(){{ throw new Error("EventSource disabled in TorLoader Medium Mode"); }}; }} catch(_) {{}}
  try {{ if (navigator && navigator.sendBeacon) {{ navigator.sendBeacon = function(u){{ return false; }}; }} }} catch(_) {{}}
  // Route fetch() strictly through TorLoader Tor proxy
  if (typeof window.fetch === "function") {{
    var origFetch = window.fetch;
    window.fetch = function(input, init){{
      try {{
        if (typeof input === "string") {{
          input = toProxy(input);
        }} else if (input && typeof input.url === "string") {{
          var nu = toProxy(input.url);
          if (nu !== input.url) input = new Request(nu, input);
        }}
      }} catch(_) {{}}
      return origFetch.call(this, input, init);
    }};
  }}
  // Route XMLHttpRequest.open() strictly through TorLoader Tor proxy
  if (window.XMLHttpRequest && window.XMLHttpRequest.prototype) {{
    var origOpen = window.XMLHttpRequest.prototype.open;
    window.XMLHttpRequest.prototype.open = function(method, url){{
      try {{
        if (typeof url === "string") arguments[1] = toProxy(url);
      }} catch(_) {{}}
      return origOpen.apply(this, arguments);
    }};
  }}
  // Ensure dynamically inserted <img> / <script> elements route via Tor proxy
  try {{
    var descSrc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
    if (descSrc && descSrc.set) {{
      Object.defineProperty(HTMLImageElement.prototype, "src", {{
        get: descSrc.get,
        set: function(v){{ return descSrc.set.call(this, toAsset(v)); }},
        configurable: true
      }});
    }}
    var descSc = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, "src");
    if (descSc && descSc.set) {{
      Object.defineProperty(HTMLScriptElement.prototype, "src", {{
        get: descSc.get,
        set: function(v){{ return descSc.set.call(this, toScript(v)); }},
        configurable: true
      }});
    }}
  }} catch(_) {{}}
  // Notify parent SPA for URL bar, title, Back/Forward history, Copy, and Right-Click menu
  post("TL_BROWSER_PAGE_META", {{ url: BASE, title: __TL.title || document.title || "", viaTor: __TL.viaTor, exitIp: __TL.exitIp, mode: "medium" }});
  document.addEventListener("DOMContentLoaded", function(){{
    post("TL_BROWSER_PAGE_META", {{ url: BASE, title: document.title || __TL.title || "", viaTor: __TL.viaTor, exitIp: __TL.exitIp, mode: "medium" }});
  }});
  document.addEventListener("selectionchange", function(){{
    try {{
      var s = document.getSelection ? document.getSelection().toString().trim() : "";
      post("TL_BROWSER_SELECTION", {{ text: s }});
    }} catch(_) {{}}
  }});
  document.addEventListener("copy", function(){{
    try {{
      var s = document.getSelection ? document.getSelection().toString().trim() : "";
      if (s) post("TL_BROWSER_COPY", {{ text: s }});
    }} catch(_) {{}}
  }});
  document.addEventListener("contextmenu", function(ev){{
    ev.preventDefault();
    var t = ev.target && ev.target.nodeType === 3 ? ev.target.parentElement : ev.target;
    var linkEl = t && t.closest ? t.closest("[data-tl-orig-href], a[href]") : null;
    var linkUrl = "";
    if (linkEl) {{
      linkUrl = linkEl.getAttribute("data-tl-orig-href") || "";
      if (!linkUrl) {{
        var rh = linkEl.getAttribute("href") || "";
        var a = absHttp(rh);
        if (a) linkUrl = a;
      }}
    }}
    var imgEl = t && t.closest ? t.closest("img[data-tl-orig-src]") : null;
    var sel = document.getSelection ? document.getSelection().toString().trim() : "";
    post("TL_BROWSER_CONTEXT_MENU", {{
      x: ev.clientX, y: ev.clientY,
      selectionText: sel,
      linkUrl: linkUrl,
      imgUrl: imgEl ? (imgEl.getAttribute("data-tl-orig-src") || "") : "",
      pageUrl: BASE
    }});
  }});
  document.addEventListener("click", function(ev){{
    var t = ev.target && ev.target.nodeType === 3 ? ev.target.parentElement : ev.target;
    if (!t || !t.closest) return;
    var ab = t.closest("[data-tl-send-lg], [data-tl-quick-dl], [data-tl-copy-url], [data-tl-open-tor-modal], [data-tl-reload]");
    if (ab) {{
      ev.preventDefault();
      if (ab.hasAttribute("data-tl-send-lg")) post("TL_BROWSER_ACTION", {{ action: "send_lg", value: ab.getAttribute("data-tl-send-lg") }});
      else if (ab.hasAttribute("data-tl-quick-dl")) post("TL_BROWSER_ACTION", {{ action: "quick_dl", value: ab.getAttribute("data-tl-quick-dl") }});
      else if (ab.hasAttribute("data-tl-copy-url")) post("TL_BROWSER_ACTION", {{ action: "copy_url", value: ab.getAttribute("data-tl-copy-url") }});
      else if (ab.hasAttribute("data-tl-open-tor-modal")) post("TL_BROWSER_ACTION", {{ action: "open_tor_modal" }});
      else if (ab.hasAttribute("data-tl-reload")) post("TL_BROWSER_ACTION", {{ action: "reload" }});
      return;
    }}
    var a = t.closest("a[data-tl-orig-href]");
    if (a) {{
      var orig = a.getAttribute("data-tl-orig-href") || "";
      if (orig && (ev.ctrlKey || ev.metaKey || ev.button === 1)) {{
        ev.preventDefault();
        post("TL_BROWSER_OPEN_TAB", {{ url: orig }});
      }} else if (orig) {{
        post("TL_BROWSER_NAV_START", {{ url: orig }});
      }}
    }}
  }}, true);
  document.addEventListener("keydown", function(ev){{
    if (ev.key === "Escape") post("TL_BROWSER_CLOSE_MENU", {{}});
  }});
}})();"""


def rewrite_html_document(
    raw_html: str,
    final_url: str,
    transport_meta: dict,
    user_id: int = 0,
    security_mode: str = "safest",
    app_origin: str = "",
    media_token: str = "",
) -> tuple[str, str, list[dict]]:
    """
    Rewrites an HTML page for safe, zero-leak display inside TorLoader's sandboxed iframe.
    Returns (rewritten_html, page_title, extracted_links).
    """
    mode = normalize_security_mode(security_mode)
    allow_js = mode == "medium"
    tok = media_token if allow_js else ""
    soup = BeautifulSoup(raw_html or "", "lxml")

    # Determine effective base URL (if page declared <base href>) then remove <base>
    base_url = final_url
    for base_tag in soup.find_all("base"):
        href = (base_tag.get("href") or "").strip()
        if href:
            cand = urljoin(final_url, href)
            if _is_safe_proxied_http_url(cand):
                base_url = cand
        base_tag.decompose()

    # Always strip plugin/frame tags; only strip <script> in Safest mode
    strip_tags = ["object", "embed", "applet", "iframe", "frame", "frameset"]
    if not allow_js:
        strip_tags.append("script")
    for tag in soup.find_all(strip_tags):
        tag.decompose()

    # In Medium mode, route external <script src> strictly through /api/browser/script
    if allow_js:
        for script_tag in soup.find_all("script"):
            for bad_attr in ("integrity", "nonce", "crossorigin"):
                if script_tag.has_attr(bad_attr):
                    del script_tag[bad_attr]
            s_src = (script_tag.get("src") or "").strip()
            if s_src:
                abs_s = urljoin(base_url, s_src)
                if _is_safe_proxied_http_url(abs_s) and not is_blocked_tracker_url(abs_s):
                    script_tag["data-tl-orig-src"] = abs_s
                    script_tag["src"] = _proxy_script_href(abs_s, tok)
                else:
                    script_tag.decompose()

    # Strip meta CSP / refresh tags that could break framing or trigger unproxied redirects
    meta_refresh_target = ""
    for meta in soup.find_all("meta"):
        http_eq = (meta.get("http-equiv") or "").strip().lower()
        if http_eq in ("content-security-policy", "x-frame-options", "set-cookie"):
            meta.decompose()
        elif http_eq == "refresh":
            content = (meta.get("content") or "")
            m = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", content, re.IGNORECASE)
            if m:
                cand = urljoin(base_url, m.group(1).strip())
                if _is_safe_proxied_http_url(cand):
                    meta_refresh_target = cand
            meta.decompose()

    # Strip integrity/nonce/ping/srcdoc; strip on* handlers only in Safest mode; rewrite inline style=""
    for tag in soup.find_all(True):
        attrs_to_del = []
        for attr_name in list(tag.attrs.keys()):
            low_attr = attr_name.lower()
            if (not allow_js and low_attr.startswith("on")) or low_attr in ("integrity", "nonce", "ping", "srcdoc"):
                attrs_to_del.append(attr_name)
        for attr_name in attrs_to_del:
            del tag.attrs[attr_name]

        if tag.has_attr("style") and isinstance(tag.get("style"), str):
            tag["style"] = rewrite_css_content(tag["style"], base_url, tok)

    # Rewrite <style> blocks
    for style_tag in soup.find_all("style"):
        if style_tag.string:
            style_tag.string.replace_with(rewrite_css_content(style_tag.string, base_url, tok))

    # Rewrite <link> tags (stylesheets & icons -> asset proxy; strip preconnect/dns-prefetch leaks)
    for link_tag in soup.find_all("link"):
        rels = [r.lower() for r in (link_tag.get("rel") or [])]
        if any(r in ("preconnect", "dns-prefetch", "prefetch", "prerender", "modulepreload", "manifest") for r in rels):
            link_tag.decompose()
            continue
        href = (link_tag.get("href") or "").strip()
        if not href or href.startswith("data:"):
            continue
        if any(r in ("stylesheet", "icon", "shortcut", "apple-touch-icon", "preload") for r in rels):
            abs_u = urljoin(base_url, href)
            if _is_safe_proxied_http_url(abs_u) and not is_blocked_tracker_url(abs_u):
                link_tag["href"] = _proxy_asset_href(abs_u, tok)
            else:
                link_tag.decompose()

    # Rewrite media / image sources (+ promote lazy data-src attributes when JS is disabled)
    for img in soup.find_all(["img", "source", "video", "audio", "input"]):
        if img.name == "img":
            cur_src = (img.get("src") or "").strip()
            lazy_src = (img.get("data-src") or img.get("data-original") or img.get("data-lazy-src") or "").strip()
            if lazy_src and (not cur_src or cur_src.startswith("data:image/gif") or "blank." in cur_src.lower()):
                img["src"] = lazy_src

        for attr in ("src", "poster"):
            val = (img.get(attr) or "").strip()
            if not val or val.startswith(("data:", "blob:")):
                continue
            abs_u = urljoin(base_url, val)
            if _is_safe_proxied_http_url(abs_u) and not is_blocked_tracker_url(abs_u):
                img[f"data-tl-orig-{attr}"] = abs_u
                img[attr] = _proxy_asset_href(abs_u, tok)
                if img.name == "img":
                    # Never let slow Tor image fetches block the page load / browser chrome
                    img["loading"] = "lazy"
                    img["decoding"] = "async"
            else:
                del img[attr]

        if img.has_attr("srcset"):
            rewritten_ss = _rewrite_srcset(str(img.get("srcset") or ""), base_url, tok)
            if rewritten_ss:
                img["srcset"] = rewritten_ss
            else:
                del img["srcset"]

    # Rewrite <a> and <area> hyperlinks + extract deduplicated link inventory
    extracted_links: list[dict] = []
    seen_links: set[str] = set()
    for a in soup.find_all(["a", "area"]):
        href = (a.get("href") or "").strip()
        if a.has_attr("target"):
            del a["target"]
        if not href or href.startswith("#") or href.lower().startswith("mailto:"):
            continue
        if href.lower().startswith(("javascript:", "vbscript:", "data:")):
            a["href"] = "#"
            continue

        abs_u = urljoin(base_url, href)
        if not _is_safe_proxied_http_url(abs_u):
            a["href"] = "#"
            continue

        clean_orig_u = unwrap_redirector_url(abs_u)
        if not _is_safe_proxied_http_url(clean_orig_u):
            clean_orig_u = abs_u

        a["data-tl-orig-href"] = clean_orig_u
        a["href"] = _proxy_render_href(abs_u, mode, tok)

        if clean_orig_u not in seen_links and len(extracted_links) < 250:
            seen_links.add(clean_orig_u)
            label = " ".join((a.get_text(" ", strip=True) or "").split())[:120]
            if not label:
                label = filename_from_url(clean_orig_u, clean_orig_u[:80])
            extracted_links.append(
                {
                    "url": clean_orig_u,
                    "text": label,
                    "is_download_hint": _is_probable_download_url(
                        clean_orig_u,
                        has_download_attr=a.has_attr("download"),
                        user_id=user_id,
                    ),
                }
            )

    # Also capture plain-text URLs inside <pre>/<code>/<textarea> blocks so paste/release pages list all links
    for code_el in soup.find_all(["pre", "code", "textarea"]):
        for m in PLAIN_URL_RE.finditer(code_el.get_text("\n") or ""):
            cand = _clean_extracted_url(m.group(0))
            if not cand or cand in seen_links or len(extracted_links) >= 250:
                continue
            if not _is_safe_proxied_http_url(cand):
                continue
            seen_links.add(cand)
            extracted_links.append(
                {
                    "url": cand,
                    "text": filename_from_url(cand, cand[:80]),
                    "is_download_hint": _is_probable_download_url(cand, has_download_attr=False, user_id=user_id),
                }
            )

    # Rewrite <form> submissions cleanly through /api/browser/render
    for form in soup.find_all("form"):
        if form.has_attr("target"):
            del form["target"]
        raw_action = (form.get("action") or "").strip()
        abs_action = urljoin(base_url, raw_action) if raw_action else final_url
        if not _is_safe_proxied_http_url(abs_action):
            abs_action = final_url
        method = (form.get("method") or "GET").strip().upper()
        if method == "POST":
            form["method"] = "POST"
            form["action"] = _proxy_render_href(abs_action, mode, tok)
            if mode == "medium" and tok:
                tok_hidden = soup.new_tag("input", attrs={"type": "hidden", "name": "__tl_tok", "value": tok})
                form.insert(0, tok_hidden)
        else:
            form["method"] = "GET"
            form["action"] = "/api/browser/render"
            # Preserve existing query params from action URL as hidden inputs + target base URL
            parsed_act = urlparse(abs_action)
            clean_base = urlunparse((parsed_act.scheme, parsed_act.netloc, parsed_act.path or "/", "", "", ""))
            existing_names = {inp.get("name") for inp in form.find_all(["input", "select", "textarea"]) if inp.get("name")}
            for qk, qv in parse_qsl(parsed_act.query, keep_blank_values=True):
                if qk not in ("__tl_target", "__tl_mode", "__tl_tok") and qk not in existing_names:
                    form.insert(0, soup.new_tag("input", attrs={"type": "hidden", "name": qk, "value": qv}))
            hidden = soup.new_tag("input", attrs={"type": "hidden", "name": "__tl_target", "value": clean_base})
            form.insert(0, hidden)
            if mode == "medium":
                mode_hidden = soup.new_tag("input", attrs={"type": "hidden", "name": "__tl_mode", "value": "medium"})
                form.insert(0, mode_hidden)
                if tok:
                    tok_hidden = soup.new_tag("input", attrs={"type": "hidden", "name": "__tl_tok", "value": tok})
                    form.insert(0, tok_hidden)

    # Ensure <head> exists and inject TorLoader metadata + crisp selection defaults
    if soup.html is None:
        wrapper = BeautifulSoup("<html><head></head><body></body></html>", "lxml")
        wrapper.body.append(soup)
        soup = wrapper
    if soup.head is None:
        head_tag = soup.new_tag("head")
        soup.html.insert(0, head_tag)

    title_str = ""
    if soup.title and soup.title.string:
        title_str = " ".join(soup.title.string.split())[:140]
    if not title_str:
        title_str = urlparse(final_url).hostname or final_url[:80]

    for m_name, m_val in (
        ("tl-final-url", final_url),
        ("tl-page-title", title_str),
        ("tl-via-tor", "1" if transport_meta.get("via_tor", True) else "0"),
        ("tl-exit-ip", str(transport_meta.get("exit_ip") or "")),
        ("tl-transport-label", str(transport_meta.get("transport_label") or "Traffic is routed through Tor")),
        ("tl-security-mode", mode),
    ):
        meta_el = soup.new_tag("meta", attrs={"name": m_name, "content": m_val})
        soup.head.insert(0, meta_el)

    # Inject Tor proxy shim as the very first script in <head> when Medium mode is active
    if allow_js:
        shim_tag = soup.new_tag("script")
        shim_tag.string = _build_medium_mode_shim(
            final_url=final_url,
            page_title=title_str,
            via_tor=bool(transport_meta.get("via_tor", True)),
            exit_ip=str(transport_meta.get("exit_ip") or ""),
            app_origin=app_origin,
            media_token=tok,
        )
        soup.head.insert(0, shim_tag)

    # If the page had a meta-refresh redirect, surface a clean clickable banner at top of body
    if meta_refresh_target and soup.body:
        banner = soup.new_tag(
            "div",
            attrs={
                "style": (
                    "padding:8px 14px;background:#1e1b4b;color:#f8fafc;font-family:system-ui,sans-serif;"
                    "font-size:13px;border-bottom:1px solid #6366f1;display:flex;align-items:center;gap:10px;"
                )
            },
        )
        banner.append("This page requested an automatic redirect to: ")
        a_el = soup.new_tag(
            "a",
            attrs={
                "href": _proxy_render_href(meta_refresh_target, mode, tok),
                "data-tl-orig-href": meta_refresh_target,
                "style": "color:#a5b4fc;font-weight:700;word-break:break-all;",
            },
        )
        a_el.string = meta_refresh_target
        banner.append(a_el)
        soup.body.insert(0, banner)

    return str(soup), title_str, extracted_links


def build_status_card_html(
    title: str,
    subtitle: str,
    detail: str,
    target_url: str = "",
    tone: str = "red",
    action_buttons_html: str = "",
    via_tor: bool = True,
    exit_ip: str = "",
) -> str:
    """Renders a clean, self-contained TorLoader-styled status or binary-download card inside the iframe."""
    accent = {"red": "#ef4444", "amber": "#f59e0b", "purple": "#8b5cf6", "green": "#10b981"}.get(tone, "#8b5cf6")
    safe_title = html_lib.escape(title)
    safe_sub = html_lib.escape(subtitle)
    safe_detail = html_lib.escape(detail)
    safe_url = html_lib.escape(target_url)
    url_block = (
        f'<div class="url-box">{safe_url}</div>'
        if target_url
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="tl-final-url" content="{safe_url}">
<meta name="tl-page-title" content="{safe_title}">
<meta name="tl-via-tor" content="{'1' if via_tor else '0'}">
<meta name="tl-exit-ip" content="{html_lib.escape(exit_ip)}">
<title>{safe_title}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    padding: 24px; background: #0f172a; color: #f1f5f9;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  .card {{
    width: 100%; max-width: 620px; background: #1e293b; border: 1px solid rgba(148,163,184,0.28);
    border-top: 4px solid {accent}; border-radius: 14px; padding: 24px 26px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.45);
  }}
  h1 {{ margin: 0 0 6px; font-size: 1.15rem; font-weight: 800; color: {accent}; }}
  .sub {{ font-size: 0.88rem; font-weight: 600; color: #e2e8f0; margin-bottom: 10px; }}
  .detail {{ font-size: 0.84rem; color: #94a3b8; line-height: 1.55; margin-bottom: 14px; }}
  .url-box {{
    padding: 9px 12px; border-radius: 8px; background: #0f172a; border: 1px solid rgba(148,163,184,0.24);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem;
    color: #cbd5e1; word-break: break-all; margin-bottom: 16px;
  }}
  .actions {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .btn {{
    display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 8px;
    border: 1px solid rgba(148,163,184,0.35); background: #334155; color: #f8fafc;
    font-size: 0.82rem; font-weight: 600; cursor: pointer; text-decoration: none;
  }}
  .btn:hover {{ background: #475569; }}
  .btn-primary {{ background: linear-gradient(135deg, #7c3aed, #2563eb); border-color: transparent; }}
  .btn-success {{ background: rgba(16,185,129,0.2); border-color: rgba(16,185,129,0.5); color: #34d399; }}
</style>
</head>
<body>
  <div class="card">
    <h1>{safe_title}</h1>
    <div class="sub">{safe_sub}</div>
    <div class="detail">{safe_detail}</div>
    {url_block}
    <div class="actions">{action_buttons_html}</div>
  </div>
</body>
</html>"""


@dataclass
class TorBrowserSession:
    user_id: int
    cookies: requests.cookies.RequestsCookieJar = field(default_factory=requests.cookies.RequestsCookieJar)
    isolation_salt: int = 1
    last_used: float = field(default_factory=time.monotonic)
    last_page_url: str = ""
    last_page_title: str = ""
    last_links: list[dict] = field(default_factory=list)
    pages_by_url: dict[str, dict] = field(default_factory=dict)
    # Per-origin keep-alive HTTP session pool: origin -> list[(requests.Session, transport_meta)]
    http_pool: dict[str, list[tuple[requests.Session, dict]]] = field(default_factory=dict)
    # Short-lived per-user static asset cache: cache_key -> (ts_monotonic, final_url, status_code, ctype, body)
    asset_cache: OrderedDict = field(default_factory=OrderedDict)
    asset_cache_bytes: int = 0


def _url_origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme.lower()}://{(p.netloc or '').lower()}"


def _close_session_pool(s: TorBrowserSession) -> None:
    for entries in s.http_pool.values():
        for http_sess, _ in entries:
            try:
                http_sess.close()
            except Exception:
                pass
    s.http_pool.clear()


class TorBrowserService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[int, TorBrowserSession] = {}

    def _prune_idle_locked(self) -> None:
        now = time.monotonic()
        stale = [uid for uid, s in self._sessions.items() if (now - s.last_used) > SESSION_TTL_SECONDS]
        for uid in stale:
            sess = self._sessions.pop(uid, None)
            if sess is not None:
                _close_session_pool(sess)
                sess.asset_cache.clear()
                sess.asset_cache_bytes = 0

    def _checkout_http_session(
        self, user_sess: TorBrowserSession, iso_key: str, origin: str
    ) -> tuple[requests.Session, dict, int]:
        """Checks out a warm keep-alive Tor HTTP session for (user, salt, origin), or creates one."""
        with self._lock:
            salt = user_sess.isolation_salt
            bucket = user_sess.http_pool.get(origin)
            if bucket:
                http_sess, transport = bucket.pop()
                return http_sess, transport, salt
        http_sess, transport = tor_service.build_http_session(isolation_key=iso_key)
        return http_sess, transport, salt

    def _checkin_http_session(
        self, user_sess: TorBrowserSession, origin: str, http_sess: requests.Session, transport: dict, salt: int
    ) -> None:
        """Returns a healthy keep-alive session to the user's per-origin pool (or closes if stale/full)."""
        returned = False
        with self._lock:
            if user_sess.isolation_salt == salt:
                bucket = user_sess.http_pool.setdefault(origin, [])
                if len(bucket) < HTTP_POOL_MAX_PER_ORIGIN and (
                    len(user_sess.http_pool) <= HTTP_POOL_MAX_ORIGINS
                ):
                    bucket.append((http_sess, transport))
                    returned = True
        if not returned:
            try:
                http_sess.close()
            except Exception:
                pass

    def _cache_get(
        self, user_id: int, cache_key: str
    ) -> tuple[str, int, str, bytes] | None:
        now = time.monotonic()
        with self._lock:
            s = self.get_session(user_id)
            entry = s.asset_cache.get(cache_key)
            if not entry:
                return None
            ts, final_url, status_code, ctype, body = entry
            if (now - ts) > ASSET_CACHE_TTL_SECONDS:
                s.asset_cache.pop(cache_key, None)
                s.asset_cache_bytes = max(0, s.asset_cache_bytes - len(body))
                return None
            s.asset_cache.move_to_end(cache_key)
            return final_url, status_code, ctype, body

    def _cache_put(
        self, user_id: int, cache_key: str, final_url: str, status_code: int, ctype: str, body: bytes
    ) -> None:
        if status_code != 200 or not body or len(body) > ASSET_CACHE_MAX_ITEM_BYTES:
            return
        now = time.monotonic()
        with self._lock:
            s = self.get_session(user_id)
            old = s.asset_cache.pop(cache_key, None)
            if old is not None:
                s.asset_cache_bytes = max(0, s.asset_cache_bytes - len(old[4]))
            while s.asset_cache and (
                len(s.asset_cache) >= ASSET_CACHE_MAX_ITEMS
                or (s.asset_cache_bytes + len(body)) > ASSET_CACHE_MAX_TOTAL_BYTES
            ):
                _, ev = s.asset_cache.popitem(last=False)
                s.asset_cache_bytes = max(0, s.asset_cache_bytes - len(ev[4]))
            s.asset_cache[cache_key] = (now, final_url, status_code, ctype, body)
            s.asset_cache_bytes += len(body)

    def get_existing_session(self, user_id: int) -> TorBrowserSession | None:
        with self._lock:
            self._prune_idle_locked()
            return self._sessions.get(user_id)

    def get_session(self, user_id: int) -> TorBrowserSession:
        with self._lock:
            self._prune_idle_locked()
            s = self._sessions.get(user_id)
            if s is None:
                s = TorBrowserSession(user_id=user_id)
                self._sessions[user_id] = s
            s.last_used = time.monotonic()
            return s

    def reset_identity(self, user_id: int) -> int:
        with self._lock:
            s = self.get_session(user_id)
            s.cookies = requests.cookies.RequestsCookieJar()
            s.isolation_salt += 1
            s.last_links = []
            s.pages_by_url.clear()
            _close_session_pool(s)
            s.asset_cache.clear()
            s.asset_cache_bytes = 0
            s.last_used = time.monotonic()
            return s.isolation_salt

    def get_last_links(self, user_id: int, page_url: str = "") -> dict:
        with self._lock:
            s = self.get_session(user_id)
            key = (page_url or "").strip()
            if key and key in s.pages_by_url:
                entry = s.pages_by_url[key]
                return {
                    "page_url": entry["page_url"],
                    "page_title": entry["page_title"],
                    "links": list(entry["links"]),
                }
            return {
                "page_url": s.last_page_url,
                "page_title": s.last_page_title,
                "links": list(s.last_links),
            }

    def _fetch_with_safe_redirects(
        self,
        user_id: int,
        url: str,
        method: str = "GET",
        form_data: dict | None = None,
        max_bytes: int = MAX_HTML_BYTES,
        timeout: int = 28,
    ) -> tuple[str, int, dict, bytes, dict]:
        """
        Fetches a URL strictly via Tor SOCKS5h while validating every redirect hop against SSRF.
        Returns (final_url, status_code, headers_dict, body_bytes, transport_meta).
        """
        cur_url = validate_target_url(url)
        user_sess = self.get_session(user_id)
        origin = _url_origin(cur_url)
        with self._lock:
            iso_key = f"browser_u{user_id}_s{user_sess.isolation_salt}"
            cookies_snapshot = requests.utils.dict_from_cookiejar(user_sess.cookies)

        http_sess, transport, salt = self._checkout_http_session(user_sess, iso_key, origin)
        failed = False
        try:
            http_sess.headers.update(
                {
                    "User-Agent": TOR_BROWSER_UA,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5",
                    "DNT": "1",
                    "Upgrade-Insecure-Requests": "1",
                }
            )
            http_sess.cookies.clear()
            for ck, cv in cookies_snapshot.items():
                http_sess.cookies.set(ck, cv)

            req_method = method.upper()
            payload = form_data

            for _ in range(MAX_REDIRECTS + 1):
                if req_method == "POST":
                    resp = http_sess.post(
                        cur_url,
                        data=payload or {},
                        allow_redirects=False,
                        stream=True,
                        timeout=timeout,
                    )
                else:
                    resp = http_sess.get(
                        cur_url,
                        allow_redirects=False,
                        stream=True,
                        timeout=timeout,
                    )

                try:
                    # Merge cookies set on this hop
                    if resp.cookies:
                        with self._lock:
                            user_sess.cookies.update(resp.cookies)

                    if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                        next_url = urljoin(cur_url, resp.headers["Location"].strip())
                        cur_url = validate_target_url(next_url)
                        if resp.status_code in (301, 302, 303):
                            req_method = "GET"
                            payload = None
                        continue

                    chunks = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=32768):
                        if not chunk:
                            continue
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= max_bytes:
                            break
                    body = b"".join(chunks)
                    tor_service.record_subsystem_event(
                        "browser",
                        ok=True,
                        via_tor=bool(transport.get("via_tor", True)),
                        exit_ip=str(transport.get("exit_ip") or ""),
                        isolation_key=iso_key,
                        detail="Fetched page via Tor SOCKS5h." if transport.get("via_tor", True) else "Clearnet Override active.",
                        mode=("isolated" if transport.get("via_tor", True) else "clearnet_override"),
                    )
                    return cur_url, resp.status_code, dict(resp.headers), body, transport
                finally:
                    resp.close()

            raise RuntimeError("Too many HTTP redirects (>8).")
        except Exception as exc:
            failed = True
            if is_tor_transport_error(exc):
                tor_service.record_subsystem_event(
                    "browser",
                    ok=False,
                    via_tor=False,
                    isolation_key=iso_key,
                    error=str(exc),
                )
            raise
        finally:
            if failed:
                try:
                    http_sess.close()
                except Exception:
                    pass
            else:
                self._checkin_http_session(user_sess, origin, http_sess, transport, salt)

    def render_page(
        self,
        user_id: int,
        raw_url: str,
        method: str = "GET",
        form_data: dict | None = None,
        security_mode: str = "safest",
        app_origin: str = "",
    ) -> dict:
        """Fetches and rewrites a webpage (or returns a clean download/error card) strictly over Tor."""
        mode = normalize_security_mode(security_mode)
        try:
            target_url = normalize_user_input_to_url(raw_url)
        except BrowserUrlError as exc:
            html_out = build_status_card_html(
                title="Blocked or Invalid Address",
                subtitle="Tor Browser Security Guard",
                detail=str(exc),
                target_url="",
                tone="amber",
            )
            return {"html": html_out, "status_code": 400, "final_url": "", "via_tor": True}

        try:
            final_url, status_code, headers, body, transport = self._fetch_with_safe_redirects(
                user_id=user_id,
                url=target_url,
                method=method,
                form_data=form_data,
                max_bytes=MAX_HTML_BYTES,
                timeout=28,
            )
        except TorKillSwitchError as exc:
            html_out = build_status_card_html(
                title="Tor Kill-Switch Active — Browsing Blocked",
                subtitle="Zero-Leak Protection Prevented Clearnet Traffic",
                detail=str(exc),
                target_url=target_url,
                tone="red",
                action_buttons_html=(
                    '<button type="button" class="btn btn-primary" data-tl-open-tor-modal="1">🧅 Open Tor Diagnostics</button>'
                    '<button type="button" class="btn" data-tl-reload="1">↻ Retry</button>'
                ),
                via_tor=False,
            )
            return {"html": html_out, "status_code": 503, "final_url": target_url, "via_tor": False}
        except BrowserUrlError as exc:
            html_out = build_status_card_html(
                title="Redirect Blocked by SSRF Guard",
                subtitle="Internal Network Protection",
                detail=str(exc),
                target_url=target_url,
                tone="amber",
            )
            return {"html": html_out, "status_code": 400, "final_url": target_url, "via_tor": True}
        except Exception as exc:
            html_out = build_status_card_html(
                title="Could Not Load Page via Tor",
                subtitle=f"{type(exc).__name__}",
                detail=f"Tor circuit request to the remote server failed: {exc}",
                target_url=target_url,
                tone="red",
                action_buttons_html=(
                    f'<button type="button" class="btn btn-primary" data-tl-reload="1">↻ Retry via Tor</button>'
                    f'<button type="button" class="btn" data-tl-copy-url="{html_lib.escape(target_url)}">📋 Copy URL</button>'
                ),
                via_tor=True,
            )
            return {"html": html_out, "status_code": 502, "final_url": target_url, "via_tor": True}

        # Inspect headers to detect binary downloads vs renderable HTML/text
        lower_hdrs = {k.lower(): v for k, v in headers.items()}
        ctype = (lower_hdrs.get("content-type") or "text/html").lower()
        cdisp = lower_hdrs.get("content-disposition") or ""
        cd_fname = parse_content_disposition_filename(cdisp)
        is_attachment = "attachment" in cdisp.lower()
        is_binary = is_attachment or any(ctype.startswith(pref) for pref in BINARY_MIME_PREFIXES)

        if is_binary:
            fname = cd_fname or filename_from_url(final_url, "download.bin")
            clen = lower_hdrs.get("content-length") or ""
            size_note = f" • {int(clen):,} bytes" if clen.isdigit() else ""
            safe_u = html_lib.escape(final_url)
            actions = (
                f'<button type="button" class="btn btn-primary" data-tl-send-lg="{safe_u}">➕ Send to LinkGrabber</button>'
                f'<button type="button" class="btn btn-success" data-tl-quick-dl="{safe_u}">⬇️ Download via Tor Now</button>'
                f'<button type="button" class="btn" data-tl-copy-url="{safe_u}">📋 Copy Direct URL</button>'
            )
            html_out = build_status_card_html(
                title=f"Downloadable File Detected: {fname}",
                subtitle=f"Content-Type: {ctype.split(';')[0]}{size_note}",
                detail="This link points to a downloadable file rather than a webpage. Send it to LinkGrabber, start downloading immediately over Tor, or copy the direct URL to your clipboard.",
                target_url=final_url,
                tone="purple",
                action_buttons_html=actions,
                via_tor=bool(transport.get("via_tor", True)),
                exit_ip=str(transport.get("exit_ip") or ""),
            )
            return {"html": html_out, "status_code": 200, "final_url": final_url, "via_tor": bool(transport.get("via_tor", True))}

        # Plain image opened directly as a page
        if ctype.startswith("image/"):
            proxied_img = html_lib.escape(_proxy_asset_href(final_url))
            safe_u = html_lib.escape(final_url)
            html_out = (
                f'<!DOCTYPE html><html><head><meta charset="UTF-8">'
                f'<meta name="tl-final-url" content="{safe_u}">'
                f'<meta name="tl-page-title" content="{html_lib.escape(filename_from_url(final_url, "Image"))}">'
                f'<meta name="tl-via-tor" content="{"1" if transport.get("via_tor", True) else "0"}">'
                f'<meta name="tl-exit-ip" content="{html_lib.escape(str(transport.get("exit_ip") or ""))}">'
                f'<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;padding:16px;}}'
                f'img{{max-width:100%;max-height:92vh;border-radius:8px;box-shadow:0 10px 30px rgba(0,0,0,0.5);}}</style></head>'
                f'<body><img src="{proxied_img}" data-tl-orig-src="{safe_u}" alt="Proxied image"></body></html>'
            )
            return {"html": html_out, "status_code": 200, "final_url": final_url, "via_tor": bool(transport.get("via_tor", True))}

        # Decode text/HTML safely
        encoding = "utf-8"
        m_cs = re.search(r"charset=([^\s;]+)", ctype)
        if m_cs:
            encoding = m_cs.group(1).strip("'\"")
        try:
            decoded = body.decode(encoding, errors="replace")
        except LookupError:
            decoded = body.decode("utf-8", errors="replace")

        if "text/plain" in ctype or "application/json" in ctype or "application/xml" in ctype:
            safe_u = html_lib.escape(final_url)
            title = filename_from_url(final_url, urlparse(final_url).hostname or "Text")
            html_out = (
                f'<!DOCTYPE html><html><head><meta charset="UTF-8">'
                f'<meta name="tl-final-url" content="{safe_u}">'
                f'<meta name="tl-page-title" content="{html_lib.escape(title)}">'
                f'<meta name="tl-via-tor" content="{"1" if transport.get("via_tor", True) else "0"}">'
                f'<meta name="tl-exit-ip" content="{html_lib.escape(str(transport.get("exit_ip") or ""))}">'
                f'<title>{html_lib.escape(title)}</title>'
                f'<style>body{{margin:0;padding:16px;background:#0f172a;color:#e2e8f0;font-family:ui-monospace,Consolas,monospace;font-size:13px;line-height:1.5;}}'
                f'pre{{white-space:pre-wrap;word-break:break-word;margin:0;}}</style></head>'
                f'<body><pre>{html_lib.escape(decoded)}</pre></body></html>'
            )
            return {"html": html_out, "status_code": 200, "final_url": final_url, "via_tor": bool(transport.get("via_tor", True))}

        media_token = ""
        if mode == "medium":
            try:
                media_token = make_browser_media_token(user_id)
            except Exception:
                media_token = ""

        rewritten, page_title, links = rewrite_html_document(
            decoded,
            final_url,
            transport,
            user_id=user_id,
            security_mode=mode,
            app_origin=app_origin,
            media_token=media_token,
        )
        with self._lock:
            s = self.get_session(user_id)
            s.last_page_url = final_url
            s.last_page_title = page_title
            s.last_links = links
            if len(s.pages_by_url) >= 15 and final_url not in s.pages_by_url:
                oldest_key = next(iter(s.pages_by_url))
                s.pages_by_url.pop(oldest_key, None)
            s.pages_by_url[final_url] = {
                "page_url": final_url,
                "page_title": page_title,
                "links": links,
            }

        return {
            "html": rewritten,
            "status_code": 200 if 200 <= status_code < 400 else status_code,
            "final_url": final_url,
            "via_tor": bool(transport.get("via_tor", True)),
        }

    def fetch_asset(self, user_id: int, raw_url: str, media_token: str = "") -> tuple[bytes, str, int]:
        """Fetches a sub-resource (CSS, image, font, icon) over Tor with tracker blocking & per-user TTL cache."""
        target_url = validate_target_url(raw_url)
        if is_blocked_tracker_url(target_url):
            return b"", "text/plain", 204

        cache_key = f"asset|{target_url}"
        cached = self._cache_get(user_id, cache_key)
        if cached is not None:
            final_url, status_code, ctype, body = cached
        else:
            final_url, status_code, headers, body, _ = self._fetch_with_safe_redirects(
                user_id=user_id,
                url=target_url,
                method="GET",
                max_bytes=MAX_ASSET_BYTES,
                timeout=20,
            )
            lower_hdrs = {k.lower(): v for k, v in headers.items()}
            ctype = (lower_hdrs.get("content-type") or "application/octet-stream").split(";")[0].strip().lower()
            # Never serve raw HTML or executable JS through the asset endpoint
            if ctype in ("text/html", "application/xhtml+xml", "application/javascript", "text/javascript"):
                return b"", "text/plain", 403
            self._cache_put(user_id, cache_key, final_url, status_code, ctype, body)

        if ctype == "text/css":
            css_text = body.decode("utf-8", errors="replace")
            rewritten = rewrite_css_content(css_text, final_url, media_token=media_token)
            return rewritten.encode("utf-8"), "text/css; charset=utf-8", status_code

        return body, ctype or "application/octet-stream", status_code

    def fetch_script(self, user_id: int, raw_url: str) -> tuple[bytes, str, int]:
        """Fetches a remote JavaScript resource strictly via Tor SOCKS5h with tracker blocking & cache."""
        target_url = validate_target_url(raw_url)
        if is_blocked_tracker_url(target_url):
            return b"/* blocked tracker */", "application/javascript; charset=utf-8", 204

        cache_key = f"script|{target_url}"
        cached = self._cache_get(user_id, cache_key)
        if cached is not None:
            _, status_code, _, body = cached
            return body, "application/javascript; charset=utf-8", status_code

        final_url, status_code, headers, body, _ = self._fetch_with_safe_redirects(
            user_id=user_id,
            url=target_url,
            method="GET",
            max_bytes=MAX_ASSET_BYTES,
            timeout=20,
        )
        lower_hdrs = {k.lower(): v for k, v in headers.items()}
        ctype = (lower_hdrs.get("content-type") or "application/javascript").split(";")[0].strip().lower()
        # Refuse HTML error pages masquerading as scripts
        if ctype in ("text/html", "application/xhtml+xml"):
            return b"/* blocked non-js html response */", "application/javascript; charset=utf-8", 403
        self._cache_put(user_id, cache_key, final_url, status_code, "application/javascript", body)
        return body, "application/javascript; charset=utf-8", status_code

    def proxy_xhr(
        self,
        user_id: int,
        raw_url: str,
        method: str = "GET",
        data: bytes | None = None,
        content_type: str = "",
    ) -> tuple[bytes, str, int]:
        """Proxies fetch()/XHR calls from Medium mode strictly over Tor SOCKS5h with SSRF guards."""
        target_url = validate_target_url(raw_url)
        if is_blocked_tracker_url(target_url):
            return b"", "text/plain", 204
        req_method = (method or "GET").upper()
        if req_method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"):
            raise BrowserUrlError(f"Unsupported HTTP method '{req_method}'.")

        user_sess = self.get_session(user_id)
        with self._lock:
            iso_key = f"browser_u{user_id}_s{user_sess.isolation_salt}"
            cookies_snapshot = requests.utils.dict_from_cookiejar(user_sess.cookies)

        http_sess, _ = tor_service.build_http_session(isolation_key=iso_key)
        try:
            http_sess.headers.update(
                {
                    "User-Agent": TOR_BROWSER_UA,
                    "Accept": "*/*",
                    "Accept-Language": "en-US,en;q=0.5",
                    "DNT": "1",
                }
            )
            if content_type:
                http_sess.headers["Content-Type"] = content_type
            for ck, cv in cookies_snapshot.items():
                http_sess.cookies.set(ck, cv)

            cur_url = target_url
            payload = data
            for _ in range(MAX_REDIRECTS + 1):
                resp = http_sess.request(
                    req_method,
                    cur_url,
                    data=payload if req_method in ("POST", "PUT", "PATCH", "DELETE") else None,
                    allow_redirects=False,
                    stream=True,
                    timeout=25,
                )
                try:
                    if resp.cookies:
                        with self._lock:
                            user_sess.cookies.update(resp.cookies)
                    if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                        next_url = urljoin(cur_url, resp.headers["Location"].strip())
                        cur_url = validate_target_url(next_url)
                        if resp.status_code in (301, 302, 303):
                            req_method = "GET"
                            payload = None
                        continue
                    chunks = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=32768):
                        if not chunk:
                            continue
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= MAX_HTML_BYTES:
                            break
                    body = b"".join(chunks)
                    lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    ctype = (lower_hdrs.get("content-type") or "application/octet-stream").split(";")[0].strip().lower()
                    return body, ctype, resp.status_code
                finally:
                    resp.close()
            raise RuntimeError("Too many HTTP redirects (>8).")
        finally:
            http_sess.close()


tor_browser_service = TorBrowserService()
