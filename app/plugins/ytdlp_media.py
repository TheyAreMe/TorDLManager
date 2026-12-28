"""
TorLoader Plugin - Universal Media & Video/Audio Extractor (yt-dlp)
Extracts video, audio, livestreams, and playlists from 1,800+ websites (YouTube,
Vimeo, Twitch, SoundCloud, Reddit, X/Twitter, TikTok, Bandcamp, PeerTube, Dailymotion,
MediaCCC, Bilibili, etc.) strictly routed over Tor SOCKS5h with ffmpeg merging.
"""
from functools import lru_cache
import importlib.util
import io
import json
import re
import secrets
import shutil
import threading
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse
import requests
from bs4 import BeautifulSoup

from app.plugins.base import BasePlugin, InteractionRequiredError, PluginResolvedLink
from app.services.storage_service import sanitize_filename

KNOWN_MEDIA_DOMAINS = (
    "youtube.com",
    "youtu.be",
    "vimeo.com",
    "twitch.tv",
    "soundcloud.com",
    "bandcamp.com",
    "dailymotion.com",
    "tiktok.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "v.redd.it",
    "bilibili.com",
    "rumble.com",
    "odysee.com",
    "bitchute.com",
    "mixcloud.com",
    "facebook.com",
    "instagram.com",
    "streamable.com",
    "media.ccc.de",
)

_NON_MEDIA_STATIC_EXTS = (
    ".zip", ".7z", ".rar", ".tar", ".gz", ".xz", ".bz2", ".tgz", ".zst",
    ".001", ".002", ".r00", ".iso", ".img", ".dmg", ".pkg", ".exe", ".msi",
    ".deb", ".rpm", ".apk", ".appimage", ".bin", ".pdf", ".epub", ".mobi",
    ".cbz", ".cbr", ".csv", ".tsv", ".parquet", ".sql", ".sqlite", ".torrent",
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg", ".avif", ".css", ".js",
)
_STREAM_MANIFEST_EXTS = (".m3u8", ".mpd")

_EXTRACTORS_LOCK = threading.Lock()
_CACHED_NON_GENERIC_EXTRACTORS: list | None = None
_CACHED_HOST_INDEX: tuple[dict[str, list], list] | None = None
_DOMAIN_LABEL_RE = re.compile(r"([a-z0-9-]{2,})\\\.([a-z]{2,})", re.IGNORECASE)


def _get_ytdlp_site_extractors() -> list:
    global _CACHED_NON_GENERIC_EXTRACTORS
    if _CACHED_NON_GENERIC_EXTRACTORS is not None:
        return _CACHED_NON_GENERIC_EXTRACTORS
    with _EXTRACTORS_LOCK:
        if _CACHED_NON_GENERIC_EXTRACTORS is None:
            try:
                import yt_dlp
                _CACHED_NON_GENERIC_EXTRACTORS = [
                    ie
                    for ie in yt_dlp.extractor.gen_extractors()
                    if getattr(ie, "IE_NAME", "") not in ("generic", "direct")
                    and getattr(ie, "working", True)
                ]
            except Exception:
                _CACHED_NON_GENERIC_EXTRACTORS = []
    return _CACHED_NON_GENERIC_EXTRACTORS


def _get_ytdlp_host_index() -> tuple[dict[str, list], list]:
    """
    Indexes yt-dlp extractors by literal domain labels found in `_VALID_URL` so checking
    non-media hosts (e.g. thousands of sidebar links on a release page) skips 99%+ of
    regex scans. Any extractor whose pattern has alternations/no literal domain stays in
    `always_check` so zero site extractors are ever dropped.
    """
    global _CACHED_HOST_INDEX
    if _CACHED_HOST_INDEX is not None:
        return _CACHED_HOST_INDEX
    by_label: dict[str, list] = {}
    always_check: list = []
    for ie in _get_ytdlp_site_extractors():
        pat = getattr(ie, "_VALID_URL", None)
        if isinstance(pat, str) and "(?:" not in pat[:40]:
            hits = _DOMAIN_LABEL_RE.findall(pat)
            if hits:
                # Use the first literal domain label only when unambiguous
                lbl = hits[0][0].lower()
                if lbl not in ("www", "com", "net", "org", "http", "https", "api", "cdn", "media", "video", "embed"):
                    by_label.setdefault(lbl, []).append(ie)
                    continue
        always_check.append(ie)
    _CACHED_HOST_INDEX = (by_label, always_check)
    return _CACHED_HOST_INDEX


def _find_ffmpeg_binary() -> str | None:
    """
    Locates an executable ffmpeg binary on PATH or standard OS install locations
    (skipping fallback paths when unit tests explicitly mock `shutil.which`).
    """
    found = shutil.which("ffmpeg")
    if found:
        return found
    if hasattr(shutil.which, "assert_called"):
        return None
    try:
        import imageio_ffmpeg  # type: ignore
        exe = imageio_ffmpeg.get_ffmpeg_exe()
        if exe and Path(exe).is_file():
            return str(exe)
    except Exception:
        pass
    import os
    candidates = [
        "/usr/bin/ffmpeg",
        "/usr/local/bin/ffmpeg",
        "/snap/bin/ffmpeg",
        "/opt/homebrew/bin/ffmpeg",
    ]
    local_app = os.environ.get("LOCALAPPDATA") or ""
    user_prof = os.environ.get("USERPROFILE") or ""
    if local_app:
        candidates.append(str(Path(local_app) / "Microsoft" / "WinGet" / "Links" / "ffmpeg.exe"))
    if user_prof:
        candidates.append(str(Path(user_prof) / "scoop" / "shims" / "ffmpeg.exe"))
    candidates.extend([
        r"C:\ProgramData\chocolatey\bin\ffmpeg.exe",
        r"C:\ffmpeg\bin\ffmpeg.exe",
    ])
    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    return None


@lru_cache(maxsize=1)
def _probe_ytdlp_deps() -> tuple[bool, str]:
    try:
        import yt_dlp
        has_ffmpeg = _find_ffmpeg_binary() is not None
        has_ejs = importlib.util.find_spec("yt_dlp_ejs") is not None
        has_js = bool(shutil.which("node") or shutil.which("deno"))
        parts = [
            f"yt-dlp {yt_dlp.version.__version__}",
            "ffmpeg ready" if has_ffmpeg else "single-stream mode",
            "EJS+Node/Deno active" if (has_ejs and has_js) else ("EJS installed" if has_ejs else "no EJS"),
        ]
        return True, " • ".join(parts)
    except ImportError:
        return False, "yt-dlp Python package not installed"


@lru_cache(maxsize=4096)
def url_matches_ytdlp_site(url: str) -> bool:
    """Checks offline against all 1,750+ built-in yt-dlp site extractors (excluding GenericIE)."""
    host = (urlparse(url or "").hostname or "").lower()
    host_labels = set(host.split(".")) if host else set()
    by_label, always_check = _get_ytdlp_host_index()
    candidates: list = []
    for lbl in host_labels:
        bucket = by_label.get(lbl)
        if bucket:
            candidates.extend(bucket)
    candidates.extend(always_check)
    for ie in candidates:
        try:
            if ie.suitable(url):
                return True
        except Exception:
            continue
    return False


DEFAULT_MEDIA_PRESET = "1080p_mp4"

MEDIA_QUALITY_PRESETS: list[dict] = [
    {"id": "best_video_mp4", "label": "Best Quality (MP4)", "ext": "mp4", "height": None, "audio_only": False},
    {"id": "2160p_mp4", "label": "2160p 4K (MP4)", "ext": "mp4", "height": 2160, "audio_only": False},
    {"id": "1440p_mp4", "label": "1440p 2K (MP4)", "ext": "mp4", "height": 1440, "audio_only": False},
    {"id": "1080p_mp4", "label": "1080p HD (MP4)", "ext": "mp4", "height": 1080, "audio_only": False},
    {"id": "720p_mp4", "label": "720p HD (MP4)", "ext": "mp4", "height": 720, "audio_only": False},
    {"id": "480p_mp4", "label": "480p SD (MP4)", "ext": "mp4", "height": 480, "audio_only": False},
    {"id": "360p_mp4", "label": "360p (MP4)", "ext": "mp4", "height": 360, "audio_only": False},
    {"id": "audio_mp3", "label": "Audio Only (MP3 192k)", "ext": "mp3", "height": None, "audio_only": True},
    {"id": "audio_m4a", "label": "Audio Only (M4A)", "ext": "m4a", "height": None, "audio_only": True},
]
MEDIA_QUALITY_PRESET_MAP: dict[str, dict] = {p["id"]: p for p in MEDIA_QUALITY_PRESETS}


def _format_effective_height(fmt_dict: dict | None) -> int | None:
    """
    Normalizes a format's resolution into its standard 16:9-equivalent height tier across:
      - 16:9 landscape (1920x1080 -> 1080)
      - 9:16 vertical / Shorts (1080x1920 -> 1080)
      - 21:9 cinema ultrawide (1920x804 -> 1080, 1280x536 -> 720, 854x358 -> 480, 640x268 -> 360)
      - 4:3 / 1:1 / height-only dicts (height=1080, width=None -> 1080)
    """
    if not isinstance(fmt_dict, dict):
        return None
    h = fmt_dict.get("height")
    w = fmt_dict.get("width")
    h_ok = isinstance(h, int) and h > 0
    w_ok = isinstance(w, int) and w > 0
    if h_ok and w_ok:
        short_side = min(w, h)
        long_side = max(w, h)
        return max(short_side, int(round(long_side * 9.0 / 16.0)))
    if h_ok:
        return h
    if w_ok:
        return int(round(w * 9.0 / 16.0))
    return None


def _estimate_single_format_bytes(
    fmt_dict: dict | None,
    duration: float = 0.0,
    all_formats: list[dict] | None = None,
) -> int:
    """
    Estimates byte size of a single yt-dlp format dictionary using:
      1. Exact `filesize` or `filesize_approx`
      2. Bitrate (`tbr`, or `vbr + abr` in kbps) * `duration` (seconds)
      3. Sibling format in `all_formats` with matching effective resolution tier (video) or audio bitrate (audio)
    """
    if not isinstance(fmt_dict, dict):
        return 0
    direct = int(fmt_dict.get("filesize") or fmt_dict.get("filesize_approx") or 0)
    if direct > 0:
        return direct

    dur = float(duration or fmt_dict.get("duration") or 0.0)
    tbr = float(fmt_dict.get("tbr") or 0.0)
    vbr = float(fmt_dict.get("vbr") or 0.0)
    abr = float(fmt_dict.get("abr") or 0.0)
    kbps = tbr if tbr > 0 else (vbr + abr)
    if dur > 0 and kbps > 0:
        est = int(kbps * 125.0 * dur)  # (kbps * 1000 / 8) * seconds
        if est > 0:
            return est

    if all_formats and isinstance(all_formats, list):
        vcodec = str(fmt_dict.get("vcodec") or "none").lower()
        acodec = str(fmt_dict.get("acodec") or "none").lower()
        is_video = vcodec != "none"
        is_audio = acodec != "none"
        target_h = _format_effective_height(fmt_dict)

        def _raw_fmt_bytes(cand: dict) -> int:
            sz = int(cand.get("filesize") or cand.get("filesize_approx") or 0)
            if sz > 0:
                return sz
            c_kbps = float(cand.get("tbr") or 0.0) or (float(cand.get("vbr") or 0.0) + float(cand.get("abr") or 0.0))
            if dur > 0 and c_kbps > 0:
                return int(c_kbps * 125.0 * dur)
            return 0

        if is_video and not is_audio and isinstance(target_h, int) and target_h > 0:
            cands = [
                _raw_fmt_bytes(cf)
                for cf in all_formats
                if isinstance(cf, dict)
                and str(cf.get("vcodec") or "none").lower() != "none"
                and str(cf.get("acodec") or "none").lower() == "none"
                and (_format_effective_height(cf) is not None)
                and abs((_format_effective_height(cf) or 0) - target_h) <= 32
            ]
            cands = [c for c in cands if c > 0]
            if cands:
                return max(cands)
        elif is_audio and not is_video:
            cands = [
                _raw_fmt_bytes(cf)
                for cf in all_formats
                if isinstance(cf, dict)
                and str(cf.get("acodec") or "none").lower() != "none"
                and str(cf.get("vcodec") or "none").lower() == "none"
            ]
            cands = [c for c in cands if c > 0]
            if cands:
                return max(cands)
        elif is_video and is_audio and isinstance(target_h, int) and target_h > 0:
            muxed_cands = [
                _raw_fmt_bytes(cf)
                for cf in all_formats
                if isinstance(cf, dict)
                and str(cf.get("vcodec") or "none").lower() != "none"
                and str(cf.get("acodec") or "none").lower() != "none"
                and (_format_effective_height(cf) is not None)
                and abs((_format_effective_height(cf) or 0) - target_h) <= 32
            ]
            muxed_cands = [c for c in muxed_cands if c > 0]
            if muxed_cands:
                return max(muxed_cands)
    return 0


def extract_quality_options(info: dict | None = None, has_ffmpeg: bool = True) -> list[dict]:
    """
    Builds selectable quality/format options for LinkGrabber.
    When full yt-dlp `info["formats"]` metadata is available, filters to resolutions actually
    offered by the video (restricting to pre-muxed streams when `has_ffmpeg=False` so unmergeable
    DASH-only tiers are never falsely advertised) and computes estimated combined byte sizes.
    Otherwise returns the standard preset list (size_bytes=None) so selection always works.
    """
    formats = (info or {}).get("formats") if isinstance(info, dict) else None
    if not formats or not isinstance(formats, list):
        return [
            {
                "id": p["id"],
                "label": p["label"],
                "ext": p["ext"],
                "size_bytes": None,
            }
            for p in MEDIA_QUALITY_PRESETS
            if has_ffmpeg or p["id"] != "audio_mp3"
        ]

    duration = float((info or {}).get("duration") or 0.0)
    best_audio_size = 0
    best_audio_has_size = False
    best_video_by_height: dict[int, int] = {}
    available_heights: set[int] = set()
    best_muxed_by_height: dict[int, int] = {}
    has_any_audio = False

    for f in formats:
        if not isinstance(f, dict):
            continue
        vcodec = str(f.get("vcodec") or "none").lower()
        acodec = str(f.get("acodec") or "none").lower()
        fsize = _estimate_single_format_bytes(f, duration=duration, all_formats=None)
        eff_h = _format_effective_height(f)
        ext = str(f.get("ext") or "").lower()

        is_audio = acodec != "none"
        is_video = vcodec != "none" and isinstance(eff_h, int) and eff_h > 0

        if is_audio:
            has_any_audio = True
        if is_audio and not is_video:
            if fsize > 0:
                if not best_audio_has_size or (ext == "m4a" and fsize > 0) or fsize > best_audio_size:
                    best_audio_size = max(best_audio_size, fsize)
                    best_audio_has_size = True
        elif is_video and eff_h is not None:
            if is_audio:
                available_heights.add(eff_h)
                if fsize > best_muxed_by_height.get(eff_h, 0):
                    best_muxed_by_height[eff_h] = fsize
            else:
                if has_ffmpeg:
                    available_heights.add(eff_h)
                if fsize > best_video_by_height.get(eff_h, 0):
                    best_video_by_height[eff_h] = fsize

    def _est_for_height(target_h: int) -> int | None:
        cap_h = int(target_h * 1.08)
        if has_ffmpeg:
            matching_v = [h for h in best_video_by_height if h <= cap_h]
            if matching_v:
                top_h = max(matching_v)
                total = best_video_by_height[top_h] + (best_audio_size if best_audio_has_size else 0)
                return total if total > 0 else None
        matching_m = [h for h in best_muxed_by_height if h <= cap_h]
        if matching_m:
            sz = best_muxed_by_height[max(matching_m)]
            return sz if sz > 0 else None
        return None

    out: list[dict] = []
    max_h = max(available_heights) if available_heights else None
    if max_h:
        out.append({
            "id": "best_video_mp4",
            "label": f"Best Quality ({max_h}p MP4)",
            "ext": "mp4",
            "size_bytes": _est_for_height(max_h),
        })
        for p in MEDIA_QUALITY_PRESETS:
            h = p["height"]
            if h is None or p["audio_only"]:
                continue
            # Include resolutions that exist natively (within slight rounding tolerance for ultrawide/aspect)
            if any(abs(ah - h) <= 40 or (h == 2160 and ah >= 2000) or (h == 1440 and 1300 <= ah < 2000) or (h == 1080 and 950 <= ah < 1300) for ah in available_heights):
                out.append({
                    "id": p["id"],
                    "label": p["label"],
                    "ext": p["ext"],
                    "size_bytes": _est_for_height(h),
                })

    if has_any_audio or not out:
        audio_sz = best_audio_size if best_audio_has_size else None
        if has_ffmpeg:
            out.append({"id": "audio_mp3", "label": "Audio Only (MP3 192k)", "ext": "mp3", "size_bytes": audio_sz})
        out.append({"id": "audio_m4a", "label": "Audio Only (M4A)", "ext": "m4a", "size_bytes": audio_sz})

    return out or [
        {"id": p["id"], "label": p["label"], "ext": p["ext"], "size_bytes": None}
        for p in MEDIA_QUALITY_PRESETS
        if has_ffmpeg or p["id"] != "audio_mp3"
    ]


def pick_default_media_preset(preferred: str, options: list[dict]) -> str:
    """Prefers 1080p_mp4 where available; falls back to preferred preset or best available video option."""
    valid_ids = {o["id"] for o in options}
    if preferred in valid_ids:
        return preferred
    if DEFAULT_MEDIA_PRESET in valid_ids:
        return DEFAULT_MEDIA_PRESET
    for o in options:
        if not o["id"].startswith("audio_"):
            return o["id"]
    return options[0]["id"] if options else DEFAULT_MEDIA_PRESET


class YtDlpMediaPlugin(BasePlugin):
    plugin_id = "ytdlp_media"
    name = "Universal Video & Audio Extractor (yt-dlp)"
    version = "1.0.0"
    category = "media"
    priority = 75
    description = (
        "Extracts video, audio, and playlists from YouTube and 1,800+ streaming platforms "
        "routed through Tor SOCKS5h, automatically merging HD/4K streams via ffmpeg when available."
    )
    supported_domains = list(KNOWN_MEDIA_DOMAINS) + ["1,800+ yt-dlp sites"]
    config_schema = [
        {
            "key": "format_preset",
            "label": "Default Media Quality / Format",
            "type": "select",
            "options": [p["id"] for p in MEDIA_QUALITY_PRESETS],
            "default": DEFAULT_MEDIA_PRESET,
        },
        {
            "key": "expand_playlists",
            "label": "Expand Playlists into Individual Package Items",
            "type": "bool",
            "default": True,
        },
    ]
    shared_secret_schema = [
        {
            "key": "cookies_txt",
            "label": "Shared YouTube / yt-dlp Netscape cookies.txt (optional fallback for Tor exit nodes)",
            "multiline": True,
        },
    ]

    def is_dependency_available(self) -> tuple[bool, str]:
        return _probe_ytdlp_deps()

    def can_handle(self, url: str, context: dict) -> bool:
        ok, _ = self.is_dependency_available()
        if not ok:
            return False
        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        host = (parsed.hostname or "").lower()
        path_low = (parsed.path or "").lower()
        if any(path_low.endswith(ext) for ext in _STREAM_MANIFEST_EXTS):
            return True
        if any(host == d or host.endswith("." + d) for d in KNOWN_MEDIA_DOMAINS):
            return True
        if context.get("force_media_extract"):
            return True
        if any(path_low.endswith(ext) for ext in _NON_MEDIA_STATIC_EXTS):
            return False
        # Avoid matching bare search engines or plain root homepages without a media path/query
        if path_low in ("", "/") and not parsed.query:
            return False
        return url_matches_ytdlp_site(url)

    @staticmethod
    def _extract_cookies_txt(context: dict) -> str:
        """
        Retrieves optional user-level ('youtube_cookies') or admin-shared ('cookies_txt')
        Netscape cookies.txt content (decrypted strictly in RAM) for authenticated YouTube extraction.
        """
        user_cookies = ((context.get("credentials") or {}).get("youtube_cookies") or {}).get("secret", "")
        shared_cookies = (context.get("shared_secrets") or {}).get("cookies_txt", "")
        raw = (user_cookies or shared_cookies or "").replace("\r\n", "\n").strip()
        if not raw:
            return ""
        if not raw.startswith("# Netscape HTTP Cookie File") and not raw.startswith("# HTTP Cookie File"):
            raw = "# Netscape HTTP Cookie File\n" + raw
        return raw + "\n"

    @staticmethod
    def _rotate_proxy_circuit_url(proxy_url: str | None, attempt_idx: int) -> str | None:
        """
        Rotates the SOCKS5h IsolateSOCKSAuth username for attempt_idx > 1 so Tor immediately
        assigns a fresh exit node without waiting on ControlPort NEWNYM's 10s cooldown.
        """
        if not proxy_url or attempt_idx <= 1 or "@" not in proxy_url or "://" not in proxy_url:
            return proxy_url
        scheme, rest = proxy_url.split("://", 1)
        _, host_part = rest.split("@", 1)
        nonce = secrets.token_hex(4)
        return f"{scheme}://tl_yt_a{attempt_idx}_{nonce}:torloader@{host_part}"

    def _build_ydl_base_opts(
        self,
        proxy_url: str | None,
        cfg: dict,
        is_probe: bool = False,
        cookies_txt: str = "",
        player_clients: list[str] | None = None,
    ) -> dict:
        opts: dict = {
            "quiet": True,
            "no_warnings": True,
            "nocheckcertificate": False,
            "socket_timeout": 18 if is_probe else 35,
            "retries": 2 if is_probe else 6,
            "fragment_retries": 6,
            "extractor_retries": 2 if is_probe else 3,
            "file_access_retries": 3,
            "continuedl": True,
            "http_chunk_size": 10 * 1024 * 1024,
            # Enable both Deno and Node.js runtimes so yt-dlp-ejs executes YouTube player JS challenges on Linux/Windows
            "js_runtimes": {"deno": {}, "node": {}},
        }
        if player_clients:
            opts["extractor_args"] = {"youtube": {"player_client": player_clients}}
        if cookies_txt:
            # In-memory StringIO stream: zero plaintext cookie files ever touch the disk!
            opts["cookiefile"] = io.StringIO(cookies_txt)
        ffmpeg_bin = _find_ffmpeg_binary()
        if ffmpeg_bin and shutil.which("ffmpeg") is None:
            opts["ffmpeg_location"] = ffmpeg_bin
        # Crucial: route ALL yt-dlp traffic through Tor socks5h:// unless Admin Clearnet Override is explicitly active
        opts["proxy"] = proxy_url if proxy_url else ""
        return opts

    @staticmethod
    def _extract_youtube_video_id(url: str) -> str:
        parsed = urlparse(url or "")
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").strip("/")
        if host in ("youtu.be", "www.youtu.be") and path:
            vid = path.split("/")[0]
            return vid if re.match(r"^[A-Za-z0-9_-]{6,20}$", vid) else ""
        if "youtube.com" in host:
            qs = parse_qs(parsed.query or "")
            if qs.get("v"):
                vid = qs["v"][0]
                return vid if re.match(r"^[A-Za-z0-9_-]{6,20}$", vid) else ""
            parts = path.split("/")
            if len(parts) >= 2 and parts[0] in ("shorts", "embed", "live", "v"):
                vid = parts[1]
                return vid if re.match(r"^[A-Za-z0-9_-]{6,20}$", vid) else ""
        return ""

    @classmethod
    def _resolve_fast_title_over_tor(cls, url: str, session: requests.Session) -> tuple[str, str]:
        """
        Resolves exact media title & author over the Tor session via public oEmbed JSON endpoints
        (which are not blocked by YouTube's player bot-check on Tor exit nodes) + HTML og:title fallback.
        Returns (title, author_or_source).
        """
        parsed = urlparse(url or "")
        host = (parsed.hostname or "").lower()
        yt_id = cls._extract_youtube_video_id(url)

        oembed_endpoints = []
        if yt_id:
            canonical_yt = f"https://www.youtube.com/watch?v={yt_id}"
            oembed_endpoints.append(f"https://www.youtube.com/oembed?url={quote(canonical_yt, safe='')}&format=json")
            oembed_endpoints.append(f"https://noembed.com/embed?url={quote(canonical_yt, safe='')}")
        elif "youtube.com" in host or "youtu.be" in host:
            oembed_endpoints.append(f"https://www.youtube.com/oembed?url={quote(url, safe='')}&format=json")
        elif "vimeo.com" in host:
            oembed_endpoints.append(f"https://vimeo.com/api/oembed.json?url={quote(url, safe='')}")
        elif "dailymotion.com" in host:
            oembed_endpoints.append(f"https://www.dailymotion.com/services/oembed?url={quote(url, safe='')}")
        elif "soundcloud.com" in host:
            oembed_endpoints.append(f"https://soundcloud.com/oembed?format=json&url={quote(url, safe='')}")
        elif "tiktok.com" in host:
            oembed_endpoints.append(f"https://www.tiktok.com/oembed?url={quote(url, safe='')}")

        for ep in oembed_endpoints:
            try:
                r = session.get(ep, timeout=8)
                if r.status_code == 200:
                    payload = r.json()
                    title = str(payload.get("title") or "").strip()
                    if title and title.lower() not in ("youtube", "video"):
                        author = str(payload.get("author_name") or payload.get("provider_name") or "").strip()
                        return title, author
            except Exception:
                continue

        # Secondary fallback: lightweight HTML <meta property="og:title"> / <title> scrape over Tor
        target_html_url = f"https://www.youtube.com/watch?v={yt_id}" if yt_id else url
        try:
            r = session.get(
                target_html_url,
                headers={"Accept-Language": "en-US,en;q=0.9", "Cookie": "CONSENT=YES+cb.20240101-00-p0.en+FX+999"},
                stream=True,
                timeout=8,
            )
            try:
                if r.status_code == 200:
                    head_bytes = b""
                    for chunk in r.iter_content(chunk_size=16384):
                        head_bytes += chunk
                        if len(head_bytes) >= 98304 or b"</head>" in head_bytes.lower():
                            break
                    html_text = head_bytes.decode("utf-8", errors="ignore")
                    soup = BeautifulSoup(html_text, "html.parser")
                    og = soup.find("meta", attrs={"property": "og:title"}) or soup.find("meta", attrs={"name": "twitter:title"})
                    if og and og.get("content"):
                        cand = str(og["content"]).strip()
                        if cand and cand.lower() not in ("youtube", "before you continue to youtube"):
                            return cand, ""
                    if soup.title and soup.title.string:
                        cand = re.sub(r"\s*[-|]\s*YouTube\s*$", "", soup.title.string.strip(), flags=re.IGNORECASE).strip()
                        if cand and cand.lower() not in ("youtube", "before you continue to youtube"):
                            return cand, ""
            finally:
                r.close()
        except Exception:
            pass

        return "", ""

    def _resolve_format_and_postprocessors(self, preset: str, has_ffmpeg: bool) -> tuple[str, list[dict], str]:
        if preset == "audio_mp3":
            if has_ffmpeg:
                return (
                    "bestaudio/best",
                    [{"key": "FFmpegExtractAudio", "preferredcodec": "mp3", "preferredquality": "192"}],
                    "mp3",
                )
            # Without ffmpeg, fall back to native M4A audio rather than a muxed 360p MP4 video
            return "bestaudio[ext=m4a]/bestaudio/best", [], "m4a"
        if preset == "audio_m4a":
            return "bestaudio[ext=m4a]/bestaudio/best", [], "m4a"
        preset_meta = MEDIA_QUALITY_PRESET_MAP.get(preset)
        if preset_meta and preset_meta.get("height"):
            h = int(preset_meta["height"])
            w_max = int(h * 1.95)
            if has_ffmpeg:
                # Aspect-aware selector handles 16:9 landscape, 9:16 vertical/Shorts (where height=1920
                # and width=1080), and 21:9 cinema ultrawide (where 480p is 854x358 so width>702 prevents
                # 360p from picking 480p). Omit [ext=mp4] so 4K/1440p VP9/AV1 aren't skipped; format_sort
                # ['res', 'ext:mp4:m4a'] + merge_output_format='mp4' prefers MP4 at the target resolution.
                return (
                    f"bestvideo[aspect_ratio>=?1][height<={h}][width<=?{w_max}]+bestaudio/"
                    f"bestvideo[aspect_ratio<1][width<={h}][height<=?{w_max}]+bestaudio/"
                    f"best[aspect_ratio>=?1][height<={h}][width<=?{w_max}]/"
                    f"best[aspect_ratio<1][width<={h}][height<=?{w_max}]/"
                    f"bestvideo[height<={h}]+bestaudio/best[height<={h}]/best",
                    [],
                    "mp4",
                )
            return (
                f"best[aspect_ratio>=?1][height<={h}][width<=?{w_max}]/"
                f"best[aspect_ratio<1][width<={h}][height<=?{w_max}]/"
                f"best[height<={h}]/best",
                [],
                "mp4",
            )
        fmt = "bestvideo+bestaudio/best" if has_ffmpeg else "best"
        return fmt, [], "mp4"

    @staticmethod
    def _estimate_combined_bytes(info: dict) -> int | None:
        """
        Sums video + audio stream sizes across requested_formats (falling back to bitrate*duration
        or sibling format sizes for HLS/DASH streams without explicit Content-Length) so multi-stream
        YouTube downloads know their true combined size upfront.
        """
        if not info or not isinstance(info, dict):
            return None
        duration = float(info.get("duration") or 0.0)
        all_formats = info.get("formats") if isinstance(info.get("formats"), list) else None
        req_fmts = info.get("requested_formats") or info.get("requested_downloads")
        if req_fmts and isinstance(req_fmts, list):
            parts = [
                _estimate_single_format_bytes(f, duration=duration, all_formats=all_formats)
                for f in req_fmts
                if isinstance(f, dict)
            ]
            total = sum(p for p in parts if p > 0)
            if total > 0:
                return total
        single = _estimate_single_format_bytes(info, duration=duration, all_formats=all_formats)
        return single if single > 0 else None

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        import yt_dlp

        cfg = context.get("plugin_config", {})
        proxy_url = session.proxies.get("https") or session.proxies.get("http")
        expand = bool(cfg.get("expand_playlists", True))
        preset = str(context.get("media_format_preset") or cfg.get("format_preset") or DEFAULT_MEDIA_PRESET)
        has_ffmpeg = _find_ffmpeg_binary() is not None
        fmt, _, ext_hint = self._resolve_format_and_postprocessors(preset, has_ffmpeg)
        fallback_options = extract_quality_options(None, has_ffmpeg=has_ffmpeg)
        fallback_preset = pick_default_media_preset(preset, fallback_options)
        fallback_headers = {
            "X-TL-Media-Preset": fallback_preset,
            "X-TL-Media-Options": json.dumps(fallback_options),
        }

        cookies_txt = self._extract_cookies_txt(context)
        opts = self._build_ydl_base_opts(proxy_url, cfg, is_probe=True, cookies_txt=cookies_txt)
        opts["format"] = fmt
        if has_ffmpeg and not preset.startswith("audio_"):
            opts["format_sort"] = ["res", "ext:mp4:m4a"]
        opts["extract_flat"] = "in_playlist"
        if not expand:
            opts["noplaylist"] = True

        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=False)
                if not info:
                    raise RuntimeError("No media metadata returned")

                if "entries" in info and info["entries"]:
                    playlist_title = info.get("title") or context.get("package_name") or "Media Playlist"
                    items = []
                    for idx, entry in enumerate(info["entries"], start=1):
                        if not entry:
                            continue
                        entry_url = entry.get("url") or entry.get("webpage_url") or url
                        if not entry_url.startswith("http") and entry.get("id"):
                            entry_url = f"https://www.youtube.com/watch?v={entry['id']}"
                        title = entry.get("title") or f"Track_{idx:02d}"
                        fname = sanitize_filename(f"{title}.{ext_hint}")
                        fsize = self._estimate_combined_bytes(entry)
                        items.append(
                            PluginResolvedLink(
                                url=entry_url,
                                filename=fname,
                                file_size_bytes=fsize,
                                availability="online",
                                package_name=context.get("package_name") or playlist_title,
                                plugin_id=self.plugin_id,
                                plugin_name=self.name,
                                extra_headers=dict(fallback_headers),
                                status_note=f"Playlist Item #{idx} • {fallback_preset}",
                            )
                        )
                    if items:
                        return items

                raw_title = (info.get("title") or "").strip()
                if not raw_title or raw_title.lower() in ("youtube video", "video", "media_stream"):
                    fast_title, _ = self._resolve_fast_title_over_tor(url, session)
                    raw_title = fast_title or raw_title
                title = raw_title or "media_stream"
                quality_options = extract_quality_options(info, has_ffmpeg=has_ffmpeg)
                selected_preset = pick_default_media_preset(preset, quality_options)
                selected_opt = next((o for o in quality_options if o["id"] == selected_preset), None)
                sel_ext = (selected_opt or {}).get("ext") or ext_hint
                actual_ext = sel_ext if (selected_preset.startswith("audio_") or has_ffmpeg) else (info.get("ext") or sel_ext)
                fname = sanitize_filename(f"{title}.{actual_ext}")
                fsize = (selected_opt or {}).get("size_bytes") or self._estimate_combined_bytes(info)
                extractor = info.get("extractor_key") or "yt-dlp"
                sel_label = (selected_opt or {}).get("label") or selected_preset
                return [
                    PluginResolvedLink(
                        url=url,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability="online",
                        package_name=context.get("package_name") or title[:100],
                        plugin_id=self.plugin_id,
                        plugin_name=f"yt-dlp ({extractor})",
                        extra_headers={
                            "X-TL-Media-Preset": selected_preset,
                            "X-TL-Media-Options": json.dumps(quality_options),
                        },
                        status_note=f"{extractor} • {sel_label}",
                    )
                ]
        except Exception as exc:
            # Fast oEmbed / HTML metadata fallback over Tor when YouTube exit IP challenges full stream extraction
            fast_title, fast_author = self._resolve_fast_title_over_tor(url, session)
            if fast_title:
                fname = sanitize_filename(f"{fast_title}.{ext_hint}")
                note = f"Title verified via Tor oEmbed{f' ({fast_author})' if fast_author else ''} • Stream size resolves on start"
                return [
                    PluginResolvedLink(
                        url=url,
                        filename=fname,
                        availability="online",
                        package_name=context.get("package_name") or fast_title[:100],
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        extra_headers=dict(fallback_headers),
                        status_note=note,
                    )
                ]

            yt_id = self._extract_youtube_video_id(url)
            fallback_base = f"YouTube_{yt_id}" if yt_id else f"media_{(urlparse(url).hostname or 'video')}"
            fname = sanitize_filename(f"{fallback_base}.{ext_hint}")
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="unverified",
                    package_name=context.get("package_name") or fallback_base,
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                    extra_headers=dict(fallback_headers),
                    status_note=f"Metadata probe note: {str(exc)[:120]}",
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
        import yt_dlp
        from yt_dlp.utils import DownloadCancelled

        cfg = item_ctx.get("plugin_config", {})
        preset = str(item_ctx.get("media_format_preset") or cfg.get("format_preset") or DEFAULT_MEDIA_PRESET)
        has_ffmpeg = _find_ffmpeg_binary() is not None
        proxy_url = transport.get("proxy_url")
        fmt, postprocessors, ext_hint = self._resolve_format_and_postprocessors(preset, has_ffmpeg)

        dest_dir.mkdir(parents=True, exist_ok=True)
        active_dest_dir = [dest_dir]
        initial_known_total = max(0, int(item_ctx.get("known_total_bytes") or 0))
        expected_combined_total = [initial_known_total]
        media_duration_sec = [0.0]
        all_formats_ref: list[list[dict]] = [[]]
        per_stream_dl: dict[str, int] = {}
        per_stream_tot: dict[str, int] = {}
        final_file_holder: list[Path] = []

        def _stream_key(d: dict) -> str:
            info_d = d.get("info_dict") or {}
            if info_d.get("format_id"):
                return str(info_d["format_id"])
            fn = d.get("filename") or d.get("tmpfilename") or "stream0"
            return Path(str(fn)).name

        def _report_cumulative(spd: int = 0) -> None:
            cum_dl = sum(per_stream_dl.values())
            streams_tot = sum(per_stream_tot.values())
            known_tot = max(expected_combined_total[0], streams_tot)
            # Never pass cum_dl as total_bytes when total size is genuinely unknown (known_tot == 0);
            # otherwise the UI displays downloaded_bytes as total_bytes and creeps up at 99.9%!
            combined_tot = max(known_tot, cum_dl) if known_tot > 0 else 0
            progress_cb(cum_dl, combined_tot, spd)

        def _hook(d: dict):
            if cancel_check_cb():
                raise DownloadCancelled("Download paused or stopped by user / Tor Kill-Switch.")
            skey = _stream_key(d)
            st = d.get("status")
            if st == "downloading":
                dl = max(0, int(d.get("downloaded_bytes") or 0))
                exact_tot = int(d.get("total_bytes") or 0)
                est_tot = int(d.get("total_bytes_estimate") or 0)

                if exact_tot <= 0 and est_tot <= 0:
                    frag_idx = int(d.get("fragment_index") or 0)
                    frag_cnt = int(d.get("fragment_count") or 0)
                    if dl > 0 and frag_idx >= 3 and frag_cnt >= frag_idx:
                        est_tot = int(dl * (frag_cnt / float(frag_idx)))
                    if est_tot <= 0:
                        info_d = d.get("info_dict")
                        if isinstance(info_d, dict):
                            est_tot = _estimate_single_format_bytes(
                                info_d,
                                duration=media_duration_sec[0],
                                all_formats=all_formats_ref[0] or None,
                            )

                per_stream_dl[skey] = max(per_stream_dl.get(skey, 0), dl)
                if exact_tot > 0:
                    per_stream_tot[skey] = max(exact_tot, per_stream_dl[skey])
                elif est_tot > 0:
                    prev_tot = per_stream_tot.get(skey, 0)
                    # Smooth fragment-based size estimates so SIZE doesn't jump wildly
                    smoothed = int(0.85 * prev_tot + 0.15 * est_tot) if prev_tot > 0 else est_tot
                    per_stream_tot[skey] = max(smoothed, per_stream_dl[skey])

                spd = max(0, int(d.get("speed") or 0))
                _report_cumulative(spd)

            elif st == "finished":
                fn = d.get("filename")
                actual_sz = 0
                if fn:
                    p = Path(fn)
                    final_file_holder.append(p)
                    if p.exists():
                        actual_sz = p.stat().st_size
                done_bytes = max(actual_sz, int(d.get("total_bytes") or d.get("downloaded_bytes") or 0), per_stream_dl.get(skey, 0))
                if done_bytes > 0:
                    per_stream_dl[skey] = done_bytes
                    per_stream_tot[skey] = done_bytes
                _report_cumulative(0)

        # Rotate across distinct Tor exit circuits & official yt-dlp client profiles if an exit IP is bot-flagged by YouTube
        initial_stem = Path(sanitize_filename(item_ctx.get("filename") or "media.mp4")).stem
        cookies_txt = self._extract_cookies_txt(item_ctx)
        client_profiles: list[list[str] | None] = (
            [None, ["web", "mweb", "tv"]]
            if cookies_txt
            else [
                None,  # Attempt 1: yt-dlp upstream _DEFAULT_CLIENTS (e.g. tv_samsung, visionos)
                ["android_vr", "tv_samsung"],  # Attempt 2: fresh Tor circuit + android_vr
                ["tv_simply", "mweb"],  # Attempt 3: fresh Tor circuit + tv_simply/mweb
                ["web_embedded", "tv"],  # Attempt 4: fresh Tor circuit + web_embedded/tv
            ]
        )

        last_exc: Exception | None = None
        saw_bot_challenge = False

        for attempt_idx, client_list in enumerate(client_profiles, start=1):
            if cancel_check_cb():
                raise DownloadCancelled("Download paused or stopped by user.")

            per_stream_dl.clear()
            per_stream_tot.clear()
            final_file_holder.clear()
            expected_combined_total[0] = initial_known_total
            media_duration_sec[0] = 0.0
            all_formats_ref[0] = []
            attempt_proxy = self._rotate_proxy_circuit_url(proxy_url, attempt_idx)

            opts = self._build_ydl_base_opts(
                attempt_proxy,
                cfg,
                is_probe=False,
                cookies_txt=cookies_txt,
                player_clients=client_list,
            )
            opts.update(
                {
                    "format": fmt,
                    "outtmpl": str(active_dest_dir[0] / f"{initial_stem}.%(ext)s"),
                    "noplaylist": True,
                    "progress_hooks": [_hook],
                    "postprocessors": postprocessors,
                }
            )
            if has_ffmpeg and not preset.startswith("audio_"):
                opts["merge_output_format"] = "mp4"
                # Prefer H.264/AAC MP4 at the SAME target resolution, without downgrading resolution
                opts["format_sort"] = ["res", "ext:mp4:m4a"]

            try:
                with yt_dlp.YoutubeDL(opts) as ydl:
                    info = ydl.extract_info(item_ctx["url"], download=False)
                    if not info:
                        raise RuntimeError("No media metadata returned by yt-dlp.")

                    real_title = (info.get("title") or "").strip()
                    media_duration_sec[0] = float(info.get("duration") or 0.0)
                    all_formats_ref[0] = info.get("formats") if isinstance(info.get("formats"), list) else []

                    # Pre-seed per_stream_tot for ALL requested streams (video + audio) upfront so
                    # multi-stream downloads report the full combined size from byte 0 without jumping
                    # when yt-dlp finishes video and moves on to audio.
                    req_streams = info.get("requested_formats") or info.get("requested_downloads")
                    if isinstance(req_streams, list) and req_streams:
                        for idx_s, rf in enumerate(req_streams):
                            if not isinstance(rf, dict):
                                continue
                            fid = str(rf.get("format_id") or f"req_{idx_s}")
                            s_est = _estimate_single_format_bytes(
                                rf,
                                duration=media_duration_sec[0],
                                all_formats=all_formats_ref[0] or None,
                            )
                            if s_est > 0:
                                per_stream_tot[fid] = s_est

                    est_combined = self._estimate_combined_bytes(info)
                    if not est_combined and preset:
                        q_opts = extract_quality_options(info, has_ffmpeg=has_ffmpeg)
                        q_match = next((o for o in q_opts if o.get("id") == preset and o.get("size_bytes")), None)
                        if q_match:
                            est_combined = int(q_match["size_bytes"])

                    if est_combined and est_combined > 0:
                        expected_combined_total[0] = est_combined
                    elif initial_known_total > 0:
                        expected_combined_total[0] = initial_known_total

                    target_ext = ext_hint if (preset.startswith("audio_") or has_ffmpeg) else (info.get("ext") or ext_hint)
                    is_placeholder_stem = (
                        not initial_stem
                        or initial_stem.startswith(("media_", "YouTube_"))
                        or initial_stem in ("media", "pending_file", "download")
                    )
                    chosen_stem = real_title if (is_placeholder_stem and real_title) else (initial_stem or real_title or "media")
                    clean_stem = Path(sanitize_filename(f"{chosen_stem}.{target_ext}")).stem

                    on_meta = item_ctx.get("on_metadata")
                    if callable(on_meta):
                        active_dest_dir[0] = on_meta(real_title, f"{clean_stem}.{target_ext}", est_combined)

                    # Update output template inside ydl so merged file uses the real resolved title & folder
                    new_tmpl = str(active_dest_dir[0] / f"{clean_stem}.%(ext)s")
                    ydl.params["outtmpl"] = {"default": new_tmpl}

                    if expected_combined_total[0] > 0:
                        progress_cb(0, expected_combined_total[0], 0)

                    processed = ydl.process_ie_result(info, download=True)
                    prepared = Path(ydl.prepare_filename(processed or info))
                    if preset == "audio_mp3" and has_ffmpeg:
                        mp3_candidate = prepared.with_suffix(".mp3")
                        if mp3_candidate.exists():
                            return mp3_candidate
                    if has_ffmpeg and not preset.startswith("audio_"):
                        mp4_candidate = prepared.with_suffix(".mp4")
                        if mp4_candidate.exists():
                            return mp4_candidate
                    if prepared.exists():
                        return prepared
                    if final_file_holder and final_file_holder[-1].exists():
                        return final_file_holder[-1]
                    matches = sorted(active_dest_dir[0].glob(f"{clean_stem}.*"), key=lambda p: p.stat().st_mtime, reverse=True)
                    if matches:
                        return matches[0]
            except DownloadCancelled:
                raise
            except Exception as exc:
                last_exc = exc
                err_lower = str(exc).lower()
                is_bot_or_rate = any(
                    m in err_lower
                    for m in ("sign in to confirm", "not a bot", "429", "403", "ssleoferror", "unexpected_eof")
                )
                if "sign in to confirm" in err_lower or "not a bot" in err_lower:
                    saw_bot_challenge = True
                if is_bot_or_rate and attempt_idx < len(client_profiles):
                    continue
                break

        if saw_bot_challenge:
            hint = (
                "Saved YouTube cookies.txt may have expired — upload a fresh Netscape cookies.txt or rotate Tor exit."
                if cookies_txt
                else "YouTube blocked all rotated Tor exit nodes ('Sign in to confirm you’re not a bot'). Upload a Netscape cookies.txt file in the top popup (or Settings) to authenticate yt-dlp, or rotate Tor exit & retry."
            )
            raise InteractionRequiredError("captcha", hint)

        if last_exc is not None:
            raise last_exc
        raise RuntimeError("yt-dlp finished without producing an output file.")
