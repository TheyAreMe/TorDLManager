"""
TorLoader Plugin - XFileSharingPro (XFS) Hoster Family Engine
Handles the XFileSharingPro CMS family (200+ hosters share this uniform
HTML/API schema) with official XFS JSON API support, polite free-tier wait cooldowns,
password detection, Tor-proxied image CAPTCHA modal handoff, and origin-bound widget detection.
"""
import json
from pathlib import Path
import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests

from app.plugins.base import (
    BaseHosterPlugin,
    CooldownRequiredError,
    InteractionRequiredError,
    PluginResolvedLink,
    detect_html_challenge_kind,
    detect_widget_provider,
    extract_image_captcha_challenge,
    filename_from_url,
    guess_package_name,
)

_CORE_XFS_DOMAINS = (
    "uploady.io",
    "drop.download",
    "dropapk.to",
    "hexload.com",
    "hexupload.net",
    "filemoon.sx",
    "streamwish.to",
    "voe.sx",
    "uploadev.org",
    "uploadrar.com",
    "userload.co",
    "katfile.cloud",
    "apkadmin.com",
    "mega4upload.com",
    "fastupload.io",
    "clicknupload.click",
    "clicknupload.space",
    "clicknupload.name",
    "clicknupload.vip",
    "clicknupload.org",
    "clicknupload.net",
    "clicknupload.com",
    "clicknupload.co",
    "clicknupload.cc",
    "clicknupload.club",
    "clicknupload.download",
    "clicknupload.link",
    "clicknupload.me",
    "clicknupload.one",
    "clicknupload.online",
    "clicknupload.red",
    "clicknupload.site",
    "clicknupload.to",
    "clicknupload.xyz",
    "clicknupload.cfd",
    "clickndownload.click",
    "clickndownload.space",
    "clickndownload.org",
    "clickndownload.net",
    "clickndownload.link",
    "clickndownload.site",
    "clickndownload.cloud",
    "clickndownload.online",
    "clickndownload.cfd",
    "rapidrar.cr",
    "rapidrar.com",
    "rapidrar.work",
    "rapidrar.quest",
    "rapidrar.site",
)


def load_family_domains(family_key: str, fallback: tuple[str, ...]) -> tuple[str, ...]:
    """Loads curated family domain lists from app/data/family_domains.json with fallback."""
    data_path = Path(__file__).resolve().parent.parent / "data" / "family_domains.json"
    merged = {d.strip().lower() for d in fallback if d and d.strip()}
    try:
        if data_path.is_file():
            raw = json.loads(data_path.read_text(encoding="utf-8"))
            for item in raw.get(family_key) or []:
                dom = str(item or "").strip().lower()
                if dom:
                    merged.add(dom)
    except Exception:
        pass
    return tuple(sorted(merged))


def host_matches_domain_set(host: str, domain_set: frozenset[str] | set[str]) -> bool:
    """Fast O(label-depth) suffix lookup for exact domain and subdomain matching."""
    cleaned = (host or "").strip().lower().rstrip(".")
    if not cleaned:
        return False
    parts = cleaned.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in domain_set:
            return True
    return False


DEFAULT_XFS_DOMAINS = load_family_domains("xfs", _CORE_XFS_DOMAINS)
_DEFAULT_XFS_DOMAIN_SET = frozenset(DEFAULT_XFS_DOMAINS)

# XFS hoster brands that frequently rotate TLDs (e.g. clicknupload.*, clickndownload.*, rapidrar.*)
XFS_ROTATING_DOMAIN_PREFIXES = (
    "clicknupload.",
    "clickndownload.",
    "rapidrar.",
)

XFS_FILE_CODE_RE = re.compile(r"^/(?:embed-|d/)?([a-z0-9]{12})(?:\.html|/|$)", re.IGNORECASE)
HUMAN_SIZE_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(B|KB|KiB|MB|MiB|GB|GiB|TB)\b", re.IGNORECASE)


def parse_human_size(text: str) -> int | None:
    if not text:
        return None
    m = HUMAN_SIZE_RE.search(text)
    if not m:
        return None
    val = float(m.group(1).replace(",", "."))
    unit = m.group(2).upper()
    mult = {
        "B": 1,
        "KB": 1024,
        "KIB": 1024,
        "MB": 1024 ** 2,
        "MIB": 1024 ** 2,
        "GB": 1024 ** 3,
        "GIB": 1024 ** 3,
        "TB": 1024 ** 4,
    }.get(unit, 1)
    return int(val * mult)


def extract_xfs_file_code(url: str) -> str:
    parsed = urlparse(url or "")
    m = XFS_FILE_CODE_RE.match(parsed.path or "")
    return m.group(1) if m else ""


def _parse_xfs_wait_seconds(html_text: str) -> int | None:
    for pat in (
        r'class=["\']seconds["\'][^>]*>\s*(\d{1,4})\s*<',
        r'id=["\']countdown["\'][^>]*>.*?(\d{1,4})\s*sec',
        r"wait\s+(\d{1,3})\s+seconds",
        r"have to wait\s+(\d{1,3})\s+minutes?",
    ):
        m = re.search(pat, html_text or "", re.IGNORECASE | re.DOTALL)
        if m:
            val = int(m.group(1))
            if "minute" in pat:
                return min(3600, val * 60)
            if val >= 5:
                return min(1800, val)
    return None


def probe_xfilesharing_url(
    url: str,
    session: requests.Session,
    context: dict,
    plugin_id: str,
    plugin_name: str,
    api_key: str = "",
    api_info_endpoint: str = "/api/file/info?key={api_key}&file_code={file_id}",
    extra_offline_markers: list[str] | None = None,
) -> list[PluginResolvedLink]:
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = (parsed.hostname or "").lower()
    file_code = extract_xfs_file_code(url)
    pkg_override = context.get("package_name", "")

    # 1. Official XFS JSON API path when user/admin has saved an API key
    if api_key and file_code and api_info_endpoint:
        info_url = api_info_endpoint.format(api_key=api_key, file_id=file_code)
        if info_url.startswith("/"):
            info_url = origin + info_url
        try:
            r = session.get(info_url, timeout=15)
            if r.status_code == 200:
                data = r.json()
                results = data.get("result") or []
                if isinstance(results, list) and results:
                    rec = results[0]
                    status_code = int(rec.get("status", 200))
                    fname = str(rec.get("name") or filename_from_url(url))
                    fsize = int(rec["size"]) if str(rec.get("size", "")).isdigit() else None
                    avail = "online" if status_code == 200 else "offline"
                    return [
                        PluginResolvedLink(
                            url=url,
                            filename=fname,
                            file_size_bytes=fsize,
                            availability=avail,
                            package_name=pkg_override or guess_package_name(fname, host),
                            plugin_id=plugin_id,
                            plugin_name=plugin_name,
                            status_note="XFS API Verified" if avail == "online" else f"XFS API HTTP {status_code}",
                        )
                    ]
        except Exception:
            pass

    # 2. Standard HTML metadata probe over Tor
    try:
        resp = session.get(url, timeout=18)
        html = resp.text or ""
        final_url = resp.url or url
        low = html.lower()

        offline_markers = [
            "file not found",
            "no such file",
            "file was deleted",
            "file has been removed",
            "404 not found",
        ] + [m.lower() for m in (extra_offline_markers or [])]
        if resp.status_code in (404, 410) or any(m in low for m in offline_markers):
            fname = filename_from_url(url, f"{file_code or 'xfs_file'}")
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="offline",
                    package_name=pkg_override or guess_package_name(fname, host),
                    plugin_id=plugin_id,
                    plugin_name=plugin_name,
                    status_note="Offline (XFS)",
                )
            ]

        soup = BeautifulSoup(html, "html.parser")
        fname_inp = soup.find("input", attrs={"name": "fname"})
        fname = (fname_inp.get("value") or "").strip() if fname_inp else ""
        if not fname:
            h1 = soup.select_one("h1, h2.file-name, .dfilename, .file-title")
            if h1 and h1.get_text(strip=True):
                fname = h1.get_text(strip=True)
        if not fname and soup.title and soup.title.string:
            fname = re.sub(r"^Download\s+", "", soup.title.string.strip(), flags=re.IGNORECASE).split(" - ")[0].strip()
        fname = fname or filename_from_url(url, f"{file_code or 'xfs_file'}.bin")

        fsize = parse_human_size(html)

        ch_kind, ch_msg = detect_html_challenge_kind(html, final_url)
        if ch_kind == "password" and not context.get("link_password"):
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    file_size_bytes=fsize,
                    availability="password_required",
                    package_name=pkg_override or guess_package_name(fname, host),
                    plugin_id=plugin_id,
                    plugin_name=plugin_name,
                    status_note=f"🔒 {ch_msg}",
                )
            ]

        availability = "online"
        note = "XFS Hoster Verified"
        if ch_kind == "captcha":
            availability = "captcha_required"
            note = f"🛡️ {ch_msg}"

        return [
            PluginResolvedLink(
                url=url,
                filename=fname,
                file_size_bytes=fsize,
                availability=availability,
                package_name=pkg_override or guess_package_name(fname, host),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                status_note=note,
            )
        ]
    except Exception as exc:
        fname = filename_from_url(url, f"{file_code or 'xfs_file'}")
        return [
            PluginResolvedLink(
                url=url,
                filename=fname,
                availability="unverified",
                package_name=pkg_override or guess_package_name(fname, host),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                status_note=f"XFS probe note: {type(exc).__name__}",
            )
        ]


def resolve_xfilesharing_stream(
    url: str,
    session: requests.Session,
    context: dict,
    api_key: str = "",
    api_download_endpoint: str = "/api/file/direct_link?key={api_key}&file_code={file_id}",
    download_link_selector: str = "a#direct_link, a.btn-dow, a.downloadbtn",
    download_link_regex: str = "",
) -> tuple[str, dict, str | None]:
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    file_code = extract_xfs_file_code(url)
    link_pw = context.get("link_password") or ""

    # 1. Official XFS API direct_link endpoint when API key is configured
    if api_key and file_code and api_download_endpoint:
        dl_api = api_download_endpoint.format(api_key=api_key, file_id=file_code)
        if dl_api.startswith("/"):
            dl_api = origin + dl_api
        try:
            r = session.get(dl_api, timeout=18)
            if r.status_code == 200:
                payload = r.json()
                res = payload.get("result") or {}
                direct = res.get("url") if isinstance(res, dict) else ""
                if direct and direct.startswith(("http://", "https://")):
                    return direct, {}, None
        except Exception:
            pass

    # 2. XFS HTML form progression (download1 -> download2) with polite cooldown & human-in-the-loop CAPTCHA modal
    resp = session.get(url, timeout=20)
    html = resp.text or ""
    page_url = resp.url or url

    # Check if page immediately presents a widget or classic image CAPTCHA
    img_ch = extract_image_captcha_challenge(
        html,
        page_url,
        session=session,
        download_link_selector=download_link_selector,
        download_link_regex=download_link_regex,
    )
    if img_ch:
        img_ch["isolation_key"] = context.get("isolation_key", "")
        raise InteractionRequiredError("captcha", img_ch["prompt_text"], challenge_payload=img_ch)

    w_sub, w_label = detect_widget_provider(html)
    if w_sub:
        raise InteractionRequiredError(
            "captcha",
            f"Hoster requires {w_label} human verification.",
            challenge_payload={
                "challenge_type": "widget",
                "provider_label": w_label,
                "prompt_text": f"This XFS hoster requires {w_label}. Open the page in your browser, rotate Tor exit, or configure a Debrid/API key.",
                "source_url": page_url,
            },
        )

    soup = BeautifulSoup(html, "html.parser")
    # Try submitting XFS step-1 form (`op=download1` -> `download2`) if present
    dl_form = soup.find("form", attrs={"name": "F1"}) or soup.find("form", method=re.compile("post", re.I))
    if dl_form:
        form_data: dict[str, str] = {}
        needs_pw_field = False
        for inp in dl_form.find_all("input"):
            nm = (inp.get("name") or "").strip()
            if not nm:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype == "password":
                needs_pw_field = True
                if link_pw:
                    form_data[nm] = link_pw
                continue
            if itype in ("submit", "button", "image", "reset"):
                if nm == "method_free":
                    form_data[nm] = inp.get("value") or "Free Download"
                continue
            form_data[nm] = inp.get("value") or ""

        if needs_pw_field and not link_pw:
            raise InteractionRequiredError("password", "This XFS file is password-protected. Enter the password to download.")

        wait_sec = _parse_xfs_wait_seconds(html)
        if wait_sec and form_data.get("op") == "download2":
            raise CooldownRequiredError(wait_sec, f"XFS free-tier requires a {wait_sec}s cooldown before download.")

        action_url = urljoin(page_url, dl_form.get("action") or "") if dl_form.get("action") else page_url
        step2 = session.post(action_url, data=form_data, headers={"Referer": page_url}, timeout=20)
        html2 = step2.text or ""
        url2 = step2.url or action_url

        # Check if step 2 returned an image CAPTCHA (classic XFS!)
        img_ch2 = extract_image_captcha_challenge(
            html2,
            url2,
            session=session,
            download_link_selector=download_link_selector,
            download_link_regex=download_link_regex,
        )
        if img_ch2:
            img_ch2["isolation_key"] = context.get("isolation_key", "")
            raise InteractionRequiredError("captcha", img_ch2["prompt_text"], challenge_payload=img_ch2)

        w_sub2, w_label2 = detect_widget_provider(html2)
        if w_sub2:
            raise InteractionRequiredError(
                "captcha",
                f"Hoster requires {w_label2} human verification.",
                challenge_payload={
                    "challenge_type": "widget",
                    "provider_label": w_label2,
                    "prompt_text": f"This XFS hoster requires {w_label2}. Open the link in your browser or configure a Debrid/API key.",
                    "source_url": url2,
                },
            )

        wait_sec2 = _parse_xfs_wait_seconds(html2)
        if wait_sec2:
            raise CooldownRequiredError(wait_sec2, f"XFS hoster requested a {wait_sec2}s free-tier wait timer.")

        html = html2
        page_url = url2
        soup = BeautifulSoup(html, "html.parser")

    # Look for final direct link in HTML
    if download_link_selector:
        el = soup.select_one(download_link_selector)
        if el and el.get("href"):
            return urljoin(page_url, el["href"].strip()), {"Referer": page_url}, None
    if download_link_regex:
        m = re.search(download_link_regex, html)
        if m:
            raw_link = m.group(1) if m.lastindex else m.group(0)
            return urljoin(page_url, raw_link.strip()), {"Referer": page_url}, None

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if "/d/" in href and href.startswith(("http://", "https://")):
            return href, {"Referer": page_url}, None

    raise RuntimeError("Could not extract direct download URL from XFS hoster (add a Debrid or hoster API key in Settings).")


class XFileSharingFamilyPlugin(BaseHosterPlugin):
    plugin_id = "xfilesharing_family"
    name = "XFileSharingPro Family Engine (XFS)"
    version = "1.0.0"
    category = "och"
    priority = 82
    description = (
        "Unified engine for XFileSharingPro CMS hosters (200+ hosters share this schema). "
        "Supports official XFS API keys, polite wait timers, password shares, and Tor-proxied image CAPTCHA modal."
    )
    supported_domains = list(DEFAULT_XFS_DOMAINS)
    config_schema = [
        {
            "key": "extra_domains_csv",
            "label": "Additional XFS Hoster Domains (comma-separated)",
            "type": "text",
            "default": "",
        }
    ]
    shared_secret_schema = [
        {"key": "default_xfs_api_key", "label": "Optional Shared XFS API Key"},
    ]

    def _get_domain_set(self, context: dict) -> frozenset[str] | set[str]:
        extra_csv = str((context.get("plugin_config") or {}).get("extra_domains_csv", "") or "")
        if not extra_csv.strip():
            return _DEFAULT_XFS_DOMAIN_SET
        extras = {d.strip().lower() for d in extra_csv.split(",") if d.strip()}
        return _DEFAULT_XFS_DOMAIN_SET | extras

    def can_handle(self, url: str, context: dict) -> bool:
        host = (urlparse(url or "").hostname or "").lower()
        if host_matches_domain_set(host, self._get_domain_set(context)):
            return True
        host_root = host.removeprefix("www.")
        parts = host_root.split(".")
        if len(parts) >= 2 and any((parts[-2] + ".") == pref for pref in XFS_ROTATING_DOMAIN_PREFIXES):
            return True
        return False

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        api_key = (
            ((context.get("credentials") or {}).get("xfilesharing") or {}).get("secret", "")
            or (context.get("shared_secrets") or {}).get("default_xfs_api_key", "")
        )
        return probe_xfilesharing_url(url, session, context, self.plugin_id, self.name, api_key=api_key)

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        api_key = (
            ((context.get("credentials") or {}).get("xfilesharing") or {}).get("secret", "")
            or (context.get("shared_secrets") or {}).get("default_xfs_api_key", "")
        )
        return resolve_xfilesharing_stream(url, session, context, api_key=api_key)
