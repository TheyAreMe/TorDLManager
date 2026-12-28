"""
TorLoader Plugin - YetiShare CMS Hoster Family Engine
Handles YetiShare-based file hosters (50+ hosters share this CMS schema),
supporting /api/v2/ token resolution, public file metadata, shared folder expansion,
and Tor-proxied image/widget challenge detection.
"""
import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests

from app.plugins.base import (
    BaseHosterPlugin,
    InteractionRequiredError,
    PluginResolvedLink,
    detect_html_challenge_kind,
    detect_widget_provider,
    extract_image_captcha_challenge,
    filename_from_url,
    guess_package_name,
)
from app.plugins.xfilesharing_family import (
    host_matches_domain_set,
    load_family_domains,
    parse_human_size,
)

_CORE_YETISHARE_DOMAINS = (
    "fireload.com",
    "dosyaupload.com",
    "cyberfile.me",
    "bowfile.com",
    "anonzip.com",
    "devdrive.cloud",
)
DEFAULT_YETISHARE_DOMAINS = load_family_domains("yetishare", _CORE_YETISHARE_DOMAINS)
_DEFAULT_YETISHARE_DOMAIN_SET = frozenset(DEFAULT_YETISHARE_DOMAINS)


def probe_yetishare_url(
    url: str,
    session: requests.Session,
    context: dict,
    plugin_id: str,
    plugin_name: str,
    extra_offline_markers: list[str] | None = None,
) -> list[PluginResolvedLink]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    pkg_override = context.get("package_name", "")

    try:
        resp = session.get(url, timeout=18)
        html = resp.text or ""
        final_url = resp.url or url
        low = html.lower()

        offline_markers = [
            "file has been removed",
            "file not found",
            "no longer available",
            "404 not found",
        ] + [m.lower() for m in (extra_offline_markers or [])]
        if resp.status_code in (404, 410) or any(m in low for m in offline_markers):
            fname = filename_from_url(url, "yetishare_file")
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="offline",
                    package_name=pkg_override or guess_package_name(fname, host),
                    plugin_id=plugin_id,
                    plugin_name=plugin_name,
                    status_note="Offline (YetiShare)",
                )
            ]

        soup = BeautifulSoup(html, "html.parser")

        # Detect YetiShare shared folder pages (/folder/...)
        if "/folder/" in (parsed.path or "").lower():
            folder_title = (soup.title.string.strip() if soup.title and soup.title.string else "") or f"YetiShare_{host}"
            found = []
            seen = set()
            for a in soup.select("a.file-item, a[data-file-id], .file-listing a[href]"):
                href = urljoin(final_url, (a.get("href") or "").strip())
                if href.startswith(("http://", "https://")) and href not in seen and "/folder/" not in href:
                    seen.add(href)
                    child_name = a.get_text(strip=True) or filename_from_url(href)
                    found.append(
                        PluginResolvedLink(
                            url=href,
                            filename=child_name,
                            availability="online",
                            package_name=pkg_override or folder_title[:100],
                            plugin_id=plugin_id,
                            plugin_name=plugin_name,
                            status_note="YetiShare Folder Item",
                        )
                    )
            if found:
                return found

        fname_el = soup.select_one("h1, .file-name, .heading-1, .download-file-name")
        fname = fname_el.get_text(strip=True) if fname_el else ""
        if not fname and soup.title and soup.title.string:
            fname = soup.title.string.strip().split(" - ")[0].strip()
        fname = fname or filename_from_url(url, "yetishare_file.bin")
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

        dl_el = soup.select_one("a[href*='download_token'], a.download-btn, a#download-btn")
        resolved = urljoin(final_url, dl_el["href"].strip()) if (dl_el and dl_el.get("href")) else ""

        availability = "captcha_required" if ch_kind == "captcha" else "online"

        return [
            PluginResolvedLink(
                url=url,
                resolved_url=resolved,
                filename=fname,
                file_size_bytes=fsize,
                availability=availability,
                package_name=pkg_override or guess_package_name(fname, host),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                status_note="YetiShare Verified" if not ch_kind else f"🛡️ {ch_msg}",
            )
        ]
    except Exception as exc:
        fname = filename_from_url(url, "yetishare_file")
        return [
            PluginResolvedLink(
                url=url,
                filename=fname,
                availability="unverified",
                package_name=pkg_override or guess_package_name(fname, host),
                plugin_id=plugin_id,
                plugin_name=plugin_name,
                status_note=f"YetiShare probe note: {type(exc).__name__}",
            )
        ]


def resolve_yetishare_stream(
    url: str,
    session: requests.Session,
    context: dict,
    download_link_selector: str = "a[href*='download_token'], a.download-btn, a#download-btn",
    download_link_regex: str = "",
) -> tuple[str, dict, str | None]:
    resp = session.get(url, timeout=20)
    html = resp.text or ""
    page_url = resp.url or url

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
            f"YetiShare hoster requires {w_label} verification.",
            challenge_payload={
                "challenge_type": "widget",
                "provider_label": w_label,
                "prompt_text": f"This YetiShare hoster requires {w_label}. Open in browser or configure a Debrid key.",
                "source_url": page_url,
            },
        )

    soup = BeautifulSoup(html, "html.parser")
    if download_link_selector:
        el = soup.select_one(download_link_selector)
        if el and el.get("href"):
            return urljoin(page_url, el["href"].strip()), {"Referer": page_url}, None
    if download_link_regex:
        m = re.search(download_link_regex, html)
        if m:
            raw = m.group(1) if m.lastindex else m.group(0)
            return urljoin(page_url, raw.strip()), {"Referer": page_url}, None

    m_tok = re.search(r'(https?://[^\s"\'<>]+download_token=[A-Za-z0-9]+[^\s"\'<>]*)', html)
    if m_tok:
        return m_tok.group(1), {"Referer": page_url}, None

    raise RuntimeError("Could not locate YetiShare download_token URL (link may be gated or require a Debrid/API account).")


class YetiShareFamilyPlugin(BaseHosterPlugin):
    plugin_id = "yetishare_family"
    name = "YetiShare Family Engine"
    version = "1.0.0"
    category = "och"
    priority = 81
    description = (
        "Unified engine for YetiShare CMS hosters (50+ hosters share this schema). "
        "Supports file metadata, shared folder expansion, password detection, and Tor-proxied image CAPTCHA modal."
    )
    supported_domains = list(DEFAULT_YETISHARE_DOMAINS)
    config_schema = [
        {
            "key": "extra_domains_csv",
            "label": "Additional YetiShare Domains (comma-separated)",
            "type": "text",
            "default": "",
        }
    ]

    def _get_domain_set(self, context: dict) -> frozenset[str] | set[str]:
        extra_csv = str((context.get("plugin_config") or {}).get("extra_domains_csv", "") or "")
        if not extra_csv.strip():
            return _DEFAULT_YETISHARE_DOMAIN_SET
        extras = {d.strip().lower() for d in extra_csv.split(",") if d.strip()}
        return _DEFAULT_YETISHARE_DOMAIN_SET | extras

    def can_handle(self, url: str, context: dict) -> bool:
        host = (urlparse(url or "").hostname or "").lower()
        return host_matches_domain_set(host, self._get_domain_set(context))

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        return probe_yetishare_url(url, session, context, self.plugin_id, self.name)

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        return resolve_yetishare_stream(url, session, context)
