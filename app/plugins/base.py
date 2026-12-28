"""
TorLoader - Base Plugin Interfaces & Helper Utilities
"""
import base64
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

from bs4 import BeautifulSoup
import requests


def parse_content_disposition_filename(cd_header: str | None) -> str:
    if not cd_header:
        return ""
    # RFC 5987 filename*=UTF-8''...
    m_star = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)?''([^;\r\n]+)", cd_header)
    if m_star:
        return unquote(m_star.group(1).strip().strip('"'))
    m_std = re.search(r'filename\s*=\s*"([^"]+)"', cd_header)
    if m_std:
        return unquote(m_std.group(1).strip())
    m_bare = re.search(r"filename\s*=\s*([^;\r\n]+)", cd_header)
    if m_bare:
        return unquote(m_bare.group(1).strip().strip('"'))
    return ""


def filename_from_url(url: str, fallback: str = "download.bin") -> str:
    parsed = urlparse(url)
    base = os.path.basename(unquote(parsed.path or "").rstrip("/"))
    if not base or base in ("/", "."):
        host = (parsed.hostname or "file").replace(".", "_")
        return f"{host}_{fallback}"
    return base[:200]


def guess_package_name(filename: str, fallback: str = "Downloads") -> str:
    if not filename:
        return fallback
    stem = filename
    # Strip multi-part suffixes like .part1.rar, .7z.001, .tar.gz, .zip
    stem = re.sub(r"(\.part\d+\.rar|\.r\d{2,3}|\.\d{3}|\.tar\.(gz|bz2|xz)|\.[a-zA-Z0-9]{2,5})$", "", stem, flags=re.IGNORECASE)
    stem = re.sub(r"[_\-\.]+", " ", stem).strip()
    return (stem[:120] if len(stem) >= 2 else fallback)


@dataclass
class PluginResolvedLink:
    url: str
    filename: str
    plugin_id: str
    plugin_name: str
    resolved_url: str = ""
    file_size_bytes: int | None = None
    # online | offline | unverified | password_required | captcha_required
    availability: str = "online"
    package_name: str = ""
    extra_headers: dict = field(default_factory=dict)
    checksum_expected: str = ""
    status_note: str = ""


class InteractionRequiredError(RuntimeError):
    """Raised when a link requires user password input or human CAPTCHA verification."""

    def __init__(self, kind: str, message: str, challenge_payload: dict | None = None) -> None:
        super().__init__(message)
        self.kind = kind  # 'password' | 'captcha'
        self.message = message
        self.challenge_payload = challenge_payload or {}


class CooldownRequiredError(RuntimeError):
    """Raised when a hoster requires a polite free-tier wait countdown before downloading."""

    def __init__(self, wait_seconds: int, message: str = "") -> None:
        sec = max(5, min(3600, int(wait_seconds or 30)))
        super().__init__(message or f"Hoster requires a {sec}s free-tier cooldown before download.")
        self.wait_seconds = sec
        self.message = message or f"Hoster requires a {sec}s free-tier cooldown before download."


def detect_widget_provider(html_text: str) -> tuple[str, str]:
    """Returns (widget_subtype, human_provider_label) if an origin-bound JS or PoW challenge is detected."""
    lower = (html_text or "")[:160000].lower()
    if any(m in lower for m in ("cf-turnstile", "challenges.cloudflare.com/turnstile")):
        return "turnstile", "Cloudflare Turnstile"
    if any(
        m in lower
        for m in (
            "__cf_chl_",
            "<title>just a moment",
            "challenges.cloudflare.com",
            "attention required! | cloudflare",
            "cf-error-details",
            "sorry, you have been blocked",
            "checking if the site connection is secure",
            "checking your browser before accessing",
            "enable javascript and cookies to continue",
        )
    ):
        return "cloudflare", "Cloudflare Security Check"
    if "ddos-guard" in lower:
        return "cloudflare", "DDoS-Guard Security Check"
    if any(
        m in lower
        for m in (
            "g-recaptcha",
            "recaptcha/api.js",
            "www.google.com/recaptcha",
            "recaptcha.net/recaptcha",
            "grecaptcha.render",
            "grecaptcha.execute",
        )
    ):
        return "recaptcha_v2", "Google reCAPTCHA"
    if any(m in lower for m in ("h-captcha", "hcaptcha.com/1/api.js", "js.hcaptcha.com")):
        return "hcaptcha", "hCaptcha"
    if any(m in lower for m in ("cutcaptcha", "cutcaptcha.net")):
        return "cutcaptcha", "CutCaptcha"
    if any(m in lower for m in ("solvemedia.com", "adcopy-outer", "adcopy_response")):
        return "solvemedia", "SolveMedia CAPTCHA"
    if any(m in lower for m in ("arkoselabs.com", "funcaptcha", "fc-token")):
        return "funcaptcha", "Arkose / FunCaptcha"
    if any(m in lower for m in ("geetest.com", "geetest_challenge", "geetest_widget", "geetest_box", "gt4.js")):
        return "geetest", "GeeTest CAPTCHA"
    if any(m in lower for m in ("<altcha-widget", "altcha.min.js", "altcha.org", "altcha-challenge", "altcha")):
        return "altcha", "ALTCHA (PoW)"
    if any(
        m in lower
        for m in (
            "frc-captcha",
            "friendlycaptcha.com",
            "mcaptcha",
            "hashcash",
            'id="anubis_challenge"',
            "/.within.website/",
            "proof-of-work",
            "proof_of_work",
            "pow-challenge",
            "pow_challenge",
            "data-pow-",
        )
    ):
        return "pow", "Proof-of-Work Challenge"
    if any(m in lower for m in ("verify you are human", "i am not a robot", "data-sitekey=")):
        return "widget", "Anti-Bot Verification Widget"
    return "", ""


def infer_widget_provider_label(error_text: str) -> str:
    """Maps a stored challenge error message to an accurate provider badge label."""
    low = (error_text or "").lower()
    if "turnstile" in low:
        return "Cloudflare Turnstile"
    if "ddos-guard" in low:
        return "DDoS-Guard Security Check"
    if "cloudflare" in low:
        return "Cloudflare Security Check"
    if "recaptcha" in low:
        return "Google reCAPTCHA"
    if "hcaptcha" in low:
        return "hCaptcha"
    if "cutcaptcha" in low:
        return "CutCaptcha"
    if "solvemedia" in low or "solve media" in low:
        return "SolveMedia CAPTCHA"
    if "geetest" in low:
        return "GeeTest CAPTCHA"
    if "arkose" in low or "funcaptcha" in low:
        return "Arkose / FunCaptcha"
    if "altcha" in low:
        return "ALTCHA (PoW)"
    if any(m in low for m in ("proof-of-work", "proof of work", "friendly captcha", "mcaptcha", "hashcash", "anubis")):
        return "Proof-of-Work Challenge"
    return "Origin-Bound CAPTCHA Widget"


def extract_image_captcha_challenge(
    html_text: str,
    page_url: str,
    session: requests.Session | None = None,
    download_link_selector: str = "",
    download_link_regex: str = "",
) -> dict | None:
    """
    Detects classic server-rendered image/text CAPTCHA forms (e.g. XFileSharingPro / YetiShare /
    securimage) and fetches the CAPTCHA image strictly through the Tor requests.Session into a
    base64 data URI so the human user can solve it inside TorLoader's modal with zero IP leak.
    """
    if not html_text:
        return None
    soup = BeautifulSoup(html_text, "html.parser")
    captcha_re = re.compile(r"captcha|securimage|verify|vcode|security_code|captchas/", re.IGNORECASE)

    for form in soup.find_all("form"):
        # Look for a captcha image or code input inside this form
        img_el = None
        for img in form.find_all("img", src=True):
            src = (img.get("src") or "").strip()
            alt = (img.get("alt") or "") + " " + (img.get("id") or "") + " " + " ".join(img.get("class") or [])
            if src and (captcha_re.search(src) or captcha_re.search(alt)):
                img_el = img
                break

        code_input = None
        for inp in form.find_all("input"):
            itype = (inp.get("type") or "text").lower()
            iname = (inp.get("name") or "").strip()
            if itype in ("text", "number", "search", "") and iname:
                if re.search(r"code|captcha|answer|verify|solution", iname, re.IGNORECASE) or img_el is not None:
                    code_input = inp
                    break

        if img_el is None or code_input is None:
            continue

        raw_src = (img_el.get("src") or "").strip()
        image_data_uri = ""
        if raw_src.startswith("data:image/"):
            image_data_uri = raw_src
        elif session is not None:
            img_url = urljoin(page_url, raw_src)
            if urlparse(img_url).scheme in ("http", "https"):
                try:
                    ir = session.get(img_url, headers={"Referer": page_url}, timeout=12)
                    if ir.status_code == 200 and ir.content and len(ir.content) <= 512 * 1024:
                        ct = (ir.headers.get("Content-Type") or "image/png").split(";")[0].strip()
                        if not ct.startswith("image/"):
                            ct = "image/png"
                        b64 = base64.b64encode(ir.content).decode("ascii")
                        image_data_uri = f"data:{ct};base64,{b64}"
                except Exception:
                    pass

        if not image_data_uri:
            continue

        form_fields: dict[str, str] = {}
        for inp in form.find_all("input"):
            nm = (inp.get("name") or "").strip()
            if not nm:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype in ("submit", "button", "image", "reset"):
                continue
            if itype in ("checkbox", "radio") and not inp.has_attr("checked"):
                continue
            form_fields[nm] = inp.get("value") or ""

        action_attr = (form.get("action") or "").strip()
        form_action_url = urljoin(page_url, action_attr) if action_attr else page_url
        form_method = (form.get("method") or "POST").strip().upper()
        if form_method not in ("GET", "POST"):
            form_method = "POST"

        cookies_dict = {}
        if session is not None:
            try:
                cookies_dict = requests.utils.dict_from_cookiejar(session.cookies)
            except Exception:
                cookies_dict = {}

        return {
            "challenge_type": "image_text",
            "provider_label": "Image CAPTCHA",
            "prompt_text": "Enter the characters shown in the image to start your download.",
            "image_data_uri": image_data_uri,
            "form_action_url": form_action_url,
            "form_method": form_method,
            "form_fields": form_fields,
            "answer_field_name": code_input.get("name") or "code",
            "cookies_dict": cookies_dict,
            "source_url": page_url,
            "download_link_selector": download_link_selector,
            "download_link_regex": download_link_regex,
        }

    return None


def detect_html_challenge_kind(html_text: str, final_url: str = "") -> tuple[str | None, str]:
    """
    Inspects an HTML response received where a file download or share page was expected,
    distinguishing genuine link/share password prompts from CAPTCHA / anti-bot gates
    without being fooled by normal site account login forms (username + password).
    """
    sample = (html_text or "")[:160000]
    lower = sample.lower()
    url_lower = (final_url or "").lower()

    if "/authenticate/showshare" in url_lower or "/authenticate" in url_lower:
        return "password", "This share is password-protected. Please enter the password."

    # 1. Check CAPTCHA / anti-bot widgets FIRST (higher priority than generic password inputs)
    widget_sub, widget_label = detect_widget_provider(sample)
    if widget_sub:
        return "captcha", f"Remote hoster requested {widget_label} human verification."

    # Check classic server-rendered image captcha forms
    if re.search(r"<img[^>]+(captcha|securimage|captchas/)", lower) and re.search(
        r"<input[^>]+name=[\"']?(code|captcha|verify|answer|vcode|security_code)", lower
    ):
        return "captcha", "Remote hoster requested an image CAPTCHA."

    # 2. Check genuine share/file password prompts (ignoring site account login/register forms!)
    explicit_share_pw_markers = (
        'name="sharepassword"',
        "name='sharepassword'",
        'name="file_password"',
        'name="link_password"',
        "this share is password-protected",
        "this file is password-protected",
        "this file is password protected",
        "this link is password-protected",
        "this link is password protected",
        "enter download password",
        "enter file password",
        "enter share password",
        "passwort eingeben",
        "passwort geschützt",
    )
    if any(m in lower for m in explicit_share_pw_markers):
        return "password", "This link is password-protected. Please enter the password."

    if 'type="password"' in lower or "type='password'" in lower:
        soup = BeautifulSoup(sample, "html.parser")
        for form in soup.find_all("form"):
            pw_inputs = form.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
            if not pw_inputs:
                continue
            action_low = (form.get("action") or "").lower()
            form_id_cls = ((form.get("id") or "") + " " + " ".join(form.get("class") or [])).lower()
            # Skip normal website account login / registration forms (e.g. NitroFlare/Rapidgator navbar login)
            if any(k in action_low or k in form_id_cls for k in ("login", "signin", "sign-in", "register", "signup", "account", "auth/login")):
                continue
            has_user_field = False
            for inp in form.find_all("input"):
                itype = (inp.get("type") or "text").lower()
                iname = ((inp.get("name") or "") + " " + (inp.get("id") or "") + " " + (inp.get("placeholder") or "")).lower()
                if itype == "email" or (
                    itype in ("text", "")
                    and any(k in iname for k in ("user", "email", "login", "account", "uname"))
                ):
                    has_user_field = True
                    break
            if has_user_field:
                continue
            form_text = form.get_text(" ", strip=True).lower()
            if any(k in form_text or k in lower for k in ("nextcloud", "owncloud", "share", "protected", "unlock", "file password", "download password")):
                return "password", "This link is password-protected. Please enter the password."

    return None, ""


class BasePlugin:
    plugin_id: str = "base"
    name: str = "Base Plugin"
    version: str = "1.0.0"
    category: str = "core"  # debrid | cloud | och | media | decrypter | core
    priority: int = 10
    description: str = ""
    supported_domains: list[str] = []
    config_schema: list[dict] = []
    shared_secret_schema: list[dict] = []

    def is_dependency_available(self) -> tuple[bool, str]:
        return True, "Ready"

    def can_handle(self, url: str, context: dict) -> bool:
        return False

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        raise NotImplementedError

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        """
        Called right before downloading an item to obtain a fresh direct stream URL,
        request headers dict, and optional updated filename.
        """
        return url, {}, None

    def custom_download(
        self,
        item_ctx: dict,
        transport: dict,
        dest_dir: Path,
        progress_cb,
        cancel_check_cb,
    ) -> Path | None:
        """
        Optional override for non-raw-HTTP engines (e.g. yt-dlp, gallery-dl).
        Return the final downloaded Path if handled, or None to use the standard
        resumable HTTP Range chunked streaming engine.
        """
        return None


class BaseHosterPlugin(BasePlugin):
    category = "och"


class BaseDecrypterPlugin(BasePlugin):
    category = "decrypter"


class BaseHookPlugin(BasePlugin):
    category = "hook"
