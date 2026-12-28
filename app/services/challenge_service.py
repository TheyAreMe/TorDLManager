"""
TorLoader - Pending Human-in-the-Loop Challenge Store
Holds short-lived (5-minute TTL) interactive CAPTCHA challenge state (Tor-proxied image data URI,
form fields, cookies, and Tor stream isolation key) so a human user can manually solve classic
image/text CAPTCHAs inside TorLoader's modal without leaking their browser IP to the hoster.
Origin-bound JS widgets (reCAPTCHA, hCaptcha, Cloudflare Turnstile) are transparently surfaced
for human handoff (Open in Browser / Rotate Exit / Official API or Debrid key).
"""
import json
import re
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
import requests

from app.extensions import db
from app.models.package import DownloadItem, DownloadPackage
from app.plugins.base import (
    detect_widget_provider,
    extract_image_captcha_challenge,
    infer_widget_provider_label,
    parse_content_disposition_filename,
)
from app.services.storage_service import sanitize_filename
from app.services.tor_service import TorKillSwitchError, tor_service

CHALLENGE_TTL_SECONDS = 300.0


@dataclass
class PendingChallenge:
    package_id: int
    item_id: int
    user_id: int
    challenge_type: str  # 'image_text' | 'widget' | 'youtube_auth'
    provider_label: str
    prompt_text: str
    source_url: str
    image_data_uri: str = ""
    form_action_url: str = ""
    form_method: str = "POST"
    form_fields: dict[str, str] = field(default_factory=dict)
    answer_field_name: str = "code"
    cookies_dict: dict[str, str] = field(default_factory=dict)
    isolation_key: str = ""
    download_link_selector: str = ""
    download_link_regex: str = ""
    created_monotonic: float = field(default_factory=time.monotonic)

    def expires_in_seconds(self) -> int:
        rem = int(CHALLENGE_TTL_SECONDS - (time.monotonic() - self.created_monotonic))
        return max(0, rem)

    def to_public_dict(self) -> dict:
        return {
            "package_id": self.package_id,
            "item_id": self.item_id,
            "challenge_type": self.challenge_type,
            "provider_label": self.provider_label,
            "prompt_text": self.prompt_text,
            "source_url": self.source_url,
            "image_data_uri": self.image_data_uri,
            "expires_in_sec": self.expires_in_seconds(),
        }


class PendingChallengeStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_package: dict[int, PendingChallenge] = {}

    def _prune_expired_locked(self) -> None:
        now = time.monotonic()
        expired = [
            pid for pid, ch in self._by_package.items()
            if (now - ch.created_monotonic) > CHALLENGE_TTL_SECONDS
        ]
        for pid in expired:
            self._by_package.pop(pid, None)

    def register(self, challenge: PendingChallenge) -> PendingChallenge:
        with self._lock:
            self._prune_expired_locked()
            self._by_package[challenge.package_id] = challenge
            return challenge

    def get(self, package_id: int) -> PendingChallenge | None:
        with self._lock:
            self._prune_expired_locked()
            return self._by_package.get(package_id)

    def clear(self, package_id: int) -> None:
        with self._lock:
            self._by_package.pop(package_id, None)

    def has_image_challenge(self, package_id: int) -> bool:
        ch = self.get(package_id)
        return bool(ch and ch.challenge_type == "image_text" and ch.image_data_uri)

    def get_or_build_public_challenge(self, pkg: DownloadPackage, item_id: int | None = None) -> dict:
        existing = self.get(pkg.id)
        if existing:
            if item_id is None or int(existing.item_id) == int(item_id):
                ex_item = next((i for i in pkg.items if i.id == existing.item_id), None)
                if ex_item is None or ex_item.status == "waiting_captcha":
                    return existing.to_public_dict()

        target_item = None
        if item_id is not None:
            target_item = next((i for i in pkg.items if i.id == int(item_id)), None)
        if target_item is None:
            target_item = next((i for i in pkg.items if i.status == "waiting_captcha"), None)
        if target_item is None:
            target_item = next((i for i in pkg.items if i.status in ("error", "paused", "queued")), None)
        if target_item is None and pkg.items:
            target_item = pkg.items[0]

        source_url = target_item.url if target_item else ""
        err = (target_item.error_message if (target_item and target_item.error_message) else "") or pkg.error_message or "Human verification required by remote hoster."
        is_yt = bool(target_item and target_item.plugin_id == "ytdlp_media") or ("cookies.txt" in err.lower())
        if is_yt:
            return {
                "package_id": pkg.id,
                "item_id": target_item.id if target_item else 0,
                "challenge_type": "youtube_auth",
                "provider_label": "YouTube Bot Verification",
                "prompt_text": err,
                "source_url": source_url,
                "image_data_uri": "",
                "expires_in_sec": 0,
            }

        provider_label = infer_widget_provider_label(err)

        return {
            "package_id": pkg.id,
            "item_id": target_item.id if target_item else 0,
            "challenge_type": "widget",
            "provider_label": provider_label,
            "prompt_text": err,
            "source_url": source_url,
            "image_data_uri": "",
            "expires_in_sec": 0,
        }

    def submit_image_captcha_answer(self, pkg: DownloadPackage, user_answer: str) -> dict:
        """
        Submits a human-entered image/text CAPTCHA answer using the exact Tor SOCKS5h circuit
        and cookies captured when the challenge was presented. Starts the download immediately
        if the hoster returns a direct file stream or resolved download link.
        """
        answer = (user_answer or "").strip()
        if not answer:
            return {"ok": False, "error": "Please enter the CAPTCHA characters first."}

        ch = self.get(pkg.id)
        if not ch or ch.challenge_type != "image_text" or not ch.form_action_url:
            return {
                "ok": False,
                "error": "CAPTCHA session expired. Click Retry to load a fresh CAPTCHA image.",
            }

        item = db.session.get(DownloadItem, ch.item_id) or (pkg.items[0] if pkg.items else None)
        if not item:
            self.clear(pkg.id)
            return {"ok": False, "error": "Download item no longer exists."}

        try:
            sess, _ = tor_service.build_http_session(isolation_key=ch.isolation_key or f"u{pkg.user_id}_pkg{pkg.id}")
        except TorKillSwitchError as exc:
            return {"ok": False, "error": str(exc)}

        try:
            for ck, cv in (ch.cookies_dict or {}).items():
                sess.cookies.set(ck, cv)

            fields = dict(ch.form_fields or {})
            fields[ch.answer_field_name or "code"] = answer
            headers = {"Referer": ch.source_url}

            if ch.form_method == "GET":
                resp = sess.get(ch.form_action_url, params=fields, headers=headers, stream=True, allow_redirects=True, timeout=25)
            else:
                resp = sess.post(ch.form_action_url, data=fields, headers=headers, stream=True, allow_redirects=True, timeout=25)

            try:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                final_url = resp.url or ch.form_action_url

                # Case 1: Hoster redirected or responded directly with the binary download stream!
                if 200 <= resp.status_code < 400 and ("text/html" not in ctype or bool(cd_name)):
                    resolved_url = final_url
                    updated_fname = cd_name
                else:
                    html_body = resp.text
                    resolved_url, updated_fname = self._extract_download_url_from_html(
                        html_body,
                        final_url,
                        selector=ch.download_link_selector,
                        regex_pat=ch.download_link_regex,
                    )
                    if not resolved_url:
                        # Check if hoster issued a fresh CAPTCHA (e.g. typo by user)
                        fresh_payload = extract_image_captcha_challenge(
                            html_body,
                            final_url,
                            session=sess,
                            download_link_selector=ch.download_link_selector,
                            download_link_regex=ch.download_link_regex,
                        )
                        if fresh_payload:
                            new_ch = PendingChallenge(
                                package_id=pkg.id,
                                item_id=item.id,
                                user_id=pkg.user_id,
                                challenge_type="image_text",
                                provider_label=fresh_payload.get("provider_label", "Image CAPTCHA"),
                                prompt_text="Incorrect CAPTCHA answer — please try the new image below.",
                                source_url=fresh_payload.get("source_url", final_url),
                                image_data_uri=fresh_payload.get("image_data_uri", ""),
                                form_action_url=fresh_payload.get("form_action_url", final_url),
                                form_method=fresh_payload.get("form_method", "POST"),
                                form_fields=fresh_payload.get("form_fields", {}),
                                answer_field_name=fresh_payload.get("answer_field_name", "code"),
                                cookies_dict=fresh_payload.get("cookies_dict", {}),
                                isolation_key=ch.isolation_key,
                                download_link_selector=ch.download_link_selector,
                                download_link_regex=ch.download_link_regex,
                            )
                            self.register(new_ch)
                            return {
                                "ok": False,
                                "error": "CAPTCHA answer was not accepted — a fresh image has been loaded.",
                                "retry_challenge": new_ch.to_public_dict(),
                            }
                        w_sub, w_label = detect_widget_provider(html_body)
                        if w_sub:
                            return {
                                "ok": False,
                                "error": f"Hoster escalated to {w_label}. Please open the link in your browser or use a Debrid key.",
                            }
                        return {
                            "ok": False,
                            "error": "Could not locate direct download link after submitting CAPTCHA answer.",
                        }

                # Success! Persist resolved URL + Tor session cookies on the DownloadItem and resume immediately
                merged_headers = {}
                try:
                    merged_headers = json.loads(item.extra_headers_json or "{}")
                except json.JSONDecodeError:
                    merged_headers = {}
                cookie_pairs = [f"{k}={v}" for k, v in requests.utils.dict_from_cookiejar(sess.cookies).items()]
                if cookie_pairs:
                    merged_headers["Cookie"] = "; ".join(cookie_pairs)
                merged_headers["Referer"] = ch.source_url
                merged_headers["X-TL-Captcha-Unlocked"] = "1"

                item.resolved_url = resolved_url
                if updated_fname:
                    item.filename = sanitize_filename(updated_fname)
                item.extra_headers_json = json.dumps(merged_headers)
                item.status = "queued"
                item.retries = 0
                item.error_message = ""
                item.retry_after = None

                pkg.status = "queued"
                pkg.error_message = ""
                pkg.retry_after = None
                db.session.commit()
                self.clear(pkg.id)

                from app.services.download_engine import download_engine
                download_engine.wake()
                return {"ok": True, "package": pkg.to_dict(include_items=True)}
            finally:
                resp.close()
        except Exception as exc:
            return {"ok": False, "error": f"CAPTCHA submission error: {exc}"}
        finally:
            sess.close()

    @staticmethod
    def _extract_download_url_from_html(
        html_text: str,
        page_url: str,
        selector: str = "",
        regex_pat: str = "",
    ) -> tuple[str, str]:
        soup = BeautifulSoup(html_text or "", "html.parser")
        if selector:
            el = soup.select_one(selector)
            if el and el.get("href"):
                return urljoin(page_url, el["href"].strip()), ""
        if regex_pat:
            m = re.search(regex_pat, html_text or "")
            if m:
                val = m.group(1) if m.lastindex else m.group(0)
                return urljoin(page_url, val.strip()), ""

        # Common XFS / YetiShare / direct download link patterns
        for css in (
            "a#direct_link",
            "a.btn-dow",
            "a.downloadbtn",
            "a#downloadButton",
            'a[href*="/d/"]',
            'a[href*="download_token"]',
        ):
            el = soup.select_one(css)
            if el and el.get("href"):
                href = el["href"].strip()
                if href.startswith(("http://", "https://", "/")):
                    return urljoin(page_url, href), ""

        # Fallback: direct binary file link in href
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if re.search(r"\.(zip|rar|7z|tar|gz|iso|mp4|mkv|pdf|bin|exe|apk)(\?|$)", href, re.IGNORECASE):
                return urljoin(page_url, href), ""
        return "", ""


challenge_store = PendingChallengeStore()
