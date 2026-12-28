"""
TorLoader Plugin - Native One-Click Hoster (OCH) Resolvers
Natively extracts download links & metadata for GoFile, Pixeldrain, MediaFire,
1fichier (free/premium API), Buzzheavier, Catbox, KrakenFiles, Archive.org,
and commercial OCH metadata probing without requiring a Debrid subscription.
"""
import hashlib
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
    parse_content_disposition_filename,
)

NATIVE_OCH_DOMAINS = (
    "gofile.io",
    "pixeldrain.com",
    "mediafire.com",
    "1fichier.com",
    "buzzheavier.com",
    "catbox.moe",
    "litterbox.catbox.moe",
    "krakenfiles.com",
    "archive.org",
    "rapidgator.net",
    "rg.to",
    "katfile.com",
    "nitroflare.com",
    "turbobit.net",
    "ddownload.com",
    "ddl.to",
    "send.cm",
    "mega.nz",
    "mega.co.nz",
    "k2s.cc",
    "keep2share.cc",
    "filefactory.com",
    "alfafile.net",
    "hitfile.net",
    "filer.net",
    "uploadgig.com",
    "uptobox.com",
    "mexashare.com",
    "fikper.com",
    "filejoker.net",
    "tezfiles.com",
    "workupload.com",
    "qiwi.gg",
    "bunkr.si",
    "bunkr.ru",
    "cyberdrop.me",
)

# Commercial OCH hosters whose free-tier download flow requires human CAPTCHA verification
# (unless unlocked via a Debrid / Premium account in Settings -> Account Vault)
CAPTCHA_GATED_OCH_DOMAINS = (
    "nitroflare.com",
    "rapidgator.net",
    "rg.to",
    "katfile.com",
    "turbobit.net",
    "ddownload.com",
    "ddl.to",
    "k2s.cc",
    "keep2share.cc",
    "filefactory.com",
    "alfafile.net",
    "hitfile.net",
    "filer.net",
    "uploadgig.com",
    "mexashare.com",
    "fikper.com",
    "filejoker.net",
    "tezfiles.com",
)


class OneClickHostersPlugin(BaseHosterPlugin):
    plugin_id = "one_click_hosters"
    name = "Native One-Click Hosters (OCH)"
    version = "1.0.0"
    category = "och"
    priority = 80
    description = (
        "Native link resolver for GoFile (including password shares), Pixeldrain, MediaFire, "
        "1fichier (API key or direct), Buzzheavier, Catbox, KrakenFiles, and Archive.org."
    )
    supported_domains = list(NATIVE_OCH_DOMAINS)
    shared_secret_schema = [
        {"key": "onefichier_api_key", "label": "Shared 1fichier Premium API Key (optional)"},
        {"key": "pixeldrain_api_key", "label": "Shared Pixeldrain API Key (optional)"},
        {"key": "gofile_api_token", "label": "Shared GoFile Account Token (optional)"},
    ]

    def can_handle(self, url: str, context: dict) -> bool:
        host = (urlparse(url or "").hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in NATIVE_OCH_DOMAINS)

    def _resolve_pixeldrain(self, url: str, context: dict) -> tuple[str, dict, str, int | None]:
        parsed = urlparse(url)
        parts = [p for p in parsed.path.split("/") if p]
        file_id = parts[-1] if parts else ""
        if len(parts) >= 2 and parts[0] == "u":
            file_id = parts[1]
        api_url = f"https://pixeldrain.com/api/file/{file_id}?download"
        headers = {}
        user_key = (context.get("credentials", {}).get("pixeldrain") or {}).get("secret", "")
        shared_key = context.get("shared_secrets", {}).get("pixeldrain_api_key", "")
        key = user_key or shared_key
        if key:
            import base64
            b64 = base64.b64encode(f":{key}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {b64}"
        return api_url, headers, f"pixeldrain_{file_id}", None

    def _resolve_mediafire(self, url: str, session: requests.Session) -> tuple[str, str, int | None]:
        resp = session.get(url, timeout=18)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")
        dl_btn = soup.select_one("a#downloadButton") or soup.find("a", attrs={"aria-label": re.compile("Download file", re.I)})
        if dl_btn and dl_btn.get("href", "").startswith("http"):
            direct = dl_btn["href"]
            return direct, filename_from_url(direct, "mediafire_file"), None
        m = re.search(r'(https?://download\d+\.mediafire\.com/[^\s"\'<>]+)', resp.text)
        if m:
            direct = m.group(1)
            return direct, filename_from_url(direct, "mediafire_file"), None
        raise RuntimeError("Could not locate direct MediaFire download button (link may be offline or captcha-gated).")

    def _resolve_gofile(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        parsed = urlparse(url)
        parts = [p for p in parsed.path.split("/") if p]
        content_id = parts[-1] if parts else ""
        token = (
            (context.get("credentials", {}).get("gofile") or {}).get("secret", "")
            or context.get("shared_secrets", {}).get("gofile_api_token", "")
        )
        if not token:
            acc_resp = session.post("https://api.gofile.io/accounts", timeout=15)
            if acc_resp.status_code == 200 and acc_resp.json().get("status") == "ok":
                token = acc_resp.json()["data"]["token"]

        headers = {"Authorization": f"Bearer {token}"} if token else {}
        params = {"wt": "4fd6sg89d7s6"}
        pw = context.get("link_password", "")
        if pw:
            params["password"] = hashlib.sha256(pw.encode("utf-8")).hexdigest()

        c_resp = session.get(f"https://api.gofile.io/contents/{content_id}", headers=headers, params=params, timeout=18)
        if c_resp.status_code == 200:
            c_json = c_resp.json()
            c_status = str(c_json.get("status") or "")
            if "password" in c_status.lower():
                raise InteractionRequiredError(
                    "password",
                    "Incorrect GoFile password." if pw else "This GoFile share is password-protected.",
                )
            if c_status == "ok":
                data = c_json.get("data", {})
                pkg_name = context.get("package_name") or data.get("name") or f"GoFile_{content_id}"
                children = data.get("children", {})
                out = []
                cookie_hdr = {"Cookie": f"accountToken={token}"} if token else {}
                for child in children.values():
                    if child.get("type") == "file" and child.get("link"):
                        out.append(
                            PluginResolvedLink(
                                url=url,
                                resolved_url=child["link"],
                                filename=child.get("name") or filename_from_url(child["link"]),
                                file_size_bytes=child.get("size"),
                                availability="online",
                                package_name=pkg_name,
                                plugin_id=self.plugin_id,
                                plugin_name="GoFile Resolver",
                                extra_headers=cookie_hdr,
                                status_note="GoFile API Resolved",
                            )
                        )
                if out:
                    return out
        raise RuntimeError("GoFile content API unavailable.")

    def _resolve_1fichier(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        api_key = (
            (context.get("credentials", {}).get("1fichier") or {}).get("secret", "")
            or context.get("shared_secrets", {}).get("onefichier_api_key", "")
        )
        pw = context.get("link_password", "")
        if api_key:
            payload = {"url": url, "inline": 0}
            if pw:
                payload["pass"] = pw
            resp = session.post(
                "https://api.1fichier.com/v1/download/get_token.cgi",
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json=payload,
                timeout=18,
            )
            if resp.status_code == 200 and resp.json().get("status") == "OK":
                direct = resp.json()["url"]
                return direct, {}, filename_from_url(direct)

        # Free mode HTML form extraction
        page = session.get(url, timeout=18)
        soup = BeautifulSoup(page.text, "html.parser")
        form = soup.find("form", attrs={"action": True})
        if form:
            post_data = {"adz": "1"}
            if pw:
                post_data["pass"] = pw
            post_resp = session.post(urljoin(url, form["action"]), data=post_data, timeout=18)
            soup2 = BeautifulSoup(post_resp.text, "html.parser")
            dl_a = soup2.find("a", class_="ok btn-general btn-orange") or soup2.find("a", href=re.compile(r"1fichier\.com/c\d+"))
            if dl_a and dl_a.get("href"):
                return dl_a["href"], {}, filename_from_url(dl_a["href"])
        raise RuntimeError("1fichier requires countdown wait or Premium API key / Debrid token on Tor exits.")

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        host = (urlparse(url).hostname or "").lower()
        pkg = context.get("package_name", "")

        try:
            if "gofile.io" in host:
                return self._resolve_gofile(url, session, context)

            if "pixeldrain.com" in host:
                api_url, hdrs, default_name, _ = self._resolve_pixeldrain(url, context)
                info_id = default_name.replace("pixeldrain_", "")
                info_resp = session.get(f"https://pixeldrain.com/api/file/{info_id}/info", headers=hdrs, timeout=12)
                fname = default_name
                fsize = None
                avail = "unverified"
                if info_resp.status_code == 200:
                    meta = info_resp.json()
                    fname = meta.get("name") or default_name
                    fsize = meta.get("size")
                    avail = "online"
                elif info_resp.status_code == 404:
                    avail = "offline"
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=api_url,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability=avail,
                        package_name=pkg or guess_package_name(fname, "Pixeldrain"),
                        plugin_id=self.plugin_id,
                        plugin_name="Pixeldrain Resolver",
                        extra_headers=hdrs,
                        status_note="Pixeldrain API",
                    )
                ]

            if "mediafire.com" in host:
                direct, fname, fsize = self._resolve_mediafire(url, session)
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=direct,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability="online",
                        package_name=pkg or guess_package_name(fname, "MediaFire"),
                        plugin_id=self.plugin_id,
                        plugin_name="MediaFire Resolver",
                        status_note="Direct Link Extracted",
                    )
                ]

            # Generic OCH page probe (Buzzheavier, Catbox, Archive.org, Rapidgator, NitroFlare, Katfile, etc.)
            resp = session.get(url, stream=True, allow_redirects=True, timeout=16)
            try:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                if ("text/html" not in ctype and "application/xhtml" not in ctype or cd_name) and 200 <= resp.status_code < 400:
                    fname = cd_name or filename_from_url(resp.url or url)
                    cl = resp.headers.get("Content-Length", "")
                    fsize = int(cl) if cl.isdigit() else None
                    return [
                        PluginResolvedLink(
                            url=url,
                            resolved_url=resp.url or url,
                            filename=fname,
                            file_size_bytes=fsize,
                            availability="online",
                            package_name=pkg or guess_package_name(fname),
                            plugin_id=self.plugin_id,
                            plugin_name=self.name,
                            status_note="Direct Binary Stream",
                        )
                    ]

                # Read up to 160 KB of HTML so we catch CAPTCHA widgets & real titles near bottom of page
                chunks = []
                total = 0
                for c in resp.iter_content(chunk_size=32768):
                    if not c:
                        continue
                    chunks.append(c)
                    total += len(c)
                    if total >= 160 * 1024:
                        break
                html_chunk = b"".join(chunks).decode("utf-8", errors="ignore")
                final_u = resp.url or url
            finally:
                resp.close()
            soup = BeautifulSoup(html_chunk, "html.parser")
            title = (soup.title.string.strip() if soup.title and soup.title.string else "")
            offline_markers = ("file not found", "404 not found", "file has been removed", "deleted", "no longer available")
            is_offline = resp.status_code in (404, 410) or any(m in title.lower() for m in offline_markers)

            url_fname = filename_from_url(url, fallback="")
            has_real_ext = bool(re.search(r"\.[a-zA-Z0-9]{2,5}$", url_fname)) and not url_fname.lower().endswith(
                (".html", ".htm", ".php", ".aspx")
            )
            if has_real_ext:
                fname = url_fname
            else:
                og_el = soup.find("meta", attrs={"property": "og:title"}) or soup.find("meta", attrs={"name": "og:title"})
                h1_el = soup.find("h1")
                raw_meta = (
                    (og_el.get("content") or "").strip() if og_el else ""
                ) or (h1_el.get_text(" ", strip=True) if h1_el else "") or title
                # Strip common hoster title wrappers like "Download foo.zip - Rapidgator"
                cleaned_meta = re.sub(r"^\s*(?:download(?:\s+file)?[:\s\-]+)", "", raw_meta, flags=re.IGNORECASE)
                cleaned_meta = re.split(r"\s+[\|\-–—]\s+", cleaned_meta)[0].strip()
                fname = cleaned_meta[:180] if len(cleaned_meta) >= 3 else (url_fname or "hoster_file")

            if not is_offline:
                ch_kind, ch_msg = detect_html_challenge_kind(html_chunk, final_u)
                if ch_kind in ("password", "captcha"):
                    return [
                        PluginResolvedLink(
                            url=url,
                            filename=fname,
                            availability=f"{ch_kind}_required",
                            package_name=pkg or guess_package_name(fname, host),
                            plugin_id=self.plugin_id,
                            plugin_name=f"OCH ({host})",
                            status_note=f"🔒 {ch_msg}" if ch_kind == "password" else f"🛡️ {ch_msg}",
                        )
                    ]
                if any(host == d or host.endswith("." + d) for d in CAPTCHA_GATED_OCH_DOMAINS):
                    return [
                        PluginResolvedLink(
                            url=url,
                            filename=fname,
                            availability="captcha_required",
                            package_name=pkg or guess_package_name(fname, host),
                            plugin_id=self.plugin_id,
                            plugin_name=f"OCH ({host})",
                            status_note=f"🛡️ {host} requires CAPTCHA verification on its free download page (or a Debrid key)",
                        )
                    ]

            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="offline" if is_offline else "online",
                    package_name=pkg or guess_package_name(fname, host),
                    plugin_id=self.plugin_id,
                    plugin_name=f"OCH ({host})",
                    status_note="Offline" if is_offline else "Hoster Page Verified (Add Debrid/Account if premium-gated)",
                )
            ]
        except InteractionRequiredError as exc:
            fname = filename_from_url(url)
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability=f"{exc.kind}_required",
                    package_name=pkg or guess_package_name(fname, host),
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                    status_note=f"🔒 {exc.message}" if exc.kind == "password" else f"🛡️ {exc.message}",
                )
            ]
        except Exception as exc:
            fname = filename_from_url(url)
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="unverified",
                    package_name=pkg or guess_package_name(fname, host),
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                    status_note=f"Probe note: {exc}",
                )
            ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        host = (urlparse(url).hostname or "").lower()
        if "pixeldrain.com" in host:
            api_url, hdrs, fname, _ = self._resolve_pixeldrain(url, context)
            return api_url, hdrs, None
        if "mediafire.com" in host:
            direct, fname, _ = self._resolve_mediafire(url, session)
            return direct, {}, fname
        if "gofile.io" in host:
            links = self._resolve_gofile(url, session, context)
            if links:
                return links[0].resolved_url or links[0].url, links[0].extra_headers, links[0].filename
        if "1fichier.com" in host:
            return self._resolve_1fichier(url, session, context)
        if "buzzheavier.com" in host and not url.rstrip("/").endswith("/download"):
            return url.rstrip("/") + "/download", {"HX-Current-URL": url}, None

        # Commercial OCH free-download pages (NitroFlare, Rapidgator, Katfile, Turbobit, etc.):
        # inspect the page over Tor for a classic image CAPTCHA (solvable directly in TorLoader's modal)
        # or an origin-bound CAPTCHA widget (solvable via modal handoff + unlocked URL).
        if any(host == d or host.endswith("." + d) for d in CAPTCHA_GATED_OCH_DOMAINS):
            resp = session.get(url, stream=True, allow_redirects=True, timeout=18)
            try:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                if ("text/html" not in ctype and "application/xhtml" not in ctype) or cd_name:
                    return resp.url or url, {}, cd_name or None
                chunks = []
                total = 0
                for c in resp.iter_content(chunk_size=32768):
                    if not c:
                        continue
                    chunks.append(c)
                    total += len(c)
                    if total >= 192 * 1024:
                        break
                html_text = b"".join(chunks).decode("utf-8", errors="ignore")
                final_u = resp.url or url
            finally:
                resp.close()

            img_ch = extract_image_captcha_challenge(html_text, final_u, session=session)
            if img_ch:
                img_ch["isolation_key"] = context.get("isolation_key", "")
                raise InteractionRequiredError("captcha", img_ch["prompt_text"], challenge_payload=img_ch)

            _, widget_label = detect_widget_provider(html_text)
            label = widget_label or f"{host} Free-Tier CAPTCHA"
            raise InteractionRequiredError(
                "captcha",
                f"{host} requires {label} human verification on its download page before the file can start.",
                challenge_payload={
                    "challenge_type": "widget",
                    "provider_label": label,
                    "prompt_text": (
                        f"Open the {host} link, complete the CAPTCHA verification, then copy the unlocked "
                        "direct download link and paste it below to start downloading over Tor immediately "
                        "(or configure a Debrid / Premium key in Settings -> Account Vault)."
                    ),
                    "source_url": final_u,
                },
            )

        return url, {}, None
