"""
TorLoader - Sandboxed Declarative Community Template Plugin Engine
Executes validated JSON manifests (app/plugins/custom/templates/*.json) strictly over
Tor SOCKS5h sessions without arbitrary code execution.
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
    parse_content_disposition_filename,
)
from app.plugins.template_schema import validate_and_normalize_template
from app.plugins.xfilesharing_family import (
    parse_human_size,
    probe_xfilesharing_url,
    resolve_xfilesharing_stream,
)
from app.plugins.yetishare_family import probe_yetishare_url, resolve_yetishare_stream


def _get_json_dot_path(data, path_expr: str):
    """Safely extracts nested JSON values via dot/bracket path (e.g. 'data.files[0].url')."""
    if not path_expr or data is None:
        return None
    cur = data
    for raw_part in path_expr.split("."):
        part = raw_part.strip()
        if not part:
            continue
        m = re.match(r"^([^\[]+)\[(\d+)\]$", part)
        if m:
            key, idx = m.group(1), int(m.group(2))
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return None
            if isinstance(cur, list) and 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
    return cur


def _extract_css_value(soup: BeautifulSoup, selector_expr: str, default_attr: str = "") -> str:
    """Supports standard CSS selector plus optional '::attr(href)' or '::text' suffix."""
    expr = (selector_expr or "").strip()
    if not expr:
        return ""
    attr_name = default_attr
    if "::attr(" in expr and expr.endswith(")"):
        expr, attr_part = expr.split("::attr(", 1)
        attr_name = attr_part[:-1].strip()
    elif expr.endswith("::text"):
        expr = expr[:-6].strip()
        attr_name = ""
    el = soup.select_one(expr.strip())
    if el is None:
        return ""
    if attr_name:
        return str(el.get(attr_name) or "").strip()
    return el.get_text(" ", strip=True)


class DeclarativeTemplatePlugin(BaseHosterPlugin):
    """Runtime plugin wrapper for a single validated community JSON template."""

    def __init__(self, manifest: dict) -> None:
        self.manifest = validate_and_normalize_template(manifest)
        self.plugin_id = self.manifest["plugin_id"]
        self.name = self.manifest["name"]
        self.version = self.manifest["version"]
        self.author = self.manifest["author"]
        self.category = self.manifest["category"]
        self.priority = self.manifest["priority"]
        self.template_type = self.manifest["template_type"]
        self.description = self.manifest["description"]
        self.supported_domains = list(self.manifest["domains"])
        self.is_template = True
        self._compiled_pattern = re.compile(self.manifest["url_pattern"]) if self.manifest["url_pattern"] else None
        self.config_schema = []
        auth = self.manifest.get("auth") or {}
        if auth.get("provider_id"):
            self.shared_secret_schema = [
                {
                    "key": "shared_api_key",
                    "label": auth.get("label") or f"{self.name} Shared API Key (optional)",
                }
            ]
        else:
            self.shared_secret_schema = []

    def _match_domain(self, host: str) -> bool:
        for pat in self.supported_domains:
            if "*" in pat:
                rx = "^" + re.escape(pat).replace(r"\*", ".*") + "$"
                if re.match(rx, host):
                    return True
            elif host == pat or host.endswith("." + pat):
                return True
        return False

    def extract_captures(self, url: str) -> dict[str, str]:
        parsed = urlparse(url or "")
        caps = {
            "url": url or "",
            "host": (parsed.hostname or "").lower(),
            "scheme": parsed.scheme or "https",
            "path": (parsed.path or "").strip("/"),
        }
        if self._compiled_pattern:
            m = self._compiled_pattern.search(url or "")
            if m:
                for k, v in m.groupdict().items():
                    if v is not None:
                        caps[k] = v
        return caps

    def can_handle(self, url: str, context: dict) -> bool:
        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        if not self._match_domain(host):
            return False
        if self._compiled_pattern is not None:
            return self._compiled_pattern.search(url) is not None
        return True

    def _get_auth_key_and_headers(self, context: dict) -> tuple[str, dict]:
        auth = self.manifest.get("auth") or {}
        prov_id = auth.get("provider_id") or ""
        if not prov_id:
            return "", {}
        user_key = ((context.get("credentials") or {}).get(prov_id) or {}).get("secret", "").strip()
        shared_key = str((context.get("shared_secrets") or {}).get("shared_api_key", "")).strip()
        key = user_key or shared_key
        if not key:
            return "", {}
        hdr_name = auth.get("header_name") or ""
        if hdr_name:
            prefix = auth.get("header_prefix") or ""
            return key, {hdr_name: f"{prefix}{key}"}
        return key, {}

    def _render_tpl(self, tpl: str, caps: dict[str, str], api_key: str = "") -> str:
        if not tpl:
            return ""
        vals = {**caps, "api_key": api_key}
        return re.sub(r"\{([a-zA-Z0-9_]+)\}", lambda m: str(vals.get(m.group(1), "")), tpl)

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        api_key, auth_headers = self._get_auth_key_and_headers(context)
        caps = self.extract_captures(url)
        probe_cfg = self.manifest.get("probe") or {}
        resolve_cfg = self.manifest.get("resolve") or {}
        pkg_override = context.get("package_name", "")
        host = caps["host"]

        if self.template_type == "xfilesharing":
            return probe_xfilesharing_url(
                url,
                session,
                context,
                self.plugin_id,
                self.name,
                api_key=api_key,
                api_info_endpoint=probe_cfg.get("api_info_endpoint") or "/api/file/info?key={api_key}&file_code={file_id}",
                extra_offline_markers=probe_cfg.get("offline_markers"),
            )

        if self.template_type == "yetishare":
            return probe_yetishare_url(
                url,
                session,
                context,
                self.plugin_id,
                self.name,
                extra_offline_markers=probe_cfg.get("offline_markers"),
            )

        if self.template_type == "direct_regex":
            target = self._render_tpl(resolve_cfg.get("url_template") or probe_cfg.get("url_template") or url, caps, api_key)
            try:
                r = session.head(target, headers=auth_headers, allow_redirects=True, timeout=15)
                cd_name = parse_content_disposition_filename(r.headers.get("Content-Disposition"))
                fname = cd_name or filename_from_url(r.url or target)
                cl = r.headers.get("Content-Length", "")
                fsize = int(cl) if cl.isdigit() else None
                avail = "online" if 200 <= r.status_code < 400 else ("offline" if r.status_code in (404, 410) else "unverified")
                r.close()
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=target,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability=avail,
                        package_name=pkg_override or guess_package_name(fname, host),
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        extra_headers=auth_headers,
                        status_note="Community Template Direct Rewrite",
                    )
                ]
            except Exception as exc:
                fname = filename_from_url(target)
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=target,
                        filename=fname,
                        availability="unverified",
                        package_name=pkg_override or guess_package_name(fname, host),
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        extra_headers=auth_headers,
                        status_note=f"Template note: {type(exc).__name__}",
                    )
                ]

        if self.template_type == "json_api":
            ep = self._render_tpl(probe_cfg.get("url_template") or url, caps, api_key)
            method = probe_cfg.get("method", "GET")
            try:
                r = session.request(method, ep, headers=auth_headers, timeout=18)
                offline_codes = set(probe_cfg.get("offline_status_codes") or [404, 410])
                if r.status_code in offline_codes:
                    fname = filename_from_url(url)
                    return [
                        PluginResolvedLink(
                            url=url,
                            filename=fname,
                            availability="offline",
                            package_name=pkg_override or guess_package_name(fname, host),
                            plugin_id=self.plugin_id,
                            plugin_name=self.name,
                            status_note=f"API HTTP {r.status_code} (Offline)",
                        )
                    ]
                body_lower = (r.text or "").lower()
                pw_markers = [m.lower() for m in (probe_cfg.get("password_markers") or [])]
                if r.status_code == 401 or (pw_markers and any(m in body_lower for m in pw_markers)):
                    fname = filename_from_url(url)
                    return [
                        PluginResolvedLink(
                            url=url,
                            filename=fname,
                            availability="password_required",
                            package_name=pkg_override or guess_package_name(fname, host),
                            plugin_id=self.plugin_id,
                            plugin_name=self.name,
                            status_note="🔒 Password or API authorization required",
                        )
                    ]
                payload = r.json()
                fname = str(_get_json_dot_path(payload, probe_cfg.get("filename_path") or "") or filename_from_url(url))
                raw_size = _get_json_dot_path(payload, probe_cfg.get("size_path") or "")
                fsize = int(raw_size) if (raw_size is not None and str(raw_size).isdigit()) else parse_human_size(str(raw_size or ""))
                dl_url = str(_get_json_dot_path(payload, probe_cfg.get("download_url_path") or "") or "")
                if dl_url and not dl_url.startswith(("http://", "https://")):
                    dl_url = urljoin(ep, dl_url)
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=dl_url,
                        filename=fname,
                        file_size_bytes=fsize,
                        availability="online",
                        package_name=pkg_override or guess_package_name(fname, host),
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        extra_headers=auth_headers,
                        status_note="Community JSON API Verified",
                    )
                ]
            except Exception as exc:
                fname = filename_from_url(url)
                return [
                    PluginResolvedLink(
                        url=url,
                        filename=fname,
                        availability="unverified",
                        package_name=pkg_override or guess_package_name(fname, host),
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        status_note=f"JSON API note: {type(exc).__name__}",
                    )
                ]

        if self.template_type == "folder_crawler":
            ep = self._render_tpl(probe_cfg.get("url_template") or url, caps, api_key)
            resp = session.get(ep, headers=auth_headers, timeout=18)
            html = resp.text or ""
            final_url = resp.url or ep
            low = html.lower()
            if resp.status_code in (404, 410) or any(m.lower() in low for m in (probe_cfg.get("offline_markers") or [])):
                fname = filename_from_url(url)
                return [
                    PluginResolvedLink(
                        url=url,
                        filename=fname,
                        availability="offline",
                        package_name=pkg_override or host,
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        status_note="Offline (Folder/Paste)",
                    )
                ]
            soup = BeautifulSoup(html, "html.parser")
            pkg_title = pkg_override or _extract_css_value(soup, probe_cfg.get("package_title_selector") or "title") or host
            seen = set()
            links: list[PluginResolvedLink] = []
            link_sel = probe_cfg.get("link_selector") or ""
            link_rx = probe_cfg.get("link_regex") or ""

            candidates = []
            if link_sel:
                for el in soup.select(link_sel):
                    href = (el.get("href") or "").strip()
                    if href:
                        candidates.append(urljoin(final_url, href))
            if link_rx:
                for m in re.finditer(link_rx, html):
                    val = m.group(1) if m.lastindex else m.group(0)
                    candidates.append(urljoin(final_url, val.strip()))

            for c in candidates:
                if urlparse(c).scheme not in ("http", "https") or c in seen:
                    continue
                if link_rx and not re.search(link_rx, c):
                    continue
                seen.add(c)
                fn = filename_from_url(c)
                links.append(
                    PluginResolvedLink(
                        url=c,
                        resolved_url=c,
                        filename=fn,
                        availability="online",
                        package_name=pkg_title[:120],
                        plugin_id="direct_http",
                        plugin_name=f"{self.name} Item",
                        status_note=f"Crawled via {self.plugin_id}",
                    )
                )
            if links:
                return links
            return [
                PluginResolvedLink(
                    url=url,
                    filename=filename_from_url(url),
                    availability="unverified",
                    package_name=pkg_title[:120],
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                    status_note="No matching links extracted by crawler template",
                )
            ]

        # Default: html_selector template
        ep = self._render_tpl(probe_cfg.get("url_template") or url, caps, api_key)
        resp = session.get(ep, headers=auth_headers, timeout=18)
        html = resp.text or ""
        final_url = resp.url or ep
        low = html.lower()
        if resp.status_code in (404, 410) or any(m.lower() in low for m in (probe_cfg.get("offline_markers") or [])):
            fname = filename_from_url(url)
            return [
                PluginResolvedLink(
                    url=url,
                    filename=fname,
                    availability="offline",
                    package_name=pkg_override or guess_package_name(fname, host),
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                    status_note="Offline",
                )
            ]

        soup = BeautifulSoup(html, "html.parser")
        fname = _extract_css_value(soup, probe_cfg.get("filename_selector") or "") or filename_from_url(url)
        size_txt = _extract_css_value(soup, probe_cfg.get("size_selector") or "")
        fsize = parse_human_size(size_txt) if size_txt else parse_human_size(html)

        dl_url = _extract_css_value(soup, probe_cfg.get("download_link_selector") or "", default_attr="href")
        if not dl_url and probe_cfg.get("download_link_regex"):
            m = re.search(probe_cfg["download_link_regex"], html)
            if m:
                dl_url = m.group(1) if m.lastindex else m.group(0)
        if dl_url and not dl_url.startswith(("http://", "https://")):
            dl_url = urljoin(final_url, dl_url)

        ch_kind, ch_msg = detect_html_challenge_kind(html, final_url)
        avail = "online"
        note = "Community Template Verified"
        if ch_kind == "password" and not context.get("link_password"):
            avail = "password_required"
            note = f"🔒 {ch_msg}"
        elif ch_kind == "captcha" and not dl_url:
            note = f"🛡️ {ch_msg}"

        return [
            PluginResolvedLink(
                url=url,
                resolved_url=dl_url,
                filename=fname,
                file_size_bytes=fsize,
                availability=avail,
                package_name=pkg_override or guess_package_name(fname, host),
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                extra_headers=auth_headers,
                status_note=note,
            )
        ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        api_key, auth_headers = self._get_auth_key_and_headers(context)
        caps = self.extract_captures(url)
        resolve_cfg = self.manifest.get("resolve") or {}
        probe_cfg = self.manifest.get("probe") or {}

        if self.template_type == "xfilesharing":
            return resolve_xfilesharing_stream(
                url,
                session,
                context,
                api_key=api_key,
                api_download_endpoint=resolve_cfg.get("api_download_endpoint") or "/api/file/direct_link?key={api_key}&file_code={file_id}",
                download_link_selector=resolve_cfg.get("download_link_selector") or "a#direct_link, a.btn-dow",
                download_link_regex=resolve_cfg.get("download_link_regex") or "",
            )

        if self.template_type == "yetishare":
            return resolve_yetishare_stream(
                url,
                session,
                context,
                download_link_selector=resolve_cfg.get("download_link_selector") or "a[href*='download_token'], a.download-btn",
                download_link_regex=resolve_cfg.get("download_link_regex") or "",
            )

        if self.template_type == "direct_regex":
            target = self._render_tpl(resolve_cfg.get("url_template") or url, caps, api_key)
            return target, auth_headers, None

        if self.template_type == "json_api":
            ep = self._render_tpl(resolve_cfg.get("url_template") or probe_cfg.get("url_template") or url, caps, api_key)
            dl_path = resolve_cfg.get("download_url_path") or probe_cfg.get("download_url_path") or ""
            if dl_path:
                r = session.get(ep, headers=auth_headers, timeout=18)
                if r.status_code == 401:
                    raise InteractionRequiredError("password", "Authorization or password required by remote API.")
                if r.status_code == 200 and "application/json" in (r.headers.get("Content-Type") or "").lower():
                    payload = r.json()
                    direct = str(_get_json_dot_path(payload, dl_path) or "")
                    if direct:
                        return urljoin(ep, direct), auth_headers, None
            return ep, auth_headers, None

        # html_selector resolve
        ep = self._render_tpl(resolve_cfg.get("url_template") or url, caps, api_key)
        resp = session.get(ep, headers=auth_headers, timeout=20)
        html = resp.text or ""
        page_url = resp.url or ep
        dl_sel = resolve_cfg.get("download_link_selector") or probe_cfg.get("download_link_selector") or ""
        dl_rx = resolve_cfg.get("download_link_regex") or probe_cfg.get("download_link_regex") or ""

        soup = BeautifulSoup(html, "html.parser")
        dl_url = _extract_css_value(soup, dl_sel, default_attr="href")
        if not dl_url and dl_rx:
            m = re.search(dl_rx, html)
            if m:
                dl_url = m.group(1) if m.lastindex else m.group(0)
        if dl_url:
            return urljoin(page_url, dl_url), {**auth_headers, "Referer": page_url}, None

        img_ch = extract_image_captcha_challenge(
            html,
            page_url,
            session=session,
            download_link_selector=dl_sel,
            download_link_regex=dl_rx,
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
                    "prompt_text": f"This hoster requires {w_label}. Open in browser or configure a Debrid key.",
                    "source_url": page_url,
                },
            )

        ch_kind, ch_msg = detect_html_challenge_kind(html, page_url)
        if ch_kind == "password":
            raise InteractionRequiredError("password", ch_msg)

        raise RuntimeError(f"Template '{self.plugin_id}' could not find a download link on {page_url}.")
