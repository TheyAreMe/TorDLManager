"""
TorLoader Plugin - Nextcloud / ownCloud Shares & WebDAV Crawler
Supports public & password-protected Nextcloud/ownCloud share links (/s/<token>,
/index.php/s/<token>) as well as WebDAV endpoints (/public.php/webdav, /remote.php/dav).
Recursively enumerates shared Nextcloud folders via WebDAV PROPFIND over Tor.
"""
import base64
import mimetypes
import posixpath
import re
from urllib.parse import quote, unquote, urljoin, urlparse
import defusedxml.ElementTree as ET
import requests

from app.plugins.base import (
    BaseHosterPlugin,
    InteractionRequiredError,
    PluginResolvedLink,
    detect_html_challenge_kind,
    filename_from_url,
    guess_package_name,
    parse_content_disposition_filename,
)

SHARE_PATH_RE = re.compile(r"^(?P<prefix>.*?)(?:/index\.php)?/s/(?P<token>[A-Za-z0-9]{8,64})(?:/.*)?$")


class NextcloudWebDavPlugin(BaseHosterPlugin):
    plugin_id = "nextcloud_webdav"
    name = "Nextcloud / ownCloud & WebDAV"
    version = "1.0.0"
    category = "cloud"
    priority = 90
    description = (
        "Downloads single files and recursively crawls shared folders from Nextcloud, "
        "ownCloud (/s/<token>), and WebDAV servers, including password-protected shares."
    )
    supported_domains = ["nextcloud.*", "owncloud.*", "*/s/<share_token>", "*/public.php/webdav*"]
    config_schema = [
        {"key": "max_folder_depth", "label": "Max Shared Folder Recursion Depth", "type": "int", "default": 3},
    ]

    def can_handle(self, url: str, context: dict) -> bool:
        parsed = urlparse(url or "")
        if parsed.scheme not in ("http", "https"):
            return False
        path = parsed.path or ""
        if SHARE_PATH_RE.match(path):
            return True
        if "/public.php/webdav" in path or "/remote.php/webdav" in path or "/remote.php/dav/" in path:
            return True
        return False

    def _build_basic_auth_header(self, username: str, password: str) -> dict:
        raw = f"{username}:{password}".encode("utf-8")
        b64 = base64.b64encode(raw).decode("ascii")
        return {"Authorization": f"Basic {b64}"}

    def _resolve_single_file_meta(
        self,
        session: requests.Session,
        target_url: str,
        auth_header: dict,
        fallback_name: str = "shared_file",
        fallback_size: int | None = None,
        content_type_hint: str = "",
    ) -> tuple[str, int | None]:
        """Fetches real filename (Content-Disposition) and size via HEAD when PROPFIND omits displayname."""
        fname = ""
        size_val = fallback_size
        ctype = (content_type_hint or "").split(";")[0].strip().lower()
        try:
            r = session.head(target_url, headers=auth_header, allow_redirects=True, timeout=12)
            if r.status_code in (405, 501):
                r = session.get(target_url, headers=auth_header, stream=True, allow_redirects=True, timeout=12)
            try:
                if 200 <= r.status_code < 400:
                    cd_name = parse_content_disposition_filename(r.headers.get("Content-Disposition"))
                    if cd_name:
                        fname = cd_name
                    if not ctype:
                        ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                    cl = (r.headers.get("Content-Length") or "").strip()
                    if size_val is None and cl.isdigit() and int(cl) > 0:
                        size_val = int(cl)
            finally:
                r.close()
        except Exception:
            pass

        if not fname:
            fname = fallback_name
        if fname in ("webdav", "shared_file") or "." not in posixpath.basename(fname):
            ext = mimetypes.guess_extension(ctype) if ctype and ctype != "application/octet-stream" else None
            if ext == ".jpe":
                ext = ".jpg"
            if ext and not fname.lower().endswith(ext.lower()):
                fname = f"{fname}{ext}"
        return fname, size_val

    def _propfind_crawl(
        self,
        session: requests.Session,
        webdav_root: str,
        auth_header: dict,
        package_name: str,
        rel_subpath: str = "",
        depth_left: int = 3,
        original_share_url: str = "",
        fallback_pkg_name: str = "",
    ) -> list[PluginResolvedLink]:
        target_url = webdav_root.rstrip("/") + ("/" + quote(rel_subpath.lstrip("/"), safe="/") if rel_subpath else "/")
        headers = {
            **auth_header,
            "Depth": "1",
            "X-Requested-With": "XMLHttpRequest",
        }
        resp = session.request("PROPFIND", target_url, headers=headers, timeout=18)
        if resp.status_code in (401, 403):
            raise InteractionRequiredError(
                "password",
                "Password required (or incorrect) for this Nextcloud share.",
            )
        if resp.status_code not in (200, 207):
            return []

        root = ET.fromstring(resp.text)
        ns = {"d": "DAV:"}
        results: list[PluginResolvedLink] = []
        responses = root.findall("d:response", ns)

        for idx, r_el in enumerate(responses):
            href_el = r_el.find("d:href", ns)
            prop_el = r_el.find(".//d:prop", ns)
            if href_el is None or prop_el is None:
                continue
            href = unquote(href_el.text or "")
            is_collection = prop_el.find("d:resourcetype/d:collection", ns) is not None
            cl_el = prop_el.find("d:getcontentlength", ns)
            disp_el = prop_el.find("d:displayname", ns)
            ct_el = prop_el.find("d:getcontenttype", ns)
            size_val = int(cl_el.text) if (cl_el is not None and (cl_el.text or "").isdigit()) else None
            ct_hint = (ct_el.text or "").strip() if ct_el is not None else ""

            # First entry in PROPFIND Depth:1 is the queried resource itself
            if idx == 0:
                if not is_collection:
                    raw_disp = (disp_el.text.strip() if (disp_el is not None and disp_el.text) else "")
                    href_name = filename_from_url(href, "shared_file")
                    if raw_disp:
                        fname = raw_disp
                    elif href_name not in ("webdav", "shared_file", ""):
                        fname = href_name
                    else:
                        fname, size_val = self._resolve_single_file_meta(
                            session,
                            target_url=target_url.rstrip("/"),
                            auth_header=auth_header,
                            fallback_name=fallback_pkg_name or "shared_file",
                            fallback_size=size_val,
                            content_type_hint=ct_hint,
                        )
                    # Keep original share URL as item.url so distinct single-file shares on the same
                    # Nextcloud server (/s/tokenA vs /s/tokenB) never collide at /public.php/webdav!
                    item_url = original_share_url or target_url.rstrip("/")
                    results.append(
                        PluginResolvedLink(
                            url=item_url,
                            resolved_url=target_url.rstrip("/"),
                            filename=fname,
                            file_size_bytes=size_val,
                            availability="online",
                            package_name=package_name or guess_package_name(fname, fallback_pkg_name or "Nextcloud Share"),
                            plugin_id=self.plugin_id,
                            plugin_name=self.name,
                            extra_headers=auth_header,
                            status_note="Nextcloud WebDAV Verified",
                        )
                    )
                    return results
                if not package_name and disp_el is not None and disp_el.text and disp_el.text.strip():
                    package_name = disp_el.text.strip()
                continue

            child_name = posixpath.basename(href.rstrip("/"))
            if is_collection:
                if depth_left > 1 and child_name:
                    next_rel = f"{rel_subpath}/{child_name}".strip("/")
                    results.extend(
                        self._propfind_crawl(
                            session,
                            webdav_root,
                            auth_header,
                            package_name=package_name or fallback_pkg_name or child_name,
                            rel_subpath=next_rel,
                            depth_left=depth_left - 1,
                            fallback_pkg_name=fallback_pkg_name,
                        )
                    )
            else:
                if not child_name:
                    continue
                child_rel = f"{rel_subpath}/{child_name}".strip("/")
                file_url = webdav_root.rstrip("/") + "/" + quote(child_rel, safe="/")
                results.append(
                    PluginResolvedLink(
                        url=file_url,
                        resolved_url=file_url,
                        filename=child_name,
                        file_size_bytes=size_val,
                        availability="online",
                        package_name=package_name or fallback_pkg_name or "Nextcloud Shared Folder",
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        extra_headers=auth_header,
                        status_note="Nextcloud Folder Item",
                    )
                )
        return results

    def probe(self, url: str, session: requests.Session, context: dict) -> list[PluginResolvedLink]:
        parsed = urlparse(url)
        share_pw = context.get("link_password", "") or ""
        max_depth = int(context.get("plugin_config", {}).get("max_folder_depth", 3))
        pkg_override = context.get("package_name", "")

        m = SHARE_PATH_RE.match(parsed.path or "")
        if m:
            token = m.group("token")
            prefix = m.group("prefix").rstrip("/")
            base_origin = f"{parsed.scheme}://{parsed.netloc}{prefix}"
            webdav_root = f"{base_origin}/public.php/webdav"
            auth_header = self._build_basic_auth_header(token, share_pw)

            try:
                crawled = self._propfind_crawl(
                    session,
                    webdav_root=webdav_root,
                    auth_header=auth_header,
                    package_name=pkg_override,
                    depth_left=max_depth,
                    original_share_url=url,
                    fallback_pkg_name=f"Nextcloud_{token[:8]}",
                )
                if crawled:
                    return crawled
            except InteractionRequiredError as exc:
                note = (
                    "🔒 Incorrect share password — click Modify or enter the right password"
                    if share_pw
                    else "🔒 Password required to unlock this Nextcloud share"
                )
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url="",
                        filename=f"nextcloud_share_{token[:10]}",
                        file_size_bytes=None,
                        availability="password_required",
                        package_name=pkg_override or f"Nextcloud_{token[:8]}",
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        status_note=note or exc.message,
                    )
                ]
            except Exception:
                pass

            # Fallback to direct /s/<token>/download endpoint (inspecting redirects & HTML login pages!)
            dl_url = url.rstrip("/")
            if not dl_url.endswith("/download"):
                dl_url = f"{base_origin}/index.php/s/{token}/download" if "/index.php/" in (parsed.path or "") else f"{base_origin}/s/{token}/download"
            try:
                resp = session.get(dl_url, stream=True, allow_redirects=True, timeout=15)
                try:
                    status_code = resp.status_code
                    final_u = resp.url or dl_url
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    cd_name = parse_content_disposition_filename(resp.headers.get("Content-Disposition"))

                    if status_code in (401, 403) or "/authenticate" in final_u.lower():
                        return [
                            PluginResolvedLink(
                                url=url,
                                resolved_url="",
                                filename=f"nextcloud_share_{token[:10]}",
                                availability="password_required",
                                package_name=pkg_override or f"Nextcloud_{token[:8]}",
                                plugin_id=self.plugin_id,
                                plugin_name=self.name,
                                status_note="🔒 Password required to unlock this Nextcloud share",
                            )
                        ]

                    if "text/html" in ctype and not cd_name:
                        sample = b""
                        for chunk in resp.iter_content(chunk_size=8192):
                            sample += chunk
                            if len(sample) >= 16384:
                                break
                        kind, msg = detect_html_challenge_kind(sample.decode("utf-8", errors="ignore"), final_u)
                        if kind in ("password", "captcha"):
                            return [
                                PluginResolvedLink(
                                    url=url,
                                    resolved_url="",
                                    filename=f"nextcloud_share_{token[:10]}",
                                    availability=f"{kind}_required",
                                    package_name=pkg_override or f"Nextcloud_{token[:8]}",
                                    plugin_id=self.plugin_id,
                                    plugin_name=self.name,
                                    status_note=f"🔒 {msg}" if kind == "password" else f"🛡️ {msg}",
                                )
                            ]

                    fname = cd_name or f"nextcloud_{token[:10]}.zip"
                    cl = resp.headers.get("Content-Length", "")
                    size_b = int(cl) if cl.isdigit() and int(cl) > 1 else None
                    ok = 200 <= status_code < 400 and "text/html" not in ctype
                    return [
                        PluginResolvedLink(
                            url=url,
                            resolved_url=dl_url,
                            filename=fname,
                            file_size_bytes=size_b,
                            availability="online" if ok else ("offline" if status_code == 404 else "unverified"),
                            package_name=pkg_override or guess_package_name(fname, f"Nextcloud_{token[:8]}"),
                            plugin_id=self.plugin_id,
                            plugin_name=self.name,
                            status_note="Nextcloud Direct Share" if ok else f"HTTP {status_code}",
                        )
                    ]
                finally:
                    resp.close()
            except Exception as exc:
                return [
                    PluginResolvedLink(
                        url=url,
                        resolved_url=dl_url,
                        filename=f"nextcloud_{token[:10]}",
                        availability="unverified",
                        package_name=pkg_override or f"Nextcloud_{token[:8]}",
                        plugin_id=self.plugin_id,
                        plugin_name=self.name,
                        status_note=f"Deferred ({type(exc).__name__})",
                    )
                ]

        # Direct WebDAV URL
        creds = context.get("credentials", {}).get("nextcloud", {})
        dav_user = creds.get("username", "")
        dav_secret = share_pw or creds.get("secret", "")
        auth_header = self._build_basic_auth_header(dav_user, dav_secret) if (dav_user or dav_secret) else {}
        fname = filename_from_url(url, "webdav_item")
        return [
            PluginResolvedLink(
                url=url,
                resolved_url=url,
                filename=fname,
                availability="online",
                package_name=pkg_override or guess_package_name(fname, "WebDAV"),
                plugin_id=self.plugin_id,
                plugin_name=self.name,
                extra_headers=auth_header,
                status_note="WebDAV Endpoint",
            )
        ]

    def resolve_stream(self, url: str, session: requests.Session, context: dict) -> tuple[str, dict, str | None]:
        parsed = urlparse(url)
        m = SHARE_PATH_RE.match(parsed.path or "")
        share_pw = context.get("link_password", "") or ""
        if m:
            token = m.group("token")
            prefix = m.group("prefix").rstrip("/")
            base_origin = f"{parsed.scheme}://{parsed.netloc}{prefix}"
            webdav_root = f"{base_origin}/public.php/webdav"
            auth_header = self._build_basic_auth_header(token, share_pw)

            # Verify access & detect password protection via WebDAV PROPFIND Depth:0 before streaming
            try:
                check = session.request(
                    "PROPFIND",
                    webdav_root + "/",
                    headers={**auth_header, "Depth": "0", "X-Requested-With": "XMLHttpRequest"},
                    timeout=15,
                )
                if check.status_code in (401, 403):
                    msg = (
                        "Incorrect Nextcloud share password. Please enter the valid password."
                        if share_pw
                        else "This Nextcloud share is password-protected. Please enter the password."
                    )
                    raise InteractionRequiredError("password", msg)
                if check.status_code in (200, 207):
                    root = ET.fromstring(check.text)
                    ns = {"d": "DAV:"}
                    prop_el = root.find(".//d:prop", ns)
                    is_collection = prop_el is not None and prop_el.find("d:resourcetype/d:collection", ns) is not None
                    disp_el = prop_el.find("d:displayname", ns) if prop_el is not None else None
                    real_name = (disp_el.text.strip() if (disp_el is not None and disp_el.text) else "")
                    if not is_collection:
                        if not real_name:
                            ct_el = prop_el.find("d:getcontenttype", ns) if prop_el is not None else None
                            ct_hint = (ct_el.text or "").strip() if ct_el is not None else ""
                            real_name, _ = self._resolve_single_file_meta(
                                session,
                                target_url=webdav_root,
                                auth_header=auth_header,
                                fallback_name=f"Nextcloud_{token[:8]}",
                                content_type_hint=ct_hint,
                            )
                        return webdav_root, auth_header, (real_name or None)
                    # Shared folder without prior expansion -> if no password, public /download returns ZIP;
                    # if password-protected folder, crawl single/first or zip
                    if not share_pw:
                        dl_zip = f"{base_origin}/index.php/s/{token}/download" if "/index.php/" in (parsed.path or "") else f"{base_origin}/s/{token}/download"
                        return dl_zip, {}, (f"{real_name}.zip" if real_name else f"Nextcloud_{token[:8]}.zip")
                    crawled = self._propfind_crawl(session, webdav_root, auth_header, real_name or f"Nextcloud_{token[:8]}", depth_left=2)
                    if crawled:
                        first = crawled[0]
                        return first.resolved_url or first.url, auth_header, first.filename
            except InteractionRequiredError:
                raise
            except Exception:
                pass

            if share_pw:
                return webdav_root, auth_header, None
            if not url.rstrip("/").endswith("/download"):
                dl_url = f"{base_origin}/index.php/s/{token}/download" if "/index.php/" in (parsed.path or "") else f"{base_origin}/s/{token}/download"
                return dl_url, {}, None
        return url, {}, None

