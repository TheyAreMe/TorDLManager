"""
TorLoader - LinkGrabber Staging, Concurrent Tor LinkCrawler,
Duplicate Detection, Filter/Packagizer Application & Package Management Service
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import logging
import queue
import threading
import time

from flask import current_app, has_app_context

logger = logging.getLogger("torloader.linkgrabber")

from app.extensions import db
from app.models.linkgrabber_item import LinkGrabberItem
from app.models.package import DownloadItem, DownloadPackage
from app.models.user import User
from app.plugins.base import (
    PluginResolvedLink,
    detect_html_challenge_kind,
    filename_from_url,
    parse_content_disposition_filename,
)
from app.plugins.container_links import extract_urls_from_text
from app.plugins.generic_page_scraper import read_bounded_html, unwrap_redirector_url
from app.services.link_rules_service import (
    classify_file_category,
    clean_package_name,
    evaluate_rules_for_item,
    extract_archive_group,
    normalize_hoster_domain,
    seed_default_rules_for_user,
)
from app.services.plugin_manager import plugin_manager
from app.services.storage_service import check_quota_available, sanitize_filename, sanitize_subfolder
from app.services.tor_service import TorKillSwitchError, is_tor_transport_error, tor_service

MAX_CRAWLER_WORKERS = 6
SYNC_WAIT_TIMEOUT_SEC = 0.5


def context_allows_auto_html_crawl(extra_ctx: dict) -> bool:
    val = extra_ctx.get("auto_crawl_html")
    if val is None:
        return True
    return bool(val)


class LinkGrabberService:
    def __init__(self) -> None:
        self._crawl_lock = threading.RLock()
        self._crawl_states: dict[int, dict] = {}
        self._crawl_cancels: dict[int, threading.Event] = {}

    def _ensure_user_rules_seeded(self, user_id: int) -> None:
        try:
            seed_default_rules_for_user(user_id)
        except Exception:
            pass

    def get_crawl_status(self, user_id: int) -> dict:
        with self._crawl_lock:
            st = self._crawl_states.get(user_id)
            if not st:
                return {
                    "active": False,
                    "job_id": 0,
                    "total_urls": 0,
                    "processed_urls": 0,
                    "discovered_count": 0,
                    "auto_started": False,
                    "auto_started_count": 0,
                    "nothing_found": False,
                    "cancelled": False,
                    "message": "",
                }
            return dict(st)

    def stop_crawl(self, user_id: int) -> dict:
        with self._crawl_lock:
            ev = self._crawl_cancels.get(user_id)
            if ev:
                ev.set()
            st = self._crawl_states.get(user_id)
            if st and st.get("active"):
                st["cancelled"] = True
                st["message"] = "Stopping crawler..."
            return self.get_crawl_status(user_id)

    def _load_existing_download_signatures(self, user_id: int) -> tuple[set[str], set[str]]:
        """Returns (known_urls, known_filenames_lower) from Active Downloads & Completed Vault history."""
        rows = (
            db.session.query(DownloadItem.url, DownloadItem.filename)
            .filter(DownloadItem.user_id == user_id)
            .all()
        )
        known_urls = {r[0] for r in rows if r[0]}
        known_fnames = {(r[1] or "").strip().lower() for r in rows if r[1]}
        return known_urls, known_fnames

    def _persist_resolved_links(
        self,
        user: User,
        resolved_list: list[PluginResolvedLink],
        source_url: str,
        package_name_override: str,
        link_password: str,
        transport_via_tor: bool,
        existing_staged_urls: set[str],
        existing_dl_urls: set[str],
        existing_dl_fnames: set[str],
    ) -> tuple[list[LinkGrabberItem], int]:
        """Applies LinknameCleaner, Filter/Packagizer rules, and duplicate flags, then adds rows to session."""
        added: list[LinkGrabberItem] = []
        filtered_dropped = 0
        self._ensure_user_rules_seeded(user.id)

        for rlink in resolved_list:
            if rlink.url in existing_staged_urls:
                continue
            clean_fname = sanitize_filename(rlink.filename)
            archive_grp = extract_archive_group(clean_fname)
            file_cat = classify_file_category(clean_fname)
            hoster_dom = normalize_hoster_domain(rlink.url)

            # Package grouping priority: explicit user override -> multi-part archive group -> plugin package -> cleaned filename
            if package_name_override:
                base_pkg = package_name_override[:200]
            elif archive_grp:
                base_pkg = clean_package_name(clean_fname, fallback=archive_grp)
            elif rlink.package_name and rlink.package_name.strip() not in ("", "Default Package", "Downloads"):
                base_pkg = rlink.package_name.strip()[:200]
            else:
                base_pkg = clean_package_name(clean_fname, fallback=hoster_dom or "Downloads")
            base_sub = sanitize_subfolder(base_pkg)

            rule_res = evaluate_rules_for_item(
                user_id=user.id,
                filename=clean_fname,
                hoster_domain=hoster_dom,
                file_category=file_cat,
                file_size_bytes=rlink.file_size_bytes,
                package_name=base_pkg,
                target_subfolder=base_sub,
            )
            if rule_res["drop"]:
                filtered_dropped += 1
                continue

            is_dupe_dl = (rlink.url in existing_dl_urls) or (
                clean_fname.lower() in existing_dl_fnames and clean_fname.lower() not in ("download.bin", "pending_file", "page.html")
            )
            existing_staged_urls.add(rlink.url)

            note = (rlink.status_note or "").strip()
            if rule_res["matched_rule"] and not rule_res["selected"]:
                note = f"{note} • Unchecked by rule: {rule_res['matched_rule']}".strip(" •")

            lg = LinkGrabberItem(
                user_id=user.id,
                package_name=rule_res["package_name"][:200],
                target_subfolder=rule_res["target_subfolder"][:200],
                url=rlink.url,
                resolved_url=rlink.resolved_url or "",
                source_url=source_url or "",
                hoster_domain=hoster_dom,
                filename=clean_fname,
                file_category=file_cat,
                archive_group=archive_grp,
                file_size_bytes=rlink.file_size_bytes,
                availability=rlink.availability,
                plugin_id=rlink.plugin_id,
                plugin_name=rlink.plugin_name,
                checksum_expected=rlink.checksum_expected or "",
                extra_headers_json=json.dumps(rlink.extra_headers or {}),
                transport_via_tor=bool(transport_via_tor),
                status_note=note[:250],
                is_duplicate_in_downloads=is_dupe_dl,
                priority=rule_res["priority"],
                selected=bool(rule_res["selected"]),
            )
            if link_password:
                lg.set_password(link_password)
            db.session.add(lg)
            added.append(lg)

        return added, filtered_dropped

    def stage_pre_resolved_links(
        self,
        user: User,
        links: list[PluginResolvedLink],
        source_url: str = "",
        package_name: str = "",
        link_password: str = "",
        via_tor: bool = True,
    ) -> dict:
        """Stages already-parsed links (from .metalink, .rss, or Click'n'Load 2) with full rules & duplicate detection."""
        existing_staged = {
            r[0] for r in db.session.query(LinkGrabberItem.url).filter_by(user_id=user.id).all()
        }
        existing_dl_urls, existing_dl_fnames = self._load_existing_download_signatures(user.id)
        added, filtered_dropped = self._persist_resolved_links(
            user=user,
            resolved_list=links,
            source_url=source_url,
            package_name_override=package_name.strip(),
            link_password=link_password,
            transport_via_tor=via_tor,
            existing_staged_urls=existing_staged,
            existing_dl_urls=existing_dl_urls,
            existing_dl_fnames=existing_dl_fnames,
        )
        db.session.commit()
        skipped = max(0, len(links) - len(added) - filtered_dropped)
        nothing_found = (not added) and (skipped == 0) and (filtered_dropped == 0)
        return {
            "ok": True,
            "added": [i.to_dict() for i in added],
            "added_count": len(added),
            "filtered_count": filtered_dropped,
            "skipped_duplicates": skipped,
            "nothing_found": nothing_found,
            "message": (
                "Nothing downloadable found in container."
                if nothing_found
                else f"Staged {len(added)} link(s) in LinkGrabber."
            ),
        }

    def _probe_single_url_with_session(
        self,
        user_id: int,
        url: str,
        sess,
        extra_ctx: dict,
    ) -> list[PluginResolvedLink]:
        unwrapped = unwrap_redirector_url(url)
        if unwrapped and unwrapped.startswith(("http://", "https://")):
            url = unwrapped
        matched_plugin = plugin_manager.match_plugin_for_url(url, user_id=user_id, extra_ctx=extra_ctx)
        ctx = plugin_manager.build_context(user_id=user_id, plugin_id=matched_plugin.plugin_id, extra=extra_ctx)
        resolved_list = matched_plugin.probe(url, sess, ctx)

        # Auto-deep-scan HTML webpages: if a URL fell back to direct_http and the server
        # responded with an HTML page (not a binary file), crawl the page for all download
        # and hoster links automatically!
        if (
            matched_plugin.plugin_id == "direct_http"
            and len(resolved_list) == 1
            and context_allows_auto_html_crawl(extra_ctx)
            and (
                "text/html" in (resolved_list[0].status_note or "").lower()
                or "application/xhtml" in (resolved_list[0].status_note or "").lower()
            )
        ):
            scraper = plugin_manager.get_plugin("generic_page_scraper")
            if hasattr(scraper, "extract_from_html"):
                try:
                    page_resp = sess.get(
                        resolved_list[0].resolved_url or url,
                        stream=True,
                        allow_redirects=True,
                        timeout=20,
                    )
                    try:
                        p_ctype = (page_resp.headers.get("Content-Type") or "").lower()
                        p_cd = parse_content_disposition_filename(page_resp.headers.get("Content-Disposition"))
                        final_u = page_resp.url or resolved_list[0].resolved_url or url
                        if 200 <= page_resp.status_code < 400:
                            if p_cd or ("text/html" not in p_ctype and "application/xhtml" not in p_ctype):
                                # Server returned text/html on HEAD, but GET returned the real binary file!
                                resolved_list[0].resolved_url = final_u
                                resolved_list[0].filename = p_cd or filename_from_url(final_u, resolved_list[0].filename)
                                p_cl = page_resp.headers.get("Content-Length", "")
                                if p_cl.isdigit():
                                    resolved_list[0].file_size_bytes = int(p_cl)
                                resolved_list[0].status_note = f"HTTP {page_resp.status_code} • {p_ctype.split(';')[0].strip()}"
                            else:
                                html_body = read_bounded_html(page_resp)
                                scraper_ctx = plugin_manager.build_context(
                                    user_id=user_id,
                                    plugin_id="generic_page_scraper",
                                    extra=extra_ctx,
                                )
                                crawled_links = scraper.extract_from_html(
                                    html_body,
                                    final_u,
                                    session=sess,
                                    context=scraper_ctx,
                                )
                                if crawled_links:
                                    resolved_list = crawled_links
                                else:
                                    ch_kind, ch_msg = detect_html_challenge_kind(html_body, final_u)
                                    if ch_kind in ("password", "captcha"):
                                        resolved_list[0].availability = f"{ch_kind}_required"
                                        resolved_list[0].plugin_id = "generic_page_scraper"
                                        resolved_list[0].plugin_name = "Protected Webpage"
                                        resolved_list[0].status_note = f"🔒 {ch_msg}" if ch_kind == "password" else f"🛡️ {ch_msg}"
                                    else:
                                        resolved_list = []
                    finally:
                        page_resp.close()
                except Exception:
                    pass
        return resolved_list

    def _stage_links_sync(
        self,
        user: User,
        new_urls: list[str],
        skipped_duplicates: int,
        package_name: str,
        link_password: str,
        extra_ctx: dict,
        probe_online: bool,
        cancel_event: threading.Event | None = None,
        job_id: int = 0,
    ) -> dict:
        added_items: list[LinkGrabberItem] = []
        filtered_total = 0
        extracted_dupes = 0
        probe_errors: list[str] = []
        killswitch_blocked = False
        killswitch_msg = ""
        uid = int(user.id)
        pkg_override = package_name.strip()

        existing_staged_urls = {
            r[0] for r in db.session.query(LinkGrabberItem.url).filter_by(user_id=uid).all()
        }
        existing_dl_urls, existing_dl_fnames = self._load_existing_download_signatures(uid)

        sess = None
        transport = {"via_tor": True, "transport_label": "Traffic is routed through Tor"}
        browser_cookies_snapshot: list[tuple[str, str, str, str]] = []
        if probe_online:
            try:
                sess, transport = tor_service.build_http_session(isolation_key=f"lg_u{uid}")
                tor_service.record_subsystem_event(
                    "linkgrabber",
                    ok=True,
                    via_tor=bool(transport.get("via_tor", True)),
                    exit_ip=str(transport.get("exit_ip") or ""),
                    isolation_key=f"lg_u{uid}",
                    detail="Link probing routed via Tor SOCKS5h." if transport.get("via_tor", True) else "Clearnet Override active.",
                    mode=("isolated" if transport.get("via_tor", True) else "clearnet_override"),
                )
                try:
                    from app.services.tor_browser_service import tor_browser_service

                    b_sess = tor_browser_service.get_existing_session(uid)
                    if b_sess and b_sess.cookies:
                        for c in list(b_sess.cookies):
                            browser_cookies_snapshot.append(
                                (c.name, c.value, c.domain or "", c.path or "/")
                            )
                            sess.cookies.set(c.name, c.value, domain=c.domain or "", path=c.path or "/")
                except Exception:
                    pass
            except TorKillSwitchError as exc:
                killswitch_blocked = True
                killswitch_msg = str(exc)
                tor_service.record_subsystem_event(
                    "linkgrabber",
                    ok=False,
                    via_tor=False,
                    isolation_key=f"lg_u{uid}",
                    error=killswitch_msg,
                )

        try:
            if not probe_online or killswitch_blocked:
                for url in new_urls:
                    matched_plugin = plugin_manager.match_plugin_for_url(url, user_id=user.id, extra_ctx=extra_ctx)
                    fname = sanitize_filename(filename_from_url(url))
                    rlink = PluginResolvedLink(
                        url=url,
                        resolved_url="",
                        filename=fname,
                        file_size_bytes=None,
                        availability="blocked_killswitch" if killswitch_blocked else "unverified",
                        package_name=package_name.strip() or clean_package_name(fname),
                        plugin_id=matched_plugin.plugin_id,
                        plugin_name=matched_plugin.name,
                        status_note=(
                            "Tor Kill-Switch active: probe deferred until Tor is GREEN"
                            if killswitch_blocked
                            else "Queued without pre-probe"
                        ),
                    )
                    batch_added, batch_dropped = self._persist_resolved_links(
                        user=user,
                        resolved_list=[rlink],
                        source_url=url,
                        package_name_override=package_name.strip(),
                        link_password=link_password,
                        transport_via_tor=True,
                        existing_staged_urls=existing_staged_urls,
                        existing_dl_urls=existing_dl_urls,
                        existing_dl_fnames=existing_dl_fnames,
                    )
                    added_items.extend(batch_added)
                    filtered_total += batch_dropped
            elif not (has_app_context() and current_app.config.get("TESTING")):
                # Concurrent Tor probing + live item-by-item SQLite commit via a single-writer stream queue!
                # Capture plain primitives (`uid`, `via_tor`, `pkg_override`, `browser_cookies_snapshot`)
                # so worker threads NEVER touch SQLAlchemy ORM objects belonging to the coordinator session!
                app_obj = current_app._get_current_object() if has_app_context() else None
                via_tor_flag = bool(transport["via_tor"])
                proxy_url_snapshot = transport.get("proxy_url")
                stream_q: queue.Queue = queue.Queue()
                processed_count = [0]
                done_sentinel = object()

                def _drain_stream_queue(block_timeout: float = 0.0) -> None:
                    nonlocal filtered_total, extracted_dupes
                    while True:
                        try:
                            if block_timeout > 0:
                                ev = stream_q.get(timeout=block_timeout)
                                block_timeout = 0.0
                            else:
                                ev = stream_q.get_nowait()
                        except queue.Empty:
                            break
                        if ev is done_sentinel:
                            continue
                        kind, src_u, payload = ev
                        if kind == "link":
                            if cancel_event and cancel_event.is_set():
                                continue
                            b_added, b_dropped = self._persist_resolved_links(
                                user=user,
                                resolved_list=[payload],
                                source_url=src_u,
                                package_name_override=pkg_override,
                                link_password=link_password,
                                transport_via_tor=via_tor_flag,
                                existing_staged_urls=existing_staged_urls,
                                existing_dl_urls=existing_dl_urls,
                                existing_dl_fnames=existing_dl_fnames,
                            )
                            added_items.extend(b_added)
                            filtered_total += b_dropped
                            if not b_added and not b_dropped:
                                extracted_dupes += 1
                            if b_added:
                                db.session.commit()
                                if job_id:
                                    with self._crawl_lock:
                                        st = self._crawl_states.get(uid)
                                        if st and st.get("job_id") == job_id:
                                            st["discovered_count"] = len(added_items)
                                            st["message"] = (
                                                f"Found {len(added_items)} link(s) — evaluating "
                                                f"{processed_count[0]}/{len(new_urls)} URL(s) over Tor..."
                                            )
                        elif kind == "error":
                            if payload and payload not in probe_errors:
                                probe_errors.append(str(payload))
                        elif kind == "url_done":
                            processed_count[0] += 1
                            if job_id:
                                with self._crawl_lock:
                                    st = self._crawl_states.get(uid)
                                    if st and st.get("job_id") == job_id:
                                        st["processed_urls"] = processed_count[0]
                                        st["discovered_count"] = len(added_items)
                                        st["message"] = (
                                            f"Found {len(added_items)} link(s) — evaluated "
                                            f"{processed_count[0]}/{len(new_urls)} URL(s) over Tor..."
                                        )

                def _probe_worker(target_u: str) -> None:
                    if cancel_event and cancel_event.is_set():
                        stream_q.put(("url_done", target_u, None))
                        return
                    emitted_in_worker: set[str] = set()

                    def _on_single_found(rlink: PluginResolvedLink) -> None:
                        if rlink.url in emitted_in_worker:
                            return
                        emitted_in_worker.add(rlink.url)
                        stream_q.put(("link", target_u, rlink))

                    worker_errors: list[str] = []
                    worker_ctx = {
                        **extra_ctx,
                        "cancel_event": cancel_event,
                        "on_link_found": _on_single_found,
                        "probe_errors": worker_errors,
                    }

                    def _exec_probe() -> None:
                        w_sess = None
                        try:
                            # Fast reuse of validated Tor transport (falls back to build_http_session if needed)
                            if proxy_url_snapshot or not via_tor_flag:
                                import requests as _req
                                w_sess = _req.Session()
                                if sess is not None:
                                    w_sess.headers.update(dict(sess.headers or {}))
                                if proxy_url_snapshot:
                                    w_sess.proxies = {
                                        "http": proxy_url_snapshot,
                                        "https": proxy_url_snapshot,
                                    }
                            else:
                                w_sess, _ = tor_service.build_http_session(isolation_key=f"lg_u{uid}")
                            for cname, cval, cdom, cpath in browser_cookies_snapshot:
                                w_sess.cookies.set(cname, cval, domain=cdom, path=cpath)
                            res_list = self._probe_single_url_with_session(uid, target_u, w_sess, worker_ctx)
                            for rl in res_list:
                                if rl.url not in emitted_in_worker:
                                    emitted_in_worker.add(rl.url)
                                    stream_q.put(("link", target_u, rl))
                            for err_msg in worker_errors:
                                stream_q.put(("error", target_u, err_msg))
                        except Exception as exc:
                            logger.warning("LinkGrabber probe worker error for %s: %s", target_u, exc)
                            stream_q.put(("error", target_u, f"Probe error over Tor ({type(exc).__name__}): {exc}"))
                        finally:
                            if w_sess is not None:
                                w_sess.close()

                    try:
                        if app_obj is not None:
                            with app_obj.app_context():
                                try:
                                    _exec_probe()
                                finally:
                                    db.session.remove()
                        else:
                            _exec_probe()
                    finally:
                        stream_q.put(("url_done", target_u, None))

                worker_count = min(MAX_CRAWLER_WORKERS, len(new_urls))
                with ThreadPoolExecutor(max_workers=worker_count) as pool:
                    futures = [pool.submit(_probe_worker, u) for u in new_urls]
                    while True:
                        _drain_stream_queue(block_timeout=0.05)
                        if cancel_event and cancel_event.is_set():
                            for f in futures:
                                f.cancel()
                            break
                        if all(f.done() for f in futures) and stream_q.empty():
                            break
                    _drain_stream_queue(block_timeout=0.0)
            else:
                # Deterministic sequential path for TESTING mode (still streams each item immediately via on_link_found)
                for idx, url in enumerate(new_urls, start=1):
                    if cancel_event and cancel_event.is_set():
                        break
                    emitted_seq: set[str] = set()

                    def _on_seq_found(rlink: PluginResolvedLink, _src: str = url, _seen: set[str] = emitted_seq) -> None:
                        nonlocal filtered_total, extracted_dupes
                        if rlink.url in _seen:
                            return
                        _seen.add(rlink.url)
                        b_added, b_dropped = self._persist_resolved_links(
                            user=user,
                            resolved_list=[rlink],
                            source_url=_src,
                            package_name_override=package_name.strip(),
                            link_password=link_password,
                            transport_via_tor=bool(transport["via_tor"]),
                            existing_staged_urls=existing_staged_urls,
                            existing_dl_urls=existing_dl_urls,
                            existing_dl_fnames=existing_dl_fnames,
                        )
                        added_items.extend(b_added)
                        filtered_total += b_dropped
                        if not b_added and not b_dropped:
                            extracted_dupes += 1
                        if b_added:
                            db.session.commit()

                    seq_ctx = {
                        **extra_ctx,
                        "cancel_event": cancel_event,
                        "on_link_found": _on_seq_found,
                        "probe_errors": probe_errors,
                    }
                    try:
                        resolved_list = self._probe_single_url_with_session(user.id, url, sess, seq_ctx)
                    except Exception as exc:
                        logger.warning("LinkGrabber sequential probe error for %s: %s", url, exc)
                        probe_errors.append(f"Probe error over Tor ({type(exc).__name__}): {exc}")
                        resolved_list = []
                    for rl in resolved_list:
                        _on_seq_found(rl)
                    if job_id:
                        with self._crawl_lock:
                            st = self._crawl_states.get(user.id)
                            if st and st.get("job_id") == job_id:
                                st["processed_urls"] = idx
                                st["discovered_count"] = len(added_items)
        finally:
            if sess is not None:
                sess.close()

        db.session.commit()
        total_skipped_dupes = skipped_duplicates + extracted_dupes
        was_cancelled = bool(cancel_event and cancel_event.is_set())
        nothing_found = (
            (not was_cancelled)
            and (not added_items)
            and (not killswitch_blocked)
            and (total_skipped_dupes == 0)
            and (filtered_total == 0)
        )
        if was_cancelled:
            msg = (
                f"LinkGrabber crawl cancelled ({len(added_items)} link(s) staged before stopping)."
                if added_items
                else "LinkGrabber crawl cancelled."
            )
        elif killswitch_blocked:
            msg = killswitch_msg
        elif not added_items and probe_errors:
            msg = probe_errors[0]
        elif nothing_found:
            msg = "Nothing downloadable found under this link."
        elif not added_items and filtered_total > 0:
            msg = f"All {filtered_total} discovered link(s) were filtered out by your LinkFilter rules."
        elif not added_items and total_skipped_dupes > 0:
            msg = "All discovered links are already staged in LinkGrabber."
        else:
            extra_note = f" ({filtered_total} filtered)" if filtered_total else ""
            msg = f"Staged {len(added_items)} link(s) in LinkGrabber{extra_note}."

        return {
            "ok": True,
            "added": [item.to_dict() for item in added_items],
            "added_count": len(added_items),
            "filtered_count": filtered_total,
            "nothing_found": nothing_found,
            "cancelled": was_cancelled,
            "skipped_duplicates": total_skipped_dupes,
            "probe_errors": probe_errors,
            "killswitch_blocked": killswitch_blocked,
            "message": msg,
        }

    @staticmethod
    def _filter_auto_start_ids(added_dicts: list[dict]) -> list[int]:
        """Selects newly staged downloadable items eligible for clipboard auto-start."""
        out: list[int] = []
        for item in added_dicts or []:
            item_id = item.get("id")
            if not item_id:
                continue
            avail = str(item.get("availability") or "").lower()
            if avail == "offline":
                continue
            is_protected_page = avail == "captcha_required" and (
                item.get("plugin_id") == "generic_page_scraper"
                or item.get("plugin_name") in ("Protected Download", "Protected Webpage")
            )
            if is_protected_page:
                continue
            out.append(int(item_id))
        return out

    def _apply_auto_start(self, user: User, res: dict) -> dict:
        if not res.get("ok") or res.get("cancelled") or res.get("killswitch_blocked"):
            res.setdefault("auto_started", False)
            res.setdefault("auto_started_count", 0)
            return res
        auto_ids = self._filter_auto_start_ids(res.get("added") or [])
        if not auto_ids:
            res.setdefault("auto_started", False)
            res.setdefault("auto_started_count", 0)
            return res
        prom = self.promote_to_downloads(user=user, item_ids=auto_ids)
        if prom.get("ok"):
            res["auto_started"] = True
            res["auto_started_count"] = len(auto_ids)
            res["package_count"] = prom.get("package_count", 0)
            res["promoted_packages"] = prom.get("promoted_packages", [])
            res["message"] = f"Clipboard Monitor: Auto-started {len(auto_ids)} link(s) in Downloads!"
        else:
            res["auto_started"] = False
            res["auto_started_count"] = 0
            if prom.get("error"):
                res["message"] = f"{res.get('message', '')} (Auto-start skipped: {prom['error']})".strip()
        return res

    def stage_links(
        self,
        user: User,
        raw_text: str,
        package_name: str = "",
        link_password: str = "",
        deep_scan: bool = False,
        force_media_extract: bool = False,
        probe_online: bool = True,
        async_crawl: bool = False,
        auto_start: bool = False,
    ) -> dict:
        urls = extract_urls_from_text(raw_text)
        if not urls:
            return {"ok": False, "error": "No valid HTTP/HTTPS URLs found in input.", "added": []}

        existing_rows = LinkGrabberItem.query.filter_by(user_id=user.id).all()
        existing_by_url = {r.url: r for r in existing_rows}
        new_urls = [u for u in urls if u not in existing_by_url]
        already_staged_matching = [existing_by_url[u] for u in urls if u in existing_by_url]
        skipped_duplicates = len(urls) - len(new_urls)
        if not new_urls:
            if auto_start and already_staged_matching:
                return self._apply_auto_start(
                    user,
                    {
                        "ok": True,
                        "added": [i.to_dict() for i in already_staged_matching],
                        "added_count": 0,
                        "nothing_found": False,
                        "skipped_duplicates": skipped_duplicates,
                        "message": "Promoting already-staged link(s) to Downloads.",
                    },
                )
            return {
                "ok": True,
                "added": [],
                "added_count": 0,
                "nothing_found": False,
                "skipped_duplicates": skipped_duplicates,
                "message": "All pasted links are already staged in LinkGrabber.",
            }

        extra_ctx = {
            "package_name": package_name.strip(),
            "link_password": link_password,
            "deep_scan": deep_scan,
            "force_media_extract": force_media_extract,
        }

        is_testing = has_app_context() and bool(current_app.config.get("TESTING"))
        if not async_crawl or not probe_online or is_testing:
            res = self._stage_links_sync(
                user=user,
                new_urls=new_urls,
                skipped_duplicates=skipped_duplicates,
                package_name=package_name,
                link_password=link_password,
                extra_ctx=extra_ctx,
                probe_online=probe_online,
            )
            if auto_start:
                res = self._apply_auto_start(user, res)
            return res

        # Hybrid fast-path + background streaming crawler for production UI responsiveness
        app_obj = current_app._get_current_object()
        uid = user.id
        done_event = threading.Event()
        cancel_event = threading.Event()
        result_box: dict = {}

        with self._crawl_lock:
            prev_job = (self._crawl_states.get(uid) or {}).get("job_id", 0)
            job_id = prev_job + 1
            self._crawl_cancels[uid] = cancel_event
            self._crawl_states[uid] = {
                "active": True,
                "job_id": job_id,
                "total_urls": len(new_urls),
                "processed_urls": 0,
                "discovered_count": 0,
                "auto_started": False,
                "auto_started_count": 0,
                "nothing_found": False,
                "cancelled": False,
                "message": f"Crawling {len(new_urls)} URL(s) over Tor...",
            }

        def _bg_runner():
            try:
                with app_obj.app_context():
                    try:
                        u_obj = db.session.get(User, uid)
                        if not u_obj:
                            return
                        res = self._stage_links_sync(
                            user=u_obj,
                            new_urls=new_urls,
                            skipped_duplicates=skipped_duplicates,
                            package_name=package_name,
                            link_password=link_password,
                            extra_ctx=extra_ctx,
                            probe_online=True,
                            cancel_event=cancel_event,
                            job_id=job_id,
                        )
                        if auto_start and not cancel_event.is_set():
                            res = self._apply_auto_start(u_obj, res)
                        result_box["result"] = res
                        with self._crawl_lock:
                            st = self._crawl_states.get(uid)
                            if st and st.get("job_id") == job_id:
                                st["active"] = False
                                st["processed_urls"] = len(new_urls)
                                st["discovered_count"] = res.get("added_count", 0)
                                st["auto_started"] = bool(res.get("auto_started"))
                                st["auto_started_count"] = int(res.get("auto_started_count") or 0)
                                st["nothing_found"] = bool(res.get("nothing_found"))
                                st["cancelled"] = cancel_event.is_set()
                                st["message"] = res.get("message", "")
                    finally:
                        db.session.remove()
            except Exception as exc:
                result_box["result"] = {"ok": False, "error": str(exc), "added": [], "added_count": 0}
                with self._crawl_lock:
                    st = self._crawl_states.get(uid)
                    if st and st.get("job_id") == job_id:
                        st["active"] = False
                        st["message"] = f"Crawl error: {exc}"
            finally:
                done_event.set()

        t = threading.Thread(target=_bg_runner, name=f"LinkCrawler-u{uid}-j{job_id}", daemon=True)
        t.start()

        if done_event.wait(timeout=SYNC_WAIT_TIMEOUT_SEC) and "result" in result_box:
            return result_box["result"]

        return {
            "ok": True,
            "crawling": True,
            "added": [],
            "added_count": 0,
            "nothing_found": False,
            "skipped_duplicates": skipped_duplicates,
            "crawl_status": self.get_crawl_status(uid),
            "message": f"Crawling {len(new_urls)} URL(s) in background over Tor...",
        }

    def reprobe_user_items(self, user: User, item_ids: list[int] | None = None) -> dict:
        query = LinkGrabberItem.query.filter_by(user_id=user.id)
        if item_ids:
            query = query.filter(LinkGrabberItem.id.in_(item_ids))
        items = query.all()
        if not items:
            return {"ok": True, "updated_count": 0}

        try:
            sess, transport = tor_service.build_http_session(isolation_key=f"lg_reprobe_u{user.id}")
            tor_service.record_subsystem_event(
                "linkgrabber",
                ok=True,
                via_tor=bool(transport.get("via_tor", True)),
                exit_ip=str(transport.get("exit_ip") or ""),
                isolation_key=f"lg_reprobe_u{user.id}",
                detail="Re-probe routed via Tor SOCKS5h." if transport.get("via_tor", True) else "Clearnet Override active.",
                mode=("isolated" if transport.get("via_tor", True) else "clearnet_override"),
            )
        except Exception as exc:
            if is_tor_transport_error(exc):
                tor_service.record_subsystem_event(
                    "linkgrabber",
                    ok=False,
                    via_tor=False,
                    isolation_key=f"lg_reprobe_u{user.id}",
                    error=str(exc),
                )
            raise
        try:
            from app.services.tor_browser_service import tor_browser_service

            b_sess = tor_browser_service.get_existing_session(user.id)
            if b_sess and b_sess.cookies:
                for c in list(b_sess.cookies):
                    sess.cookies.set(c.name, c.value, domain=c.domain or "", path=c.path or "/")
        except Exception:
            pass

        updated = 0
        existing_urls = {
            r[0] for r in db.session.query(LinkGrabberItem.url).filter_by(user_id=user.id).all()
        }
        existing_dl_urls, existing_dl_fnames = self._load_existing_download_signatures(user.id)
        try:
            for item in items:
                is_crawl_placeholder = (
                    item.plugin_id == "generic_page_scraper"
                    or item.plugin_name in ("Protected Download", "Protected Webpage")
                )
                if is_crawl_placeholder:
                    probed = self._probe_single_url_with_session(
                        user.id,
                        item.url,
                        sess,
                        {"deep_scan": True, "package_name": "", "link_password": item.get_password()},
                    )
                    still_placeholder = (
                        len(probed) == 1
                        and probed[0].url == item.url
                        and probed[0].availability in ("captcha_required", "password_required")
                    )
                    if probed and not still_placeholder:
                        orig_url = item.url
                        orig_pw = item.get_password()
                        existing_urls.discard(orig_url)
                        db.session.delete(item)
                        db.session.flush()
                        added_rows, _ = self._persist_resolved_links(
                            user=user,
                            resolved_list=probed,
                            source_url=orig_url,
                            package_name_override="",
                            link_password=orig_pw,
                            transport_via_tor=bool(transport["via_tor"]),
                            existing_staged_urls=existing_urls,
                            existing_dl_urls=existing_dl_urls,
                            existing_dl_fnames=existing_dl_fnames,
                        )
                        updated += len(added_rows)
                        continue
                else:
                    plugin = plugin_manager.get_plugin(item.plugin_id)
                    existing_preset = ""
                    try:
                        existing_hdrs = json.loads(item.extra_headers_json or "{}")
                        if isinstance(existing_hdrs, dict):
                            existing_preset = str(existing_hdrs.get("X-TL-Media-Preset") or "").strip()
                    except Exception:
                        existing_preset = ""
                    ctx_extra = {"package_name": item.package_name, "link_password": item.get_password()}
                    if existing_preset:
                        ctx_extra["media_format_preset"] = existing_preset
                    ctx = plugin_manager.build_context(
                        user_id=user.id,
                        plugin_id=plugin.plugin_id,
                        extra=ctx_extra,
                    )
                    probed = plugin.probe(item.url, sess, ctx)

                if probed:
                    first = probed[0]
                    item.url = first.url
                    item.filename = sanitize_filename(first.filename)
                    item.file_category = classify_file_category(item.filename)
                    item.archive_group = extract_archive_group(item.filename)
                    item.hoster_domain = normalize_hoster_domain(first.url)
                    item.resolved_url = first.resolved_url or ""
                    item.file_size_bytes = first.file_size_bytes
                    item.availability = first.availability
                    item.plugin_id = first.plugin_id or item.plugin_id
                    item.plugin_name = first.plugin_name or item.plugin_name
                    item.extra_headers_json = json.dumps(first.extra_headers or {})
                    item.transport_via_tor = bool(transport["via_tor"])
                    item.status_note = (first.status_note or "")[:250]
                    item.is_duplicate_in_downloads = (first.url in existing_dl_urls) or (
                        item.filename.lower() in existing_dl_fnames
                    )
                    updated += 1
                    existing_urls.add(first.url)

                    # If unlocking a password-protected folder share (e.g. Nextcloud / GoFile) expanded multiple files:
                    for extra in probed[1:]:
                        if extra.url in existing_urls:
                            continue
                        existing_urls.add(extra.url)
                        clean_fn = sanitize_filename(extra.filename)
                        sibling = LinkGrabberItem(
                            user_id=user.id,
                            package_name=item.package_name,
                            target_subfolder=item.target_subfolder,
                            url=extra.url,
                            resolved_url=extra.resolved_url or "",
                            source_url=item.source_url or item.url,
                            hoster_domain=normalize_hoster_domain(extra.url),
                            filename=clean_fn,
                            file_category=classify_file_category(clean_fn),
                            archive_group=extract_archive_group(clean_fn),
                            file_size_bytes=extra.file_size_bytes,
                            availability=extra.availability,
                            plugin_id=extra.plugin_id,
                            plugin_name=extra.plugin_name,
                            link_password_enc=item.link_password_enc,
                            checksum_expected=extra.checksum_expected or "",
                            extra_headers_json=json.dumps(extra.extra_headers or {}),
                            transport_via_tor=bool(transport["via_tor"]),
                            status_note=(extra.status_note or "")[:250],
                            is_duplicate_in_downloads=(extra.url in existing_dl_urls) or (
                                clean_fn.lower() in existing_dl_fnames
                            ),
                            selected=item.selected,
                        )
                        db.session.add(sibling)
                        updated += 1
            db.session.commit()
        finally:
            sess.close()

        return {"ok": True, "updated_count": updated}

    def complete_extension_page_crawl(
        self,
        user: User,
        item: LinkGrabberItem,
        page_html: str = "",
        page_url: str = "",
        cookies_header: str = "",
        user_agent: str = "",
    ) -> dict:
        """
        Accepts human-verified webpage HTML and/or session cookies (e.g. Cloudflare clearance)
        captured inside the Tor-routed Companion Extension popup, extracts all download/hoster
        links from the unlocked page, and replaces the crawl-blocked placeholder row in LinkGrabber.
        """
        from urllib.parse import urlparse
        from app.services.tor_proxy_bridge import tor_popup_bridge

        target_url = (page_url or item.url or "").strip()
        target_host = (urlparse(target_url).hostname or "").lower()

        # Persist human-verified domain cookies into the user's Tor Browser session so follow-up
        # crawls on the same host reuse the clearance without re-prompting.
        parsed_cookies: list[tuple[str, str]] = []
        if cookies_header:
            for pair in cookies_header.split(";"):
                if "=" in pair:
                    ck, cv = pair.split("=", 1)
                    ck = ck.strip()
                    cv = cv.strip()
                    if ck:
                        parsed_cookies.append((ck, cv))
        if parsed_cookies and target_host:
            try:
                from app.services.tor_browser_service import tor_browser_service

                b_sess = tor_browser_service.get_existing_session(user.id)
                if b_sess is not None:
                    for ck, cv in parsed_cookies:
                        b_sess.cookies.set(ck, cv, domain=target_host, path="/")
            except Exception:
                pass

        sess = None
        via_tor = True
        try:
            iso_key = tor_popup_bridge.get_isolation_key()
            sess, transport = tor_service.build_http_session(isolation_key=iso_key)
            via_tor = bool(transport.get("via_tor", True))
            if user_agent:
                sess.headers["User-Agent"] = user_agent[:300]
            if parsed_cookies and target_host:
                for ck, cv in parsed_cookies:
                    sess.cookies.set(ck, cv, domain=target_host, path="/")
        except TorKillSwitchError:
            sess = None
            via_tor = True

        try:
            scraper = plugin_manager.get_plugin("generic_page_scraper")
            scraper_ctx = plugin_manager.build_context(
                user_id=user.id,
                plugin_id="generic_page_scraper",
                extra={"deep_scan": True, "link_password": item.get_password()},
            )

            extracted: list[PluginResolvedLink] = []
            if page_html and len(page_html.strip()) > 40:
                extracted = scraper.extract_from_html(
                    page_html[: 2 * 1024 * 1024],
                    target_url,
                    session=sess,
                    context=scraper_ctx,
                )
                if not extracted:
                    ch_kind, ch_msg = detect_html_challenge_kind(page_html, target_url)
                    if ch_kind == "captcha":
                        return {
                            "ok": False,
                            "error": f"Page still shows {ch_msg or 'a security check'} — please complete verification first.",
                        }
            elif sess is not None:
                extracted = self._probe_single_url_with_session(
                    user.id,
                    target_url,
                    sess,
                    {"deep_scan": True, "package_name": "", "link_password": item.get_password()},
                )
                if (
                    len(extracted) == 1
                    and extracted[0].url == target_url
                    and extracted[0].availability == "captcha_required"
                ):
                    return {
                        "ok": False,
                        "error": "Page still requested verification over Tor — please wait for the full page to load and retry.",
                    }

            if not extracted:
                return {
                    "ok": False,
                    "error": "No downloadable or hoster links were found on the verified page.",
                }

            existing_staged = {
                r[0]
                for r in db.session.query(LinkGrabberItem.url).filter_by(user_id=user.id).all()
                if r[0] != item.url
            }
            existing_dl_urls, existing_dl_fnames = self._load_existing_download_signatures(user.id)
            orig_pw = item.get_password()
            orig_url = item.url

            db.session.delete(item)
            db.session.flush()

            added, filtered_dropped = self._persist_resolved_links(
                user=user,
                resolved_list=extracted,
                source_url=orig_url,
                package_name_override="",
                link_password=orig_pw,
                transport_via_tor=via_tor,
                existing_staged_urls=existing_staged,
                existing_dl_urls=existing_dl_urls,
                existing_dl_fnames=existing_dl_fnames,
            )
            db.session.commit()

            return {
                "ok": True,
                "added_count": len(added),
                "filtered_count": filtered_dropped,
                "added": [a.to_dict() for a in added],
                "message": (
                    f"Extracted {len(added)} link(s) from verified page into LinkGrabber!"
                    if added
                    else "Verified page links were already staged in LinkGrabber."
                ),
            }
        finally:
            if sess is not None:
                sess.close()

    # =========================================================================
    # PACKAGE OPERATIONS (RENAME, MERGE, SPLIT BY HOSTER, DELETE)
    # =========================================================================
    def rename_package(self, user: User, old_name: str, new_name: str, new_subfolder: str = "") -> dict:
        old_n = (old_name or "").strip()
        new_n = (new_name or "").strip()[:200]
        if not old_n or not new_n:
            return {"ok": False, "error": "Both current and new package names are required."}
        items = LinkGrabberItem.query.filter_by(user_id=user.id, package_name=old_n).all()
        if not items:
            return {"ok": False, "error": f"Package '{old_n}' not found."}
        sub = sanitize_subfolder(new_subfolder.strip() or new_n)
        for it in items:
            it.package_name = new_n
            it.target_subfolder = sub
        db.session.commit()
        return {"ok": True, "updated_count": len(items), "package_name": new_n, "target_subfolder": sub}

    def merge_packages(self, user: User, item_ids: list[int], target_package_name: str) -> dict:
        clean_ids = [int(x) for x in (item_ids or []) if str(x).isdigit() or isinstance(x, int)]
        target_name = (target_package_name or "").strip()[:200]
        if not clean_ids or not target_name:
            return {"ok": False, "error": "Select items and enter a target package name to merge."}
        items = LinkGrabberItem.query.filter(
            LinkGrabberItem.user_id == user.id,
            LinkGrabberItem.id.in_(clean_ids),
        ).all()
        if not items:
            return {"ok": False, "error": "No matching staged items found to merge."}
        sub = sanitize_subfolder(target_name)
        for it in items:
            it.package_name = target_name
            it.target_subfolder = sub
        db.session.commit()
        return {"ok": True, "merged_count": len(items), "package_name": target_name}

    def split_package_by_hoster(self, user: User, package_name: str) -> dict:
        pkg = (package_name or "").strip()
        if not pkg:
            return {"ok": False, "error": "Package name is required."}
        items = LinkGrabberItem.query.filter_by(user_id=user.id, package_name=pkg).all()
        if not items:
            return {"ok": False, "error": f"Package '{pkg}' not found."}
        domains = {it.hoster_domain or normalize_hoster_domain(it.url) or "direct" for it in items}
        if len(domains) <= 1:
            return {"ok": True, "split_count": 0, "message": "Package already uses a single hoster."}
        for it in items:
            dom = it.hoster_domain or normalize_hoster_domain(it.url) or "direct"
            new_pkg = f"{pkg} [{dom}]"[:200]
            it.package_name = new_pkg
            it.target_subfolder = sanitize_subfolder(new_pkg)
        db.session.commit()
        return {"ok": True, "split_count": len(domains), "message": f"Split '{pkg}' into {len(domains)} hoster packages."}

    def delete_package(self, user: User, package_name: str) -> dict:
        pkg = (package_name or "").strip()
        if not pkg:
            return {"ok": False, "error": "Package name is required."}
        deleted = LinkGrabberItem.query.filter_by(user_id=user.id, package_name=pkg).delete(synchronize_session=False)
        db.session.commit()
        return {"ok": True, "deleted_count": deleted}

    def clear_duplicates(self, user: User) -> dict:
        deleted = LinkGrabberItem.query.filter_by(
            user_id=user.id,
            is_duplicate_in_downloads=True,
        ).delete(synchronize_session=False)
        db.session.commit()
        return {"ok": True, "deleted_count": deleted}

    def promote_to_downloads(
        self,
        user: User,
        item_ids: list[int] | None = None,
        auto_extract: bool | None = None,
        promote_all: bool = False,
        package_name: str | None = None,
    ) -> dict:
        query = LinkGrabberItem.query.filter_by(user_id=user.id)
        if item_ids is not None:
            clean_ids = [int(x) for x in item_ids if str(x).isdigit() or isinstance(x, int)]
            if not clean_ids:
                return {"ok": False, "error": "No LinkGrabber items specified to start."}
            query = query.filter(LinkGrabberItem.id.in_(clean_ids))
        elif package_name:
            query = query.filter_by(package_name=package_name.strip())
        elif not promote_all:
            query = query.filter_by(selected=True)

        staged_items = query.order_by(LinkGrabberItem.id.asc()).all()
        if not staged_items:
            err_msg = (
                "No staged links in LinkGrabber to start."
                if promote_all
                else "No staged LinkGrabber items selected to start."
            )
            return {"ok": False, "error": err_msg}

        known_total = sum(max(0, i.file_size_bytes or 0) for i in staged_items)
        quota_ok, quota_err = check_quota_available(user, additional_bytes=known_total)
        if not quota_ok:
            return {"ok": False, "error": quota_err}

        cfg = tor_service.get_tor_settings()
        via_tor = not cfg["admin_clearnet_override"]
        transport_label = (
            "Traffic is routed through Tor"
            if via_tor
            else "Traffic is NOT protected by Tor"
        )

        # Group by package_name
        grouped: dict[str, list[LinkGrabberItem]] = {}
        for lg in staged_items:
            key = (lg.package_name or "Downloads").strip() or "Downloads"
            grouped.setdefault(key, []).append(lg)

        created_packages: list[DownloadPackage] = []
        use_auto_extract = user.auto_extract if auto_extract is None else bool(auto_extract)

        for pkg_name, group_items in grouped.items():
            first = group_items[0]
            sub = sanitize_subfolder(first.target_subfolder or pkg_name) if user.create_subfolders else ""
            needs_pw = any(i.availability == "password_required" and not i.link_password_enc for i in group_items)
            needs_captcha = (not needs_pw) and any(i.availability == "captcha_required" for i in group_items)
            init_status = "waiting_password" if needs_pw else ("waiting_captcha" if needs_captcha else "queued")
            init_err = (
                "Password required — enter the share/link password to start downloading."
                if needs_pw
                else ("CAPTCHA / human verification required by remote hoster." if needs_captcha else "")
            )
            pkg_priority = max(int(i.priority or 0) for i in group_items)

            pkg = DownloadPackage(
                user_id=user.id,
                name=pkg_name[:200],
                target_subfolder=sub,
                link_password_enc=first.link_password_enc,
                auto_extract=use_auto_extract,
                priority=pkg_priority,
                status=init_status,
                transport_via_tor=via_tor,
                transport_label=transport_label,
                error_message=init_err,
            )
            db.session.add(pkg)
            db.session.flush()

            for lg in group_items:
                item_pw_needed = lg.availability == "password_required" and not first.link_password_enc
                item_cap_needed = (not item_pw_needed) and lg.availability == "captcha_required"
                item_status = "waiting_password" if item_pw_needed else ("waiting_captcha" if item_cap_needed else "queued")
                dl_item = DownloadItem(
                    package_id=pkg.id,
                    user_id=user.id,
                    url=lg.url,
                    resolved_url=lg.resolved_url or "",
                    filename=sanitize_filename(lg.filename),
                    plugin_id=lg.plugin_id,
                    status=item_status,
                    total_bytes=max(0, lg.file_size_bytes or 0),
                    downloaded_bytes=0,
                    checksum_expected=lg.checksum_expected or "",
                    extra_headers_json=lg.extra_headers_json or "{}",
                    transport_via_tor=via_tor,
                    transport_label=transport_label,
                    error_message=init_err if item_status != "queued" else "",
                )
                db.session.add(dl_item)
                db.session.delete(lg)

            created_packages.append(pkg)

        db.session.commit()

        from app.services.download_engine import download_engine
        download_engine.wake()

        return {
            "ok": True,
            "promoted_packages": [p.to_dict(include_items=True) for p in created_packages],
            "package_count": len(created_packages),
        }


linkgrabber_service = LinkGrabberService()
