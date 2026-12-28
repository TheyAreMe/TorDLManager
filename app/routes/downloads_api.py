"""
TorLoader - Active Downloads Queue REST API
Completed packages automatically vanish from the active Downloads view so their
files are exclusively browsed and managed in the Transfers / SFTP tab.
Admins can inspect and control any user's queue via ?user_id=all or ?user_id=<id>.
"""
import io
import json
from pathlib import Path
import zipfile
from flask import Blueprint, Response, current_app, jsonify, request
from flask_login import current_user, login_required
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.extensions import db
from app.models.package import DownloadItem, DownloadPackage
from app.models.setting import Setting
from app.services.challenge_service import challenge_store
from app.services.download_engine import download_engine
from app.services.linkgrabber_service import linkgrabber_service
from app.services.plugin_manager import plugin_manager
from app.services.storage_service import sanitize_filename
from app.services.tor_proxy_bridge import tor_popup_bridge
from app.services.tor_service import TorKillSwitchError, tor_service

downloads_api_bp = Blueprint("downloads_api", __name__)

ACTIVE_PACKAGE_STATUSES = (
    "queued",
    "downloading",
    "paused",
    "extracting",
    "waiting_password",
    "waiting_captcha",
    "waiting_cooldown",
    "error",
)


def _can_control_package(pkg: DownloadPackage) -> bool:
    return current_user.is_admin or pkg.user_id == current_user.id


@downloads_api_bp.get("/")
@login_required
def list_active_downloads():
    q = DownloadPackage.query.filter(DownloadPackage.status.in_(ACTIVE_PACKAGE_STATUSES))

    user_filter = request.args.get("user_id", "").strip()
    if current_user.is_admin and user_filter == "all":
        pass
    elif current_user.is_admin and user_filter.isdigit():
        q = q.filter(DownloadPackage.user_id == int(user_filter))
    else:
        q = q.filter(DownloadPackage.user_id == current_user.id)

    pkgs = q.order_by(DownloadPackage.priority.desc(), DownloadPackage.id.desc()).all()
    payload = []
    for p in pkgs:
        d = p.to_dict(include_items=True)
        # Hide already-completed child items inside a multi-file package if desired or keep progress clear
        payload.append(d)

    return jsonify({"ok": True, "packages": payload})


@downloads_api_bp.post("/quick-add")
@login_required
def quick_add():
    """Home dashboard 1-click quick-add URL directly into Downloads (or LinkGrabber if stage_only=True)."""
    data = request.get_json(silent=True) or {}
    raw_url = (data.get("url") or "").strip()
    package_name = (data.get("package_name") or "").strip()
    link_password = data.get("link_password") or ""
    stage_only = bool(data.get("stage_only", False))

    if not raw_url:
        return jsonify({"ok": False, "error": "URL is required."}), 400

    staged = linkgrabber_service.stage_links(
        user=current_user,
        raw_text=raw_url,
        package_name=package_name,
        link_password=link_password,
        probe_online=True,
    )
    if not staged.get("ok"):
        return jsonify(staged), 400

    if stage_only or not staged.get("added"):
        return jsonify(staged)

    added_ids = [item["id"] for item in staged["added"]]
    promoted = linkgrabber_service.promote_to_downloads(current_user, item_ids=added_ids)
    return jsonify(promoted), (200 if promoted.get("ok") else 400)


def _build_extension_challenge_token(pkg: DownloadPackage, item_id: int | None = None) -> str:
    s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="tl-captcha-ext-v1")
    payload = {"pkg_id": pkg.id, "uid": pkg.user_id}
    if item_id:
        payload["item_id"] = int(item_id)
    return s.dumps(payload)


def _verify_extension_challenge_token(token: str, expected_pkg_id: int) -> dict | None:
    if not token:
        return None
    s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="tl-captcha-ext-v1")
    try:
        payload = s.loads(token, max_age=600)
    except (BadSignature, SignatureExpired):
        return None
    if int(payload.get("pkg_id", 0)) != int(expected_pkg_id):
        return None
    return payload


@downloads_api_bp.get("/companion-extension.zip")
@login_required
def download_companion_extension_zip():
    """Packages browser_extension/ into an in-memory zip for 1-click Chrome/Firefox installation."""
    ext_dir = Path(current_app.root_path).parent / "browser_extension"
    if not ext_dir.is_dir():
        return jsonify({"ok": False, "error": "Companion extension folder not found on server."}), 404
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(ext_dir.rglob("*")):
            if file_path.is_file() and not file_path.name.startswith("."):
                arcname = f"torloader-companion-extension/{file_path.relative_to(ext_dir).as_posix()}"
                zf.write(file_path, arcname=arcname)
    buf.seek(0)
    return Response(
        buf.getvalue(),
        mimetype="application/zip",
        headers={"Content-Disposition": 'attachment; filename="torloader-companion-extension.zip"'},
    )


@downloads_api_bp.get("/package/<int:pkg_id>/challenge")
@login_required
def get_package_challenge(pkg_id: int):
    pkg = db.session.get(DownloadPackage, pkg_id)
    if not pkg or not _can_control_package(pkg):
        return jsonify({"ok": False, "error": "Package not found."}), 404
    req_item_id = request.args.get("item_id", type=int)
    challenge = challenge_store.get_or_build_public_challenge(pkg, item_id=req_item_id)
    base_url = request.host_url.rstrip("/")
    req_host = (request.host or "127.0.0.1").split(":")[0]
    challenge["extension_token"] = _build_extension_challenge_token(pkg, item_id=challenge.get("item_id") or req_item_id)
    challenge["callback_url"] = f"{base_url}/api/downloads/package/{pkg.id}/extension-complete"
    challenge["rotate_url"] = f"{base_url}/api/downloads/package/{pkg.id}/extension-rotate-tor"
    challenge["tor_socks_host_hint"] = req_host
    tor_cfg = tor_service.get_tor_settings()
    upstream_tor_ok = tor_service._check_tcp_reachable(tor_cfg["socks_host"], tor_cfg["socks_port"], timeout=0.4)
    bridge_ready = bool(tor_popup_bridge.is_running and upstream_tor_ok)
    challenge["bridge_running"] = bridge_ready
    challenge["tor_socks_port_hint"] = (
        tor_popup_bridge.port if tor_popup_bridge.is_running else Setting.get_int("tor_socks_port", 9050)
    )
    challenge["current_exit_ip"] = (
        tor_popup_bridge.last_exit_ip
        or (tor_service.probe_tor_connection(force=False) or {}).get("outbound_ip", "")
    )
    challenge["package_name"] = pkg.name
    return jsonify({"ok": True, "challenge": challenge})


@downloads_api_bp.post("/package/<int:pkg_id>/extension-rotate-tor")
def extension_rotate_tor(pkg_id: int):
    """
    Token-authenticated instant Tor exit rotation triggered from the Companion Extension popup:
    rotates TorPopupProxyBridge's IsolateSOCKSAuth generation (severing existing popup sockets so
    Chrome cannot reuse HTTP/2 keep-alive), signals ControlPort NEWNYM when available without
    blocking on cooldown, and verifies the new popup exit IP.
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    verified = _verify_extension_challenge_token(token, expected_pkg_id=pkg_id)
    if not verified:
        return jsonify({"ok": False, "error": "Invalid or expired CAPTCHA handoff token."}), 403

    new_gen = tor_popup_bridge.rotate_popup_circuit()
    popup_iso_key = tor_popup_bridge.get_isolation_key(new_gen)

    res = tor_service.rotate_circuit_newnym(wait_for_newnym=False, close_general_circuits=True)
    rag = str(res.get("rag_status") or "RED").upper()
    if rag == "RED" and not res.get("socks_reachable") and not res.get("newnym_sent"):
        return jsonify({"ok": False, "error": res.get("error_message") or res.get("rotation_note") or "Tor circuit rotation unavailable."}), 503

    popup_exit_ip = ""
    if hasattr(tor_service, "probe_unauthenticated_exit_ip"):
        popup_exit_ip = tor_service.probe_unauthenticated_exit_ip(isolation_key=popup_iso_key) or ""
    exit_ip = popup_exit_ip or res.get("exit_ip") or res.get("outbound_ip") or ""
    if exit_ip:
        tor_popup_bridge.last_exit_ip = exit_ip
    msg = f"New Tor exit: {exit_ip}" if exit_ip else (res.get("rotation_note") or "New Tor circuit active!")
    return jsonify({
        "ok": True,
        "message": msg,
        "exit_ip": exit_ip,
        "popup_gen": new_gen,
        "newnym_sent": bool(res.get("newnym_sent")),
        "closed_circuits": int(res.get("closed_circuits") or 0),
        "rag_status": rag,
    })


@downloads_api_bp.post("/package/<int:pkg_id>/extension-complete")
def extension_complete_challenge(pkg_id: int):
    """
    Receives human-solved CAPTCHA results (unlocked direct download URL or verified session
    cookies / widget response token) from the TorLoader Companion Browser Extension.
    Authenticated strictly via the 10-minute signed extension_token.
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    verified = _verify_extension_challenge_token(token, expected_pkg_id=pkg_id)
    if not verified:
        return jsonify({"ok": False, "error": "Invalid or expired CAPTCHA handoff token."}), 403

    pkg = db.session.get(DownloadPackage, pkg_id)
    if not pkg or pkg.user_id != int(verified.get("uid", 0)):
        return jsonify({"ok": False, "error": "Package not found."}), 404

    # Bind completion strictly to the exact item that triggered this CAPTCHA challenge
    # so multi-file packages never overwrite another item's resolved_url!
    target_item = None
    bound_item_id = verified.get("item_id")
    if bound_item_id:
        try:
            bid = int(bound_item_id)
            target_item = next((i for i in pkg.items if i.id == bid), None)
        except (TypeError, ValueError):
            target_item = None

    if target_item is None:
        for st_pref in ("waiting_captcha", "error", "paused", "queued"):
            target_item = next((i for i in pkg.items if i.status == st_pref), None)
            if target_item is not None:
                break
    if not target_item and pkg.items:
        target_item = pkg.items[0]
    if not target_item:
        return jsonify({"ok": False, "error": "No downloadable item in package."}), 400

    unlocked_url = (data.get("unlocked_url") or "").strip()
    cookies_header = (data.get("cookies") or "").strip()
    user_agent = (data.get("user_agent") or "").strip()
    referer_url = (data.get("referer") or "").strip()

    try:
        hdrs = json.loads(target_item.extra_headers_json or "{}")
    except Exception:
        hdrs = {}

    if cookies_header:
        hdrs["Cookie"] = cookies_header[:4000]
    if user_agent:
        hdrs["User-Agent"] = user_agent[:300]
    if referer_url.startswith(("http://", "https://")):
        hdrs["Referer"] = referer_url
    elif target_item.url and "Referer" not in hdrs:
        hdrs["Referer"] = target_item.url

    if unlocked_url.startswith(("http://", "https://")):
        hdrs["X-TL-Captcha-Unlocked"] = "1"
        hdrs["X-TL-Popup-Isolation-Key"] = tor_popup_bridge.get_isolation_key()
        hdrs["X-TL-Use-Default-Tor-Circuit"] = "1"
        target_item.resolved_url = unlocked_url
        msg = "Companion Extension unlocked direct download — starting download over Tor!"
    elif cookies_header or (data.get("captcha_token") or "").strip():
        hdrs["X-TL-Popup-Isolation-Key"] = tor_popup_bridge.get_isolation_key()
        msg = "Verification cookies received from Companion Extension — retrying download over Tor!"
    else:
        return jsonify({"ok": False, "error": "No unlocked download URL or verification session provided."}), 400

    target_item.extra_headers_json = json.dumps(hdrs)
    target_item.status = "queued"
    target_item.retries = 0
    target_item.error_message = ""
    target_item.retry_after = None
    # Clear pending challenge only if it belonged to this item
    existing_ch = challenge_store.get(pkg.id)
    if existing_ch is None or existing_ch.item_id == target_item.id:
        challenge_store.clear(pkg.id)
    db.session.commit()
    download_engine._refresh_package_status(pkg.id)
    download_engine.wake()
    return jsonify({"ok": True, "item_id": target_item.id, "message": msg})


@downloads_api_bp.post("/package/<int:pkg_id>/action")
@login_required
def package_action(pkg_id: int):
    pkg = db.session.get(DownloadPackage, pkg_id)
    if not pkg or not _can_control_package(pkg):
        return jsonify({"ok": False, "error": "Package not found."}), 404

    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()
    item_ids = [i.id for i in pkg.items]

    if action == "pause":
        download_engine.signal_package(pkg.id, "pause", item_ids)
        for i in pkg.items:
            if i.status in ("queued", "downloading"):
                i.status = "paused"
                i.speed_bps = 0
        pkg.status = "paused"
        db.session.commit()

    elif action in ("resume", "start", "retry"):
        challenge_store.clear(pkg.id)
        download_engine.clear_signals(item_ids)
        for i in pkg.items:
            if i.status in ("paused", "error", "cancelled", "queued", "waiting_password", "waiting_captcha", "waiting_cooldown"):
                i.status = "queued"
                i.retries = 0
                i.error_message = ""
                i.retry_after = None
        pkg.status = "queued"
        pkg.error_message = ""
        pkg.retry_after = None
        db.session.commit()
        download_engine.wake()

    elif action == "restart":
        challenge_store.clear(pkg.id)
        active_ids = [i.id for i in pkg.items if download_engine.is_item_active(i.id)]
        if active_ids:
            download_engine.signal_package(pkg.id, "restart", active_ids)
        for i in pkg.items:
            if i.status == "completed":
                continue
            if i.id not in active_ids:
                download_engine.clear_signals([i.id])
                download_engine._cleanup_part_file(i)
                i.downloaded_bytes = 0
                i.speed_bps = 0
                i.eta_seconds = None
                i.resolved_url = ""
                try:
                    _prev_hdrs = json.loads(i.extra_headers_json or "{}")
                    _kept_hdrs = (
                        {k: v for k, v in _prev_hdrs.items() if str(k).startswith("X-TL-Media-")}
                        if isinstance(_prev_hdrs, dict)
                        else {}
                    )
                    i.extra_headers_json = json.dumps(_kept_hdrs) if _kept_hdrs else "{}"
                except Exception:
                    i.extra_headers_json = "{}"
                i.retries = 0
                i.error_message = ""
                i.retry_after = None
                i.status = "queued"
        pkg.status = "queued"
        pkg.error_message = ""
        pkg.retry_after = None
        db.session.commit()
        download_engine.wake()

    elif action == "submit_captcha_answer":
        answer = (data.get("answer") or "").strip()
        res = challenge_store.submit_image_captcha_answer(pkg, answer)
        return jsonify(res), (200 if res.get("ok") else 400)

    elif action == "submit_unlocked_url":
        unlocked_url = (data.get("unlocked_url") or "").strip()
        if not unlocked_url.startswith(("http://", "https://")):
            return jsonify({"ok": False, "error": "Please paste a valid http:// or https:// direct download URL."}), 400
        target_item = next((i for i in pkg.items if i.status in ("waiting_captcha", "error", "paused", "queued")), None)
        if not target_item and pkg.items:
            target_item = pkg.items[0]
        if not target_item:
            return jsonify({"ok": False, "error": "No item in package to unlock."}), 400
        import json as _json
        try:
            hdrs = _json.loads(target_item.extra_headers_json or "{}")
        except Exception:
            hdrs = {}
        hdrs["X-TL-Captcha-Unlocked"] = "1"
        hdrs["X-TL-Popup-Isolation-Key"] = tor_popup_bridge.get_isolation_key()
        hdrs["X-TL-Use-Default-Tor-Circuit"] = "1"
        if target_item.url and "Referer" not in hdrs:
            hdrs["Referer"] = target_item.url
        target_item.resolved_url = unlocked_url
        target_item.extra_headers_json = _json.dumps(hdrs)
        target_item.status = "queued"
        target_item.retries = 0
        target_item.error_message = ""
        target_item.retry_after = None
        pkg.status = "queued"
        pkg.error_message = ""
        pkg.retry_after = None
        challenge_store.clear(pkg.id)
        db.session.commit()
        download_engine.wake()
        return jsonify({"ok": True, "message": "Unlocked download URL accepted — starting download over Tor!"})

    elif action == "provide_password":
        raw_pw = (data.get("link_password") or "").strip()
        if not raw_pw:
            return jsonify({"ok": False, "error": "Please enter a password."}), 400
        pkg.set_password(raw_pw)

        # If package contains unexpanded Nextcloud / GoFile share links, probe over Tor with the new password
        # so multi-file shared folders expand and wrong passwords get caught immediately!
        if len(pkg.items) == 1 and pkg.items[0].plugin_id in ("nextcloud_webdav", "one_click_hosters"):
            only_item = pkg.items[0]
            try:
                sess, transport = tor_service.build_http_session(isolation_key=f"pw_u{pkg.user_id}_p{pkg.id}")
                try:
                    plugin = plugin_manager.get_plugin(only_item.plugin_id)
                    ctx = plugin_manager.build_context(
                        user_id=pkg.user_id,
                        plugin_id=plugin.plugin_id,
                        extra={"package_name": pkg.name, "link_password": raw_pw},
                    )
                    probed = plugin.probe(only_item.url, sess, ctx)
                finally:
                    sess.close()

                if probed and probed[0].availability == "password_required":
                    db.session.commit()
                    return jsonify({"ok": False, "error": "Password rejected by remote server — please verify and try again."}), 400

                if probed:
                    first = probed[0]
                    only_item.url = first.url
                    only_item.resolved_url = first.resolved_url or ""
                    only_item.filename = sanitize_filename(first.filename)
                    only_item.total_bytes = max(0, first.file_size_bytes or 0)
                    only_item.extra_headers_json = json.dumps(first.extra_headers or {})
                    only_item.status = "queued"
                    only_item.error_message = ""
                    for extra_link in probed[1:]:
                        extra_dl = DownloadItem(
                            package_id=pkg.id,
                            user_id=pkg.user_id,
                            url=extra_link.url,
                            resolved_url=extra_link.resolved_url or "",
                            filename=sanitize_filename(extra_link.filename),
                            plugin_id=extra_link.plugin_id,
                            status="queued",
                            total_bytes=max(0, extra_link.file_size_bytes or 0),
                            downloaded_bytes=0,
                            checksum_expected=extra_link.checksum_expected or "",
                            extra_headers_json=json.dumps(extra_link.extra_headers or {}),
                            transport_via_tor=bool(transport["via_tor"]),
                            transport_label=transport["transport_label"],
                        )
                        db.session.add(extra_dl)
            except TorKillSwitchError:
                pass

        for i in pkg.items:
            if i.status in ("waiting_password", "paused", "error", "queued"):
                i.status = "queued"
                i.retries = 0
                i.error_message = ""
        pkg.status = "queued"
        pkg.error_message = ""
        db.session.commit()
        download_engine.wake()

    elif action in ("cancel", "delete", "remove"):
        challenge_store.clear(pkg.id)
        download_engine.signal_package(pkg.id, "cancel", item_ids)
        for i in pkg.items:
            download_engine._cleanup_part_file(i)
        db.session.delete(pkg)
        db.session.commit()
        return jsonify({"ok": True, "deleted": True})

    elif action == "priority_up":
        pkg.priority = min(100, (pkg.priority or 0) + 10)
        db.session.commit()

    elif action == "priority_down":
        pkg.priority = max(-100, (pkg.priority or 0) - 10)
        db.session.commit()

    else:
        return jsonify({"ok": False, "error": f"Unknown package action '{action}'"}), 400

    return jsonify({"ok": True, "package": pkg.to_dict(include_items=True)})


@downloads_api_bp.post("/item/<int:item_id>/action")
@login_required
def item_action(item_id: int):
    item = db.session.get(DownloadItem, item_id)
    if not item:
        return jsonify({"ok": False, "error": "Download item not found."}), 404
    pkg = db.session.get(DownloadPackage, item.package_id)
    if not pkg or not _can_control_package(pkg):
        return jsonify({"ok": False, "error": "Access denied."}), 403

    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()

    if action == "pause":
        download_engine.signal_item(item.id, "pause")
        if item.status in ("queued", "downloading"):
            item.status = "paused"
            item.speed_bps = 0
        db.session.commit()
        download_engine._refresh_package_status(pkg.id)

    elif action in ("resume", "retry"):
        download_engine.clear_signals([item.id])
        item.status = "queued"
        item.retries = 0
        item.error_message = ""
        db.session.commit()
        download_engine._refresh_package_status(pkg.id)
        download_engine.wake()

    elif action == "restart":
        challenge_store.clear(pkg.id)
        if download_engine.is_item_active(item.id):
            download_engine.signal_item(item.id, "restart")
        else:
            download_engine.clear_signals([item.id])
            download_engine._cleanup_part_file(item)
            item.downloaded_bytes = 0
            item.speed_bps = 0
            item.eta_seconds = None
            item.resolved_url = ""
            try:
                _prev_hdrs = json.loads(item.extra_headers_json or "{}")
                _kept_hdrs = (
                    {k: v for k, v in _prev_hdrs.items() if str(k).startswith("X-TL-Media-")}
                    if isinstance(_prev_hdrs, dict)
                    else {}
                )
                item.extra_headers_json = json.dumps(_kept_hdrs) if _kept_hdrs else "{}"
            except Exception:
                item.extra_headers_json = "{}"
            item.retries = 0
            item.retry_after = None
            item.error_message = ""
            item.status = "queued"
        db.session.commit()
        download_engine._refresh_package_status(pkg.id)
        download_engine.wake()

    elif action in ("cancel", "delete"):
        download_engine.signal_item(item.id, "cancel")
        download_engine._cleanup_part_file(item)
        db.session.delete(item)
        db.session.commit()
        remaining = DownloadItem.query.filter_by(package_id=pkg.id).count()
        if remaining == 0:
            db.session.delete(pkg)
            db.session.commit()
        else:
            download_engine._refresh_package_status(pkg.id)
        return jsonify({"ok": True, "deleted": True})

    else:
        return jsonify({"ok": False, "error": f"Unknown item action '{action}'"}), 400

    return jsonify({"ok": True, "item": item.to_dict()})


@downloads_api_bp.post("/all/action")
@login_required
def bulk_action():
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()
    scope_all_users = current_user.is_admin and bool(data.get("all_users", False))

    q = DownloadPackage.query.filter(DownloadPackage.status.in_(ACTIVE_PACKAGE_STATUSES))
    if not scope_all_users:
        q = q.filter(DownloadPackage.user_id == current_user.id)
    pkgs = q.all()

    touched_pkg_ids: list[int] = []
    for pkg in pkgs:
        if action == "pause_all":
            pausable_ids = [i.id for i in pkg.items if i.status in ("queued", "downloading")]
            if pausable_ids:
                download_engine.signal_package(pkg.id, "pause", pausable_ids)
                for i in pkg.items:
                    if i.status in ("queued", "downloading"):
                        i.status = "paused"
                        i.speed_bps = 0
                touched_pkg_ids.append(pkg.id)
        elif action == "resume_all":
            resumed_any = False
            for i in pkg.items:
                if i.status in ("paused", "error", "waiting_cooldown"):
                    i.status = "queued"
                    i.retries = 0
                    i.retry_after = None
                    i.error_message = ""
                    resumed_any = True
            if resumed_any:
                download_engine.clear_signals([i.id for i in pkg.items if i.status == "queued"])
                pkg.retry_after = None
                pkg.error_message = ""
                touched_pkg_ids.append(pkg.id)

    db.session.commit()
    for pid in touched_pkg_ids:
        download_engine._refresh_package_status(pid)
    if action == "resume_all" and touched_pkg_ids:
        download_engine.wake()

    return jsonify({"ok": True, "affected_packages": len(touched_pkg_ids)})


@downloads_api_bp.post("/packages/reorder")
@login_required
def reorder_packages():
    """Persists custom top-to-bottom drag-and-drop order for active download packages."""
    data = request.get_json(silent=True) or {}
    raw_ids = data.get("package_ids") or []
    ordered_ids: list[int] = []
    for val in raw_ids:
        try:
            pid = int(val)
        except (TypeError, ValueError):
            continue
        if pid not in ordered_ids:
            ordered_ids.append(pid)

    if not ordered_ids:
        return jsonify({"ok": False, "error": "No package IDs provided"}), 400

    q = DownloadPackage.query.filter(
        DownloadPackage.id.in_(ordered_ids),
        DownloadPackage.status.in_(ACTIVE_PACKAGE_STATUSES),
    )
    if not current_user.is_admin:
        q = q.filter(DownloadPackage.user_id == current_user.id)
    pkgs_by_id = {p.id: p for p in q.all()}

    valid_ordered = [pid for pid in ordered_ids if pid in pkgs_by_id]
    if not valid_ordered:
        return jsonify({"ok": False, "error": "No matching active packages found"}), 404

    # Assign clean descending integer priorities so priority.desc(), id.desc() preserves exact order
    total = len(valid_ordered)
    for idx, pid in enumerate(valid_ordered):
        pkgs_by_id[pid].priority = (total - idx) * 10

    db.session.commit()
    return jsonify({"ok": True, "order": valid_ordered})


@downloads_api_bp.post("/packages/merge")
@login_required
def merge_download_packages():
    """Merges two or more active download packages (same owner) into a single target package."""
    data = request.get_json(silent=True) or {}
    raw_ids = data.get("package_ids") or []
    pkg_ids: list[int] = []
    for val in raw_ids:
        try:
            pid = int(val)
        except (TypeError, ValueError):
            continue
        if pid not in pkg_ids:
            pkg_ids.append(pid)

    target_id_raw = data.get("target_package_id")
    target_id = None
    if target_id_raw is not None:
        try:
            target_id = int(target_id_raw)
        except (TypeError, ValueError):
            target_id = None
        if target_id is not None and target_id not in pkg_ids:
            pkg_ids.insert(0, target_id)

    if len(pkg_ids) < 2:
        return jsonify({"ok": False, "error": "Select at least two packages to merge"}), 400

    q = DownloadPackage.query.filter(
        DownloadPackage.id.in_(pkg_ids),
        DownloadPackage.status.in_(ACTIVE_PACKAGE_STATUSES),
    )
    if not current_user.is_admin:
        q = q.filter(DownloadPackage.user_id == current_user.id)
    pkgs_by_id = {p.id: p for p in q.all()}

    if target_id is None or target_id not in pkgs_by_id:
        for pid in pkg_ids:
            if pid in pkgs_by_id:
                target_id = pid
                break

    if target_id is None or len(pkgs_by_id) < 2:
        return jsonify({"ok": False, "error": "Need at least two matching active packages"}), 400

    target_pkg = pkgs_by_id[target_id]
    owner_ids = {p.user_id for p in pkgs_by_id.values()}
    if len(owner_ids) > 1:
        return jsonify({"ok": False, "error": "Cannot merge packages belonging to different users"}), 400

    new_name = (data.get("target_package_name") or "").strip()[:180]
    if new_name:
        target_pkg.name = new_name

    moved_count = 0
    removed_pkg_ids: list[int] = []
    for pid, src_pkg in list(pkgs_by_id.items()):
        if pid == target_id:
            continue
        moved = DownloadItem.query.filter_by(package_id=pid).update(
            {"package_id": target_id}, synchronize_session=False
        )
        moved_count += int(moved or 0)
        removed_pkg_ids.append(pid)
        db.session.expire(src_pkg, ["items"])
        db.session.delete(src_pkg)

    db.session.commit()
    download_engine._refresh_package_status(target_id)
    return jsonify(
        {
            "ok": True,
            "target_package_id": target_id,
            "target_package_name": target_pkg.name,
            "moved_items": moved_count,
            "removed_packages": removed_pkg_ids,
        }
    )


@downloads_api_bp.post("/item/<int:item_id>/move")
@login_required
def move_download_item(item_id: int):
    """Moves a single active download item into another active package (same owner)."""
    data = request.get_json(silent=True) or {}
    try:
        target_pkg_id = int(data.get("target_package_id"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Valid target_package_id is required"}), 400

    item = db.session.get(DownloadItem, item_id)
    if not item:
        return jsonify({"ok": False, "error": "Download item not found"}), 404
    if not current_user.is_admin and item.user_id != current_user.id:
        return jsonify({"ok": False, "error": "Forbidden"}), 403

    src_pkg_id = item.package_id
    if src_pkg_id == target_pkg_id:
        return jsonify({"ok": True, "moved": False, "target_package_id": target_pkg_id})

    target_pkg = db.session.get(DownloadPackage, target_pkg_id)
    if not target_pkg or target_pkg.status not in ACTIVE_PACKAGE_STATUSES:
        return jsonify({"ok": False, "error": "Target active package not found"}), 404
    if target_pkg.user_id != item.user_id:
        return jsonify({"ok": False, "error": "Cannot move item into another user's package"}), 400

    src_pkg = db.session.get(DownloadPackage, src_pkg_id)
    DownloadItem.query.filter_by(id=item_id).update(
        {"package_id": target_pkg_id}, synchronize_session=False
    )
    removed_src = False
    if src_pkg is not None:
        remaining = DownloadItem.query.filter_by(package_id=src_pkg_id).count()
        if remaining == 0:
            db.session.expire(src_pkg, ["items"])
            db.session.delete(src_pkg)
            removed_src = True

    db.session.commit()
    download_engine._refresh_package_status(target_pkg_id)
    if not removed_src and src_pkg_id:
        download_engine._refresh_package_status(src_pkg_id)

    return jsonify(
        {
            "ok": True,
            "moved": True,
            "item_id": item_id,
            "target_package_id": target_pkg_id,
            "target_package_name": target_pkg.name,
            "removed_source_package": removed_src,
        }
    )


@downloads_api_bp.post("/package/<int:pkg_id>/items/reorder")
@login_required
def reorder_package_items(pkg_id: int):
    """Persists custom drag-and-drop order of single download items within the same package."""
    pkg = db.session.get(DownloadPackage, pkg_id)
    if not pkg or not _can_control_package(pkg):
        return jsonify({"ok": False, "error": "Package not found."}), 404

    data = request.get_json(silent=True) or {}
    raw_ids = data.get("item_ids") or []
    ordered_ids: list[int] = []
    for val in raw_ids:
        try:
            iid = int(val)
        except (TypeError, ValueError):
            continue
        if iid not in ordered_ids:
            ordered_ids.append(iid)

    items_by_id = {i.id: i for i in pkg.items}
    valid_ordered = [iid for iid in ordered_ids if iid in items_by_id]
    if not valid_ordered:
        return jsonify({"ok": False, "error": "No matching items provided."}), 400

    # Append any omitted items at the end to preserve deterministic ordering
    for iid in items_by_id:
        if iid not in valid_ordered:
            valid_ordered.append(iid)

    for idx, iid in enumerate(valid_ordered):
        items_by_id[iid].sort_order = idx * 10

    db.session.commit()
    return jsonify({"ok": True, "package_id": pkg_id, "order": valid_ordered})
