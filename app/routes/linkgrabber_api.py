"""
TorLoader - LinkGrabber Staging REST API
Strictly isolated per user. Supports raw URLs, pasted blocks, container file uploads,
inline Share/Archive Passwords, deep page crawling, Tor re-probing, and promotion to Downloads.
"""
from flask import Blueprint, Response, current_app, jsonify, request
import json
from pathlib import Path
from flask_login import current_user, login_required
from itsdangerous import BadSignature, SignatureExpired, URLSafeSerializer, URLSafeTimedSerializer

from app.extensions import db
from app.models.linkgrabber_item import LinkGrabberItem, LinkGrabberRule
from app.models.setting import Setting
from app.models.user import User
from app.plugins.container_links import parse_container_file_content
from app.services.clipboard_service import read_local_os_clipboard
from app.services.link_rules_service import seed_default_rules_for_user
from app.services.linkgrabber_service import linkgrabber_service
from app.services.plugin_manager import plugin_manager
from app.services.storage_service import sanitize_filename, sanitize_subfolder
from app.services.tor_proxy_bridge import tor_popup_bridge
from app.services.tor_service import TorKillSwitchError, tor_service

linkgrabber_api_bp = Blueprint("linkgrabber_api", __name__)


def _is_direct_loopback_request() -> bool:
    # Only true when browser connects directly to local debug/desktop server (NOT via nginx X-Forwarded-For from LAN)
    if request.headers.get("X-Forwarded-For"):
        return False
    return (request.remote_addr or "") in ("127.0.0.1", "::1")


def _build_clipboard_token(user: User) -> str:
    s = URLSafeSerializer(current_app.config["SECRET_KEY"], salt="tl-clipboard-agent")
    return s.dumps({"uid": user.id, "pw_tail": (user.password_hash or "")[-10:]})


def _verify_clipboard_token(token: str) -> User | None:
    if not token:
        return None
    s = URLSafeSerializer(current_app.config["SECRET_KEY"], salt="tl-clipboard-agent")
    try:
        payload = s.loads(token)
    except BadSignature:
        return None
    user = db.session.get(User, int(payload.get("uid", 0)))
    if not user or not user.is_active_account:
        return None
    if (user.password_hash or "")[-10:] != payload.get("pw_tail"):
        return None
    return user


@linkgrabber_api_bp.get("/")
@login_required
def list_items():
    items = (
        LinkGrabberItem.query.filter_by(user_id=current_user.id)
        .order_by(LinkGrabberItem.id.asc())
        .all()
    )
    return jsonify({"ok": True, "items": [i.to_dict() for i in items]})


@linkgrabber_api_bp.post("/add")
@login_required
def add_links():
    data = request.get_json(silent=True) or {}
    raw_text = data.get("urls") or data.get("text") or ""
    package_name = data.get("package_name") or ""
    link_password = data.get("link_password") or ""
    deep_scan = bool(data.get("deep_scan", False))
    force_media = bool(data.get("force_media_extract", False))
    probe_online = bool(data.get("probe_online", True))
    async_crawl = bool(data.get("async_crawl", False))
    auto_start = bool(data.get("auto_start", False))

    result = linkgrabber_service.stage_links(
        user=current_user,
        raw_text=raw_text,
        package_name=package_name,
        link_password=link_password,
        deep_scan=deep_scan,
        force_media_extract=force_media,
        probe_online=probe_online,
        async_crawl=async_crawl,
        auto_start=auto_start,
    )
    code = 200 if result.get("ok") else 400
    return jsonify(result), code


@linkgrabber_api_bp.post("/upload")
@login_required
def upload_container():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "No container file uploaded."}), 400
    f = request.files["file"]
    content = f.read(4 * 1024 * 1024).decode("utf-8", errors="ignore")
    fname = f.filename or "container.txt"
    pkg_name = request.form.get("package_name") or (fname.rsplit(".", 1)[0] if "." in fname else fname)
    link_pw = request.form.get("link_password") or ""

    pre_resolved, raw_urls = parse_container_file_content(content, filename=fname, default_pkg=pkg_name)
    if pre_resolved:
        result = linkgrabber_service.stage_pre_resolved_links(
            user=current_user,
            links=pre_resolved,
            source_url=f"container://{fname}",
            package_name=pkg_name,
            link_password=link_pw,
        )
        return jsonify(result), (200 if result.get("ok") else 400)

    result = linkgrabber_service.stage_links(
        user=current_user,
        raw_text="\n".join(raw_urls) if raw_urls else content,
        package_name=pkg_name,
        link_password=link_pw,
        deep_scan=False,
        probe_online=True,
    )
    return jsonify(result), (200 if result.get("ok") else 400)


@linkgrabber_api_bp.post("/reprobe")
@login_required
def reprobe():
    data = request.get_json(silent=True) or {}
    item_ids = data.get("item_ids")
    try:
        res = linkgrabber_service.reprobe_user_items(current_user, item_ids=item_ids)
        return jsonify(res)
    except TorKillSwitchError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503


@linkgrabber_api_bp.patch("/<int:item_id>")
@login_required
def update_item(item_id: int):
    item = LinkGrabberItem.query.filter_by(id=item_id, user_id=current_user.id).first()
    if not item:
        return jsonify({"ok": False, "error": "Staged item not found."}), 404

    data = request.get_json(silent=True) or {}
    if "url" in data:
        new_url = (data.get("url") or "").strip()
        if not new_url.startswith(("http://", "https://")):
            return jsonify({"ok": False, "error": "URL must start with http:// or https://."}), 400
        if new_url != item.url:
            item.url = new_url
            item.resolved_url = ""
            matched = plugin_manager.match_plugin_for_url(new_url, user_id=current_user.id)
            item.plugin_id = matched.plugin_id
            item.plugin_name = matched.name
            item.availability = "unverified"
            item.status_note = "URL modified — re-probe over Tor to refresh metadata"
    if "package_name" in data:
        pkg = (data["package_name"] or "Downloads").strip()[:200] or "Downloads"
        item.package_name = pkg
        if "target_subfolder" not in data:
            item.target_subfolder = sanitize_subfolder(pkg)
    if "target_subfolder" in data:
        raw_sub = (data["target_subfolder"] or "").strip()
        item.target_subfolder = sanitize_subfolder(raw_sub or item.package_name)
    if "filename" in data and (data["filename"] or "").strip():
        item.filename = sanitize_filename(data["filename"])
    if "checksum_expected" in data:
        item.checksum_expected = (data.get("checksum_expected") or "").strip()[:160]
    if "selected" in data:
        item.selected = bool(data["selected"])
    if "media_preset" in data and item.plugin_id == "ytdlp_media":
        from app.plugins.ytdlp_media import MEDIA_QUALITY_PRESET_MAP
        preset = str(data.get("media_preset") or "").strip()
        try:
            hdrs = json.loads(item.extra_headers_json or "{}")
            if not isinstance(hdrs, dict):
                hdrs = {}
        except Exception:
            hdrs = {}
        raw_opts = hdrs.get("X-TL-Media-Options")
        opts_list = []
        if isinstance(raw_opts, str) and raw_opts:
            try:
                parsed = json.loads(raw_opts)
                if isinstance(parsed, list):
                    opts_list = parsed
            except Exception:
                opts_list = []
        elif isinstance(raw_opts, list):
            opts_list = raw_opts
        matched_opt = next((o for o in opts_list if isinstance(o, dict) and o.get("id") == preset), None)
        if matched_opt is None and preset not in MEDIA_QUALITY_PRESET_MAP:
            return jsonify({"ok": False, "error": f"Unknown media quality preset '{preset}'."}), 400
        meta = matched_opt or MEDIA_QUALITY_PRESET_MAP[preset]
        hdrs["X-TL-Media-Preset"] = preset
        item.extra_headers_json = json.dumps(hdrs)
        # Update filename extension (.mp4 <-> .mp3 <-> .m4a) while preserving stem
        new_ext = str(meta.get("ext") or "").lstrip(".").lower()
        if new_ext and item.filename:
            stem = Path(item.filename).stem or item.filename
            item.filename = sanitize_filename(f"{stem}.{new_ext}")
        if matched_opt is not None and matched_opt.get("size_bytes"):
            item.file_size_bytes = int(matched_opt["size_bytes"])
        elif matched_opt is not None:
            item.file_size_bytes = None
        lbl = str(meta.get("label") or preset)
        item.status_note = f"Quality: {lbl}"[:250]
    if data.get("clear_password"):
        item.set_password("")
    elif "link_password" in data and data["link_password"] is not None:
        if data["link_password"] != "":
            item.set_password(data["link_password"])

    db.session.commit()

    reprobe_err = ""
    if data.get("reprobe_now"):
        try:
            linkgrabber_service.reprobe_user_items(current_user, item_ids=[item.id])
            db.session.refresh(item)
        except TorKillSwitchError as exc:
            reprobe_err = str(exc)

    return jsonify({"ok": True, "item": item.to_dict(), "reprobe_error": reprobe_err})


@linkgrabber_api_bp.delete("/<int:item_id>")
@login_required
def delete_item(item_id: int):
    item = LinkGrabberItem.query.filter_by(id=item_id, user_id=current_user.id).first()
    if not item:
        return jsonify({"ok": False, "error": "Item not found."}), 404
    deleted_url = item.url
    db.session.delete(item)
    db.session.commit()
    return jsonify({"ok": True, "deleted_url": deleted_url})


@linkgrabber_api_bp.post("/select-all")
@login_required
def select_all_items():
    data = request.get_json(silent=True) or {}
    selected = bool(data.get("selected", True))
    updated = LinkGrabberItem.query.filter_by(user_id=current_user.id).update(
        {"selected": selected}, synchronize_session=False
    )
    db.session.commit()
    return jsonify({"ok": True, "updated_count": updated, "selected": selected})


@linkgrabber_api_bp.post("/bulk-delete")
@login_required
def bulk_delete_items():
    data = request.get_json(silent=True) or {}
    item_ids = data.get("item_ids")
    only_selected = bool(data.get("only_selected", False))

    q = LinkGrabberItem.query.filter_by(user_id=current_user.id)
    if isinstance(item_ids, list):
        clean_ids = [int(x) for x in item_ids if str(x).isdigit() or isinstance(x, int)]
        if not clean_ids:
            return jsonify({"ok": False, "error": "No items selected to delete."}), 400
        q = q.filter(LinkGrabberItem.id.in_(clean_ids))
    elif only_selected:
        q = q.filter_by(selected=True)
    else:
        return jsonify({"ok": False, "error": "Specify item_ids or only_selected."}), 400

    rows = q.all()
    deleted_urls = [r.url for r in rows]
    for r in rows:
        db.session.delete(r)
    db.session.commit()
    return jsonify({"ok": True, "deleted_count": len(rows), "deleted_urls": deleted_urls})


@linkgrabber_api_bp.post("/bulk-update")
@login_required
def bulk_update_items():
    data = request.get_json(silent=True) or {}
    item_ids = data.get("item_ids")
    q = LinkGrabberItem.query.filter_by(user_id=current_user.id)
    if isinstance(item_ids, list) and item_ids:
        clean_ids = [int(x) for x in item_ids if str(x).isdigit() or isinstance(x, int)]
        q = q.filter(LinkGrabberItem.id.in_(clean_ids))
    else:
        q = q.filter_by(selected=True)

    rows = q.all()
    if not rows:
        return jsonify({"ok": False, "error": "No selected items to modify."}), 400

    pkg = (data.get("package_name") or "").strip()[:200]
    sub = (data.get("target_subfolder") or "").strip()
    pw = data.get("link_password")
    for r in rows:
        if pkg:
            r.package_name = pkg
            r.target_subfolder = sanitize_subfolder(sub or pkg)
        elif sub:
            r.target_subfolder = sanitize_subfolder(sub)
        if pw:
            r.set_password(pw)
    db.session.commit()
    return jsonify({"ok": True, "updated_count": len(rows)})


@linkgrabber_api_bp.post("/clear")
@login_required
def clear_items():
    data = request.get_json(silent=True) or {}
    only_offline = bool(data.get("only_offline", False))
    q = LinkGrabberItem.query.filter_by(user_id=current_user.id)
    if only_offline:
        q = q.filter_by(availability="offline")
    deleted = q.delete(synchronize_session=False)
    db.session.commit()
    return jsonify({"ok": True, "deleted_count": deleted})


@linkgrabber_api_bp.post("/promote")
@login_required
def promote():
    data = request.get_json(silent=True) or {}
    item_ids = data.get("item_ids")
    auto_extract = data.get("auto_extract")
    promote_all = bool(data.get("promote_all", False))
    package_name = (data.get("package_name") or "").strip() or None
    res = linkgrabber_service.promote_to_downloads(
        user=current_user,
        item_ids=item_ids,
        auto_extract=auto_extract,
        promote_all=promote_all,
        package_name=package_name,
    )
    return jsonify(res), (200 if res.get("ok") else 400)


# =========================================================================
# CRAWLER STATUS, PACKAGE OPERATIONS & FILTER/PACKAGIZER RULES API
# =========================================================================

@linkgrabber_api_bp.get("/crawl-status")
@login_required
def get_crawl_status():
    return jsonify({"ok": True, "crawl_status": linkgrabber_service.get_crawl_status(current_user.id)})


@linkgrabber_api_bp.post("/crawl/stop")
@login_required
def stop_crawl():
    st = linkgrabber_service.stop_crawl(current_user.id)
    return jsonify({"ok": True, "crawl_status": st})


@linkgrabber_api_bp.post("/packages/rename")
@login_required
def rename_package():
    data = request.get_json(silent=True) or {}
    res = linkgrabber_service.rename_package(
        user=current_user,
        old_name=data.get("old_package_name") or "",
        new_name=data.get("new_package_name") or "",
        new_subfolder=data.get("target_subfolder") or "",
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@linkgrabber_api_bp.post("/packages/merge")
@login_required
def merge_packages():
    data = request.get_json(silent=True) or {}
    res = linkgrabber_service.merge_packages(
        user=current_user,
        item_ids=data.get("item_ids") or [],
        target_package_name=data.get("target_package_name") or "",
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@linkgrabber_api_bp.post("/packages/split-hoster")
@login_required
def split_package_by_hoster():
    data = request.get_json(silent=True) or {}
    res = linkgrabber_service.split_package_by_hoster(
        user=current_user,
        package_name=data.get("package_name") or "",
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@linkgrabber_api_bp.post("/packages/delete")
@login_required
def delete_package():
    data = request.get_json(silent=True) or {}
    res = linkgrabber_service.delete_package(
        user=current_user,
        package_name=data.get("package_name") or "",
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@linkgrabber_api_bp.post("/clear-duplicates")
@login_required
def clear_duplicates():
    res = linkgrabber_service.clear_duplicates(current_user)
    return jsonify(res)


@linkgrabber_api_bp.get("/rules")
@login_required
def list_rules():
    linkgrabber_service._ensure_user_rules_seeded(current_user.id)
    rules = (
        LinkGrabberRule.query.filter_by(user_id=current_user.id)
        .order_by(LinkGrabberRule.sort_order.asc(), LinkGrabberRule.id.asc())
        .all()
    )
    return jsonify({"ok": True, "rules": [r.to_dict() for r in rules]})


@linkgrabber_api_bp.post("/rules")
@login_required
def create_rule():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()[:120]
    if not name:
        return jsonify({"ok": False, "error": "Rule name is required."}), 400
    rtype = (data.get("rule_type") or "filter").strip().lower()
    if rtype not in ("filter", "packagizer"):
        rtype = "filter"
    faction = (data.get("filter_action") or "ignore").strip().lower()
    if faction not in ("ignore", "uncheck"):
        faction = "ignore"

    min_sz = data.get("min_size_bytes")
    max_sz = data.get("max_size_bytes")
    set_prio = data.get("set_priority")
    set_sel = data.get("set_selected")

    rule = LinkGrabberRule(
        user_id=current_user.id,
        name=name,
        rule_type=rtype,
        enabled=bool(data.get("enabled", True)),
        sort_order=int(data.get("sort_order") or 100),
        filename_pattern=(data.get("filename_pattern") or "").strip()[:200],
        hoster_pattern=(data.get("hoster_pattern") or "").strip()[:200],
        file_category=(data.get("file_category") or "").strip().lower()[:32],
        min_size_bytes=int(min_sz) if (min_sz is not None and str(min_sz).strip() != "") else None,
        max_size_bytes=int(max_sz) if (max_sz is not None and str(max_sz).strip() != "") else None,
        filter_action=faction,
        set_package_name=(data.get("set_package_name") or "").strip()[:200],
        set_subfolder=(data.get("set_subfolder") or "").strip()[:200],
        set_priority=int(set_prio) if (set_prio is not None and str(set_prio).strip() != "") else None,
        set_selected=(bool(set_sel) if set_sel is not None else None),
    )
    db.session.add(rule)
    db.session.commit()
    return jsonify({"ok": True, "rule": rule.to_dict()}), 201


@linkgrabber_api_bp.put("/rules/<int:rule_id>")
@login_required
def update_rule(rule_id: int):
    rule = LinkGrabberRule.query.filter_by(id=rule_id, user_id=current_user.id).first()
    if not rule:
        return jsonify({"ok": False, "error": "Rule not found."}), 404
    data = request.get_json(silent=True) or {}
    if "enabled" in data:
        rule.enabled = bool(data["enabled"])
    if "name" in data and (data["name"] or "").strip():
        rule.name = data["name"].strip()[:120]
    if "sort_order" in data:
        rule.sort_order = int(data["sort_order"] or 100)
    db.session.commit()
    return jsonify({"ok": True, "rule": rule.to_dict()})


@linkgrabber_api_bp.delete("/rules/<int:rule_id>")
@login_required
def delete_rule(rule_id: int):
    rule = LinkGrabberRule.query.filter_by(id=rule_id, user_id=current_user.id).first()
    if not rule:
        return jsonify({"ok": False, "error": "Rule not found."}), 404
    db.session.delete(rule)
    db.session.commit()
    return jsonify({"ok": True})


def _build_lg_extension_token(item: LinkGrabberItem) -> str:
    s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="tl-lg-captcha-ext-v1")
    return s.dumps({"item_id": item.id, "uid": item.user_id})


def _verify_lg_extension_token(token: str, expected_item_id: int) -> dict | None:
    if not token:
        return None
    s = URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="tl-lg-captcha-ext-v1")
    try:
        payload = s.loads(token, max_age=600)
    except (BadSignature, SignatureExpired):
        return None
    if int(payload.get("item_id", 0)) != int(expected_item_id):
        return None
    return payload


@linkgrabber_api_bp.get("/<int:item_id>/challenge")
@login_required
def get_lg_item_challenge(item_id: int):
    """Issues a signed Companion Extension challenge payload to human-verify a crawl-blocked webpage over Tor."""
    item = LinkGrabberItem.query.filter_by(id=item_id, user_id=current_user.id).first()
    if not item:
        return jsonify({"ok": False, "error": "Staged item not found."}), 404

    base_url = request.host_url.rstrip("/")
    req_host = (request.host or "127.0.0.1").split(":")[0]
    tor_cfg = tor_service.get_tor_settings()
    upstream_tor_ok = tor_service._check_tcp_reachable(
        tor_cfg["socks_host"], tor_cfg["socks_port"], timeout=0.4
    )
    bridge_ready = bool(tor_popup_bridge.is_running and upstream_tor_ok)
    note_clean = (item.status_note or "").replace("🛡️", "").strip()
    provider_label = "Cloudflare Security Check" if "cloudflare" in note_clean.lower() else "Webpage Security Verification"

    challenge = {
        "mode": "linkgrabber_crawl",
        "challenge_type": "widget",
        "item_id": item.id,
        "package_name": item.package_name,
        "source_url": item.url,
        "provider_label": provider_label,
        "prompt_text": (
            f"{note_clean or 'This webpage requested human verification before showing its links.'} "
            "Verify it inside the Tor-routed popup so TorLoader can extract all links into LinkGrabber."
        ),
        "extension_token": _build_lg_extension_token(item),
        "callback_url": f"{base_url}/api/linkgrabber/{item.id}/extension-complete",
        "rotate_url": f"{base_url}/api/linkgrabber/{item.id}/extension-rotate-tor",
        "tor_socks_host_hint": req_host,
        "bridge_running": bridge_ready,
        "tor_socks_port_hint": (
            tor_popup_bridge.port
            if tor_popup_bridge.is_running
            else Setting.get_int("tor_socks_port", 9050)
        ),
        "current_exit_ip": tor_popup_bridge.last_exit_ip or "",
    }
    return jsonify({"ok": True, "challenge": challenge})


@linkgrabber_api_bp.post("/<int:item_id>/extension-rotate-tor")
def extension_rotate_tor_for_lg(item_id: int):
    """Token-authenticated Tor exit rotation triggered from the Companion Extension popup."""
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    verified = _verify_lg_extension_token(token, expected_item_id=item_id)
    if not verified:
        return jsonify({"ok": False, "error": "Invalid or expired verification token."}), 403
    item = LinkGrabberItem.query.filter_by(id=item_id, user_id=int(verified.get("uid", 0))).first()
    if not item:
        return jsonify({"ok": False, "error": "Staged item not found."}), 404

    new_gen = tor_popup_bridge.bump_generation()
    res = tor_service.rotate_circuit()
    rag = res.get("rag_status") or ("GREEN" if res.get("is_tor") else "RED")
    if not res.get("socks_reachable") and rag == "RED":
        return jsonify({"ok": False, "error": res.get("message") or "Tor SOCKS5 proxy is unreachable."}), 503

    popup_iso_key = tor_popup_bridge.get_isolation_key()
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
        "rag_status": rag,
    })


@linkgrabber_api_bp.post("/<int:item_id>/extension-complete")
def extension_complete_lg_crawl(item_id: int):
    """
    Receives human-verified webpage HTML + session cookies from the TorLoader Companion Extension
    for a crawl-blocked LinkGrabber item and replaces the placeholder with all extracted links.
    """
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    verified = _verify_lg_extension_token(token, expected_item_id=item_id)
    if not verified:
        return jsonify({"ok": False, "error": "Invalid or expired verification handoff token."}), 403

    uid = int(verified.get("uid", 0))
    user = db.session.get(User, uid)
    item = LinkGrabberItem.query.filter_by(id=item_id, user_id=uid).first()
    if not user or not item:
        return jsonify({"ok": False, "error": "Staged item not found."}), 404

    res = linkgrabber_service.complete_extension_page_crawl(
        user=user,
        item=item,
        page_html=str(data.get("page_html") or ""),
        page_url=str(data.get("page_url") or item.url or ""),
        cookies_header=str(data.get("cookies") or ""),
        user_agent=str(data.get("user_agent") or ""),
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@linkgrabber_api_bp.get("/local-clipboard")
@login_required
def local_os_clipboard():
    """Returns native OS clipboard text ONLY when server and browser run on the same localhost desktop."""
    if not _is_direct_loopback_request():
        return jsonify({"ok": True, "supported": False, "text": ""})
    text = read_local_os_clipboard()
    return jsonify({"ok": True, "supported": True, "text": text[:65536]})


@linkgrabber_api_bp.post("/clip-push")
def remote_agent_clip_push():
    """Token-authenticated endpoint used by the optional Windows/Desktop background clipboard helper."""
    data = request.get_json(silent=True) or {}
    token = request.headers.get("X-Clipboard-Token") or data.get("token") or ""
    user = _verify_clipboard_token(token)
    if not user:
        return jsonify({"ok": False, "error": "Invalid or expired clipboard token."}), 401
    if not user.clipboard_monitor:
        return jsonify({"ok": True, "ignored": True, "message": "Clipboard Monitor is currently toggled OFF in Web UI."})

    raw_text = data.get("urls") or data.get("text") or ""
    staged = linkgrabber_service.stage_links(
        user=user,
        raw_text=raw_text,
        probe_online=True,
        auto_start=bool(user.clipboard_autostart),
    )
    return jsonify(staged)


@linkgrabber_api_bp.get("/clipboard-watcher.ps1")
@login_required
def download_windows_clipboard_watcher():
    """Downloads a lightweight zero-dependency Windows PowerShell background clipboard watcher for remote LAN servers."""
    token = _build_clipboard_token(current_user)
    base_url = request.host_url.rstrip("/")
    script = f"""# TorLoader Background Clipboard Watcher for user '{current_user.username}'
# Watches your Windows clipboard in the background (even while browser is minimized or over plain HTTP LAN)
# and sends newly copied URLs directly to {base_url}. Press Ctrl+C in this window anytime to stop.
$ServerUrl = "{base_url}/api/linkgrabber/clip-push"
$Token = "{token}"
$LastClip = ""
Write-Host "🧅 TorLoader Clipboard Watcher active for '{current_user.username}' -> $ServerUrl" -ForegroundColor Green
while ($true) {{
    try {{
        $Clip = Get-Clipboard -Raw -ErrorAction SilentlyContinue
        if ($Clip -and $Clip -ne $LastClip) {{
            $LastClip = $Clip
            if ($Clip -match 'https?://[^\\s<>"'']+') {{
                $Body = @{{ text = $Clip }} | ConvertTo-Json -Compress
                $Resp = Invoke-RestMethod -Uri $ServerUrl -Method Post -ContentType "application/json; charset=utf-8" -Headers @{{ "X-Clipboard-Token" = $Token }} -Body ([System.Text.Encoding]::UTF8.GetBytes($Body)) -TimeoutSec 25
                if ($Resp.added_count -gt 0 -or $Resp.package_count -gt 0) {{
                    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Staged copied link(s) in TorLoader!" -ForegroundColor Cyan
                }}
            }}
        }}
    }} catch {{}}
    Start-Sleep -Milliseconds 1200
}}
"""
    return Response(
        script,
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="torloader-clipboard-watcher.ps1"'},
    )

