"""
TorLoader - Transfers / SFTP & Completed Vault REST API
Provides the dual-pane file commander backend:
1. Left Pane: Local Completed Files Vault (browse, mkdir, delete/remove, Save to Device,
   stream folder as .zip, manual archive extract) strictly sandboxed per user (with Admin user selector).
2. Right Pane: Remote SFTP / SSH / FTPS / FTP server browser, saved encrypted profiles,
   live Tor vs. LAN routing indicator, and background remote upload jobs.
"""
from flask import Blueprint, after_this_request, jsonify, request, send_file
from flask_login import current_user, login_required

from app.extensions import db
from app.models.transfer_profile import (
    RemoteTransferJob,
    TransferAutomationLog,
    TransferAutomationRule,
    TransferProfile,
)
from app.models.user import User
from app.services.archive_service import extract_archive, is_extractable_archive
from app.services.sftp_transfer_service import (
    create_remote_directory,
    list_remote_directory,
    resolve_connection_params,
    sftp_transfer_manager,
)
from app.services.storage_service import (
    build_zip_for_vault_path,
    create_vault_subfolder,
    delete_vault_entry,
    list_vault_directory,
    resolve_safe_user_path,
)
from app.services.tor_service import TorKillSwitchError, tor_service
from app.services.transfer_rules_service import finalize_deferred_deletions, record_automation_log

transfers_api_bp = Blueprint("transfers_api", __name__)


def _resolve_vault_owner() -> User:
    target_uid = request.args.get("user_id") or (request.get_json(silent=True) or {}).get("user_id")
    if current_user.is_admin and target_uid and str(target_uid).isdigit():
        u = db.session.get(User, int(target_uid))
        if u:
            return u
    return current_user


@transfers_api_bp.get("/vault")
@login_required
def list_vault():
    owner = _resolve_vault_owner()
    rel_path = request.args.get("path", "")
    try:
        listing = list_vault_directory(owner, rel_path=rel_path)
        return jsonify({"ok": True, "vault": listing})
    except (PermissionError, FileNotFoundError, ValueError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.post("/vault/mkdir")
@login_required
def vault_mkdir():
    owner = _resolve_vault_owner()
    data = request.get_json(silent=True) or {}
    parent_path = data.get("parent_path", "")
    folder_name = data.get("folder_name", "")
    try:
        res = create_vault_subfolder(owner, parent_path, folder_name)
        return jsonify({"ok": True, "created": res})
    except (PermissionError, FileNotFoundError, ValueError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.route("/vault", methods=["DELETE"])
@transfers_api_bp.post("/vault/delete")
@login_required
def vault_delete():
    owner = _resolve_vault_owner()
    data = request.get_json(silent=True) or {}
    rel_path = request.args.get("path") or data.get("rel_path") or ""
    if not rel_path:
        return jsonify({"ok": False, "error": "File or folder path is required."}), 400
    try:
        res = delete_vault_entry(owner, rel_path=rel_path)
        return jsonify({"ok": True, **res})
    except (PermissionError, FileNotFoundError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.get("/vault/download")
@login_required
def vault_download_file():
    owner = _resolve_vault_owner()
    rel_path = request.args.get("path", "")
    try:
        target = resolve_safe_user_path(owner, rel_path, must_exist=True)
        if target.is_dir():
            return jsonify({"ok": False, "error": "Use /vault/download-zip for directories."}), 400
        return send_file(target, as_attachment=True, download_name=target.name)
    except (PermissionError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@transfers_api_bp.get("/vault/download-zip")
@login_required
def vault_download_zip():
    owner = _resolve_vault_owner()
    rel_path = request.args.get("path", "")
    try:
        tmp_zip_path, zip_name = build_zip_for_vault_path(owner, rel_path=rel_path)

        @after_this_request
        def _cleanup_zip(response):
            try:
                tmp_zip_path.unlink(missing_ok=True)
            except OSError:
                pass
            return response

        return send_file(tmp_zip_path, as_attachment=True, download_name=zip_name, mimetype="application/zip")
    except (PermissionError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@transfers_api_bp.post("/vault/extract")
@login_required
def vault_extract_archive():
    owner = _resolve_vault_owner()
    data = request.get_json(silent=True) or {}
    rel_path = data.get("rel_path", "")
    extra_pw = data.get("password", "")
    try:
        target = resolve_safe_user_path(owner, rel_path, must_exist=True)
        if not target.is_file() or not is_extractable_archive(target.name):
            return jsonify({"ok": False, "error": "Selected item is not a supported archive."}), 400
        pws = ([extra_pw] if extra_pw else []) + owner.get_archive_passwords()
        res = extract_archive(target, dest_dir=None, passwords=pws)
        return jsonify(res), (200 if res.get("ok") else 400)
    except (PermissionError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


# =========================================================================
# REMOTE SFTP / SSH / FTPS / FTP COMMANDER & PROFILES
# =========================================================================

@transfers_api_bp.get("/routing-preview")
@login_required
def routing_preview():
    host = (request.args.get("host") or "").strip()
    if not host:
        return jsonify({"ok": True, "via_tor": True, "transport_label": "Traffic is routed through Tor"})
    try:
        routing = tor_service.evaluate_remote_transfer_routing(host)
        return jsonify({"ok": True, **routing})
    except TorKillSwitchError as exc:
        return jsonify(
            {
                "ok": False,
                "blocked": True,
                "via_tor": False,
                "transport_label": "Blocked by Strict Tor Kill-Switch",
                "error": str(exc),
            }
        )


@transfers_api_bp.get("/profiles")
@login_required
def list_profiles():
    profiles = (
        TransferProfile.query.filter_by(user_id=current_user.id)
        .order_by(TransferProfile.is_favorite.desc(), TransferProfile.auto_connect.desc(), TransferProfile.name.asc())
        .all()
    )
    return jsonify({"ok": True, "profiles": [p.to_dict() for p in profiles]})


@transfers_api_bp.post("/profiles")
@login_required
def save_profile():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    host = (data.get("host") or "").strip()
    protocol = (data.get("protocol") or "sftp").strip().lower()
    if not name or not host:
        return jsonify({"ok": False, "error": "Target name and host are required."}), 400
    if protocol not in ("sftp", "ftps", "ftp"):
        return jsonify({"ok": False, "error": "Invalid protocol."}), 400

    prof_id = data.get("id")
    if prof_id:
        prof = TransferProfile.query.filter_by(id=int(prof_id), user_id=current_user.id).first()
        if not prof:
            return jsonify({"ok": False, "error": "Saved target not found."}), 404
    else:
        prof = TransferProfile(user_id=current_user.id, name=name, host=host)
        db.session.add(prof)

    base_path = (data.get("remote_base_path") or ".").strip()[:512] or "."
    prof.name = name[:120]
    prof.protocol = protocol
    prof.host = host[:255]
    prof.port = int(data.get("port") or (22 if protocol == "sftp" else 21))
    prof.username = (data.get("username") or "").strip()[:128]
    prof.auth_type = (data.get("auth_type") or "password").strip()
    prof.remote_base_path = base_path
    prof.last_remote_path = base_path
    if "is_favorite" in data:
        prof.is_favorite = bool(data["is_favorite"])
    else:
        prof.is_favorite = True

    if "auto_connect" in data:
        want_auto = bool(data["auto_connect"])
        if want_auto:
            TransferProfile.query.filter_by(user_id=current_user.id).update({"auto_connect": False})
        prof.auto_connect = want_auto

    if data.get("password"):
        prof.set_password(data["password"])
    if data.get("private_key"):
        prof.set_private_key(data["private_key"])

    db.session.commit()
    return jsonify({"ok": True, "profile": prof.to_dict()})


@transfers_api_bp.post("/profiles/<int:prof_id>/favorite")
@login_required
def toggle_profile_favorite(prof_id: int):
    prof = TransferProfile.query.filter_by(id=prof_id, user_id=current_user.id).first()
    if not prof:
        return jsonify({"ok": False, "error": "Saved target not found."}), 404
    data = request.get_json(silent=True) or {}
    if "is_favorite" in data:
        prof.is_favorite = bool(data["is_favorite"])
    if "auto_connect" in data:
        want_auto = bool(data["auto_connect"])
        if want_auto:
            TransferProfile.query.filter_by(user_id=current_user.id).update({"auto_connect": False})
        prof.auto_connect = want_auto
    db.session.commit()
    return jsonify({"ok": True, "profile": prof.to_dict()})


@transfers_api_bp.delete("/profiles/<int:prof_id>")
@login_required
def delete_profile(prof_id: int):
    prof = TransferProfile.query.filter_by(id=prof_id, user_id=current_user.id).first()
    if not prof:
        return jsonify({"ok": False, "error": "Profile not found."}), 404
    db.session.delete(prof)
    db.session.commit()
    return jsonify({"ok": True})


@transfers_api_bp.post("/remote/list")
@login_required
def remote_list():
    data = request.get_json(silent=True) or {}
    try:
        params = resolve_connection_params(current_user, data)
        remote_path = data.get("remote_path") or params.get("remote_base_path") or "."
        res = list_remote_directory(params, remote_path=remote_path)
        prof_id = data.get("profile_id")
        if prof_id:
            prof = TransferProfile.query.filter_by(id=int(prof_id), user_id=current_user.id).first()
            if prof and res.get("current_path"):
                prof.last_remote_path = str(res["current_path"])[:512]
                db.session.commit()
        return jsonify(res)
    except TorKillSwitchError as exc:
        return jsonify({"ok": False, "error": str(exc), "killswitch": True}), 503
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.post("/remote/mkdir")
@login_required
def remote_mkdir():
    data = request.get_json(silent=True) or {}
    remote_dir_path = (data.get("remote_dir_path") or "").strip()
    if not remote_dir_path:
        return jsonify({"ok": False, "error": "Remote directory path is required."}), 400
    try:
        params = resolve_connection_params(current_user, data)
        res = create_remote_directory(params, remote_dir_path=remote_dir_path)
        return jsonify(res)
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.post("/remote/upload")
@login_required
def remote_upload():
    owner = _resolve_vault_owner()
    data = request.get_json(silent=True) or {}
    local_rel_path = (data.get("local_rel_path") or "").strip()
    remote_dest_dir = (data.get("remote_dest_dir") or "/").strip()
    if not local_rel_path:
        return jsonify({"ok": False, "error": "Select a completed local file or folder to transfer."}), 400
    try:
        params = resolve_connection_params(current_user, data)
        job = sftp_transfer_manager.enqueue_upload(
            user=owner,
            params=params,
            local_rel_path=local_rel_path,
            remote_dest_dir=remote_dest_dir,
        )
        return jsonify({"ok": True, "job": job.to_dict()})
    except TorKillSwitchError as exc:
        return jsonify({"ok": False, "error": str(exc), "killswitch": True}), 503
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@transfers_api_bp.get("/jobs")
@login_required
def list_transfer_jobs():
    jobs = (
        RemoteTransferJob.query.filter_by(user_id=current_user.id)
        .order_by(RemoteTransferJob.id.desc())
        .limit(30)
        .all()
    )
    return jsonify({"ok": True, "jobs": [j.to_dict() for j in jobs]})


@transfers_api_bp.post("/jobs/<int:job_id>/cancel")
@login_required
def cancel_transfer_job(job_id: int):
    job = RemoteTransferJob.query.filter_by(id=job_id, user_id=current_user.id).first()
    if not job:
        return jsonify({"ok": False, "error": "Transfer job not found."}), 404
    sftp_transfer_manager.cancel_job(job.id)
    if job.status in ("queued", "transferring"):
        job.status = "cancelled"
        job.speed_bps = 0
        job.error_message = "Transfer cancelled by user."
        db.session.commit()
        if job.rule_id:
            record_automation_log(
                job.user_id,
                "warning",
                f"Rule '{job.rule_name}' transfer cancelled by user for '{job.local_rel_path}'.",
                rule_id=job.rule_id,
                rule_name=job.rule_name,
                job_id=job.id,
                local_rel_path=job.local_rel_path,
                target_label=f"{job.protocol}://{job.host}:{job.port}{job.remote_path}",
            )
        finalize_deferred_deletions(job.user_id, job.id)
    return jsonify({"ok": True, "job": job.to_dict()})


@transfers_api_bp.post("/jobs/clear")
@login_required
def clear_finished_jobs():
    deleted = (
        RemoteTransferJob.query.filter_by(user_id=current_user.id)
        .filter(RemoteTransferJob.status.in_(["completed", "error", "cancelled"]))
        .delete(synchronize_session=False)
    )
    db.session.commit()
    return jsonify({"ok": True, "deleted_count": deleted})


# =========================================================================
# POST-DOWNLOAD AUTOMATION RULES & PERSISTENT LOGS
# =========================================================================

_ALLOWED_RULE_CATEGORIES = {"", "archive", "video", "audio", "image", "document", "executable", "other"}


def _parse_optional_bytes(val) -> int | None:
    if val is None or val == "":
        return None
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return None
    return max(0, parsed)


def _apply_rule_payload(rule: TransferAutomationRule, data: dict, user: User) -> tuple[bool, str]:
    name = (data.get("name") or "").strip()
    if not name:
        return False, "Rule name is required."
    scope = (data.get("trigger_scope") or "item").strip().lower()
    if scope not in ("item", "package"):
        return False, "Trigger scope must be 'item' or 'package'."

    raw_prof_id = data.get("profile_id")
    if not raw_prof_id or not str(raw_prof_id).isdigit():
        return False, "Select a saved Favourite remote server profile."
    prof = TransferProfile.query.filter_by(id=int(raw_prof_id), user_id=user.id).first()
    if not prof:
        return False, "Selected remote server profile not found."

    category = (data.get("file_category") or "").strip().lower()
    if category not in _ALLOWED_RULE_CATEGORIES:
        return False, "Unsupported file category."

    remote_dest_dir = (data.get("remote_dest_dir") or "/").replace("\x00", "").strip() or "/"
    min_bytes = _parse_optional_bytes(data.get("min_size_bytes"))
    max_bytes = _parse_optional_bytes(data.get("max_size_bytes"))
    if min_bytes is not None and max_bytes is not None and max_bytes < min_bytes:
        return False, "Max size must be greater than or equal to Min size."

    try:
        priority = int(data.get("priority") if data.get("priority") not in (None, "") else 100)
    except (TypeError, ValueError):
        priority = 100

    rule.name = name[:140]
    rule.enabled = bool(data.get("enabled", True))
    rule.priority = max(0, min(9999, priority))
    rule.trigger_scope = scope
    rule.filename_pattern = ((data.get("filename_pattern") or "").strip()[:255]) if scope == "item" else ""
    rule.package_pattern = (data.get("package_pattern") or "").strip()[:255]
    rule.file_category = category if scope == "item" else ""
    rule.min_size_bytes = min_bytes
    rule.max_size_bytes = max_bytes
    rule.profile_id = prof.id
    rule.remote_dest_dir = remote_dest_dir[:512]
    rule.preserve_subfolder = bool(data.get("preserve_subfolder", False)) if scope == "item" else False
    rule.delete_local_after_transfer = bool(data.get("delete_local_after_transfer", False))
    rule.cleanup_empty_parent = bool(data.get("cleanup_empty_parent", True))
    return True, ""


@transfers_api_bp.get("/rules")
@login_required
def list_transfer_rules():
    rules = (
        TransferAutomationRule.query.filter_by(user_id=current_user.id)
        .order_by(TransferAutomationRule.priority.asc(), TransferAutomationRule.id.asc())
        .all()
    )
    return jsonify({"ok": True, "rules": [r.to_dict() for r in rules]})


@transfers_api_bp.post("/rules")
@login_required
def create_transfer_rule():
    data = request.get_json(silent=True) or {}
    rule = TransferAutomationRule(user_id=current_user.id, name="", profile_id=0)
    ok, err = _apply_rule_payload(rule, data, current_user)
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    db.session.add(rule)
    db.session.commit()
    return jsonify({"ok": True, "rule": rule.to_dict()}), 201


@transfers_api_bp.put("/rules/<int:rule_id>")
@login_required
def update_transfer_rule(rule_id: int):
    rule = TransferAutomationRule.query.filter_by(id=rule_id, user_id=current_user.id).first()
    if not rule:
        return jsonify({"ok": False, "error": "Automation rule not found."}), 404
    data = request.get_json(silent=True) or {}
    # Allow lightweight partial enabled toggle without re-sending all fields
    if set(data.keys()) <= {"enabled"} and "enabled" in data:
        rule.enabled = bool(data["enabled"])
        db.session.commit()
        return jsonify({"ok": True, "rule": rule.to_dict()})

    merged = rule.to_dict()
    merged.update(data)
    ok, err = _apply_rule_payload(rule, merged, current_user)
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    db.session.commit()
    return jsonify({"ok": True, "rule": rule.to_dict()})


@transfers_api_bp.delete("/rules/<int:rule_id>")
@login_required
def delete_transfer_rule(rule_id: int):
    rule = TransferAutomationRule.query.filter_by(id=rule_id, user_id=current_user.id).first()
    if not rule:
        return jsonify({"ok": False, "error": "Automation rule not found."}), 404
    db.session.delete(rule)
    db.session.commit()
    return jsonify({"ok": True})


@transfers_api_bp.get("/rules/logs")
@login_required
def list_transfer_rule_logs():
    level = (request.args.get("level") or "").strip().lower()
    q = TransferAutomationLog.query.filter_by(user_id=current_user.id)
    if level in ("info", "warning", "error"):
        q = q.filter_by(level=level)
    logs = q.order_by(TransferAutomationLog.id.desc()).limit(60).all()
    error_count = TransferAutomationLog.query.filter_by(user_id=current_user.id, level="error").count()
    return jsonify({"ok": True, "logs": [entry.to_dict() for entry in logs], "error_count": error_count})


@transfers_api_bp.delete("/rules/logs")
@login_required
def clear_transfer_rule_logs():
    deleted = TransferAutomationLog.query.filter_by(user_id=current_user.id).delete(synchronize_session=False)
    TransferAutomationRule.query.filter_by(user_id=current_user.id).update(
        {"last_error": "", "last_error_at": None},
        synchronize_session=False,
    )
    db.session.commit()
    return jsonify({"ok": True, "deleted_count": deleted})
