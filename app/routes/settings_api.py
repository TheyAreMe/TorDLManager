"""
TorLoader - Settings, Per-User Credential Vault & Admin User Directory REST API
Enforces strict separation:
- Standard users: personal theme, auto-extract, archive password list, personal Debrid/OCH vault.
- Admin only: Tor & Kill-Switch settings, Clearnet Override, LAN SFTP policy, global engine limits,
  and User Directory CRUD (create, disable, reset password, set quota, delete user).
"""
import shutil
from flask import Blueprint, Response, current_app, jsonify, request
from flask_login import current_user, login_required

from app.extensions import db
from app.models.plugin_config import UserCredential
from app.models.setting import DEFAULT_SETTINGS, INTERNAL_SETTING_KEYS, Setting
from app.models.user import User
from app.routes import admin_required
from app.services.crypto_service import encrypt_secret
from app.services.storage_service import (
    get_host_disk_stats,
    get_user_quota_summary,
    get_user_vault_root,
    rename_user_account,
)
from app.services.tor_service import tor_service

settings_api_bp = Blueprint("settings_api", __name__)

SUPPORTED_CREDENTIAL_PROVIDERS = [
    {"id": "youtube_cookies", "name": "YouTube / yt-dlp (Netscape cookies.txt)"},
    {"id": "real_debrid", "name": "Real-Debrid (API Token)"},
    {"id": "alldebrid", "name": "AllDebrid (API Key)"},
    {"id": "torbox", "name": "TorBox (API Key)"},
    {"id": "premiumize", "name": "Premiumize.me (API Key)"},
    {"id": "debrid_link", "name": "Debrid-Link (API Key)"},
    {"id": "xfilesharing", "name": "XFileSharingPro (API Key)"},
    {"id": "1fichier", "name": "1fichier (Premium API Key)"},
    {"id": "pixeldrain", "name": "Pixeldrain (API Key)"},
    {"id": "gofile", "name": "GoFile (Account Token)"},
    {"id": "nextcloud", "name": "Nextcloud / WebDAV Default Auth"},
    {"id": "rapidgator", "name": "Rapidgator Account"},
]


@settings_api_bp.get("/")
@login_required
def get_all_settings():
    from app.services.plugin_manager import plugin_manager

    creds = (
        UserCredential.query.filter_by(user_id=current_user.id)
        .order_by(UserCredential.provider.asc())
        .all()
    )
    providers = list(SUPPORTED_CREDENTIAL_PROVIDERS)
    known_ids = {p["id"] for p in providers}
    for tp in plugin_manager.get_template_credential_providers():
        if tp["id"] not in known_ids:
            providers.append(tp)
            known_ids.add(tp["id"])

    payload = {
        "ok": True,
        "personal": current_user.to_dict(include_archive_passwords=True),
        "quota": get_user_quota_summary(current_user),
        "credentials": [c.to_dict() for c in creds],
        "credential_providers": providers,
        "is_admin": current_user.is_admin,
    }
    if current_user.is_admin:
        payload["system"] = Setting.get_all_public_dict()
        payload["host_disk"] = get_host_disk_stats()
    return jsonify(payload)


@settings_api_bp.put("/personal")
@login_required
def update_personal_settings():
    data = request.get_json(silent=True) or {}
    if "theme" in data and data["theme"] in ("dark", "bright"):
        current_user.theme = data["theme"]
    if "auto_extract" in data:
        current_user.auto_extract = bool(data["auto_extract"])
    if "create_subfolders" in data:
        current_user.create_subfolders = bool(data["create_subfolders"])
    if "clipboard_monitor" in data:
        current_user.clipboard_monitor = bool(data["clipboard_monitor"])
    if "clipboard_autostart" in data:
        current_user.clipboard_autostart = bool(data["clipboard_autostart"])
    if "archive_passwords" in data:
        current_user.set_archive_passwords(data["archive_passwords"])

    db.session.commit()
    return jsonify({"ok": True, "personal": current_user.to_dict(include_archive_passwords=True)})


@settings_api_bp.post("/credentials")
@login_required
def save_user_credential():
    data = request.get_json(silent=True) or {}
    provider = (data.get("provider") or "").strip().lower()
    secret = (data.get("secret") or "").strip()
    if not provider:
        return jsonify({"ok": False, "error": "Provider is required."}), 400

    row = UserCredential.query.filter_by(user_id=current_user.id, provider=provider).first()
    if row is None:
        if not secret:
            return jsonify({"ok": False, "error": "API token or password is required."}), 400
        row = UserCredential(user_id=current_user.id, provider=provider)
        db.session.add(row)

    row.label = (data.get("label") or provider)[:120]
    row.account_username = (data.get("account_username") or "")[:160]
    row.host_domain = (data.get("host_domain") or "")[:200]
    if "enabled" in data:
        row.enabled = bool(data["enabled"])
    if secret:
        row.set_secret(secret)

    db.session.commit()
    creds = UserCredential.query.filter_by(user_id=current_user.id).all()
    return jsonify({"ok": True, "credentials": [c.to_dict() for c in creds]})


@settings_api_bp.delete("/credentials/<int:cred_id>")
@login_required
def delete_user_credential(cred_id: int):
    row = UserCredential.query.filter_by(id=cred_id, user_id=current_user.id).first()
    if not row:
        return jsonify({"ok": False, "error": "Credential entry not found."}), 404
    db.session.delete(row)
    db.session.commit()
    return jsonify({"ok": True})


# =========================================================================
# ADMIN-ONLY GLOBAL SYSTEM, TOR & USER DIRECTORY ENDPOINTS
# =========================================================================

@settings_api_bp.put("/system")
@login_required
@admin_required
def update_system_settings():
    data = request.get_json(silent=True) or {}
    tor_touched = False

    for key, (_, vtype) in DEFAULT_SETTINGS.items():
        if key in INTERNAL_SETTING_KEYS:
            continue
        if key in data:
            val = data[key]
            if key == "max_concurrent_downloads":
                val = max(1, min(8, int(val)))
            elif key in ("global_speed_limit_kbps", "default_user_quota_mb"):
                val = max(0, int(val))
            elif key in ("tor_socks_port", "tor_control_port"):
                val = max(1, min(65535, int(val)))
            elif key == "tor_high_latency_ms":
                iv = max(0, int(val))
                val = 0 if iv == 0 else max(1000, min(60000, iv))
            Setting.set_val(key, val, value_type=vtype)
            if key.startswith("tor_"):
                tor_touched = True

    if "tor_control_password" in data:
        raw_pw = data["tor_control_password"]
        if raw_pw == "__CLEAR__":
            Setting.set_val("tor_control_password_enc", "", value_type="str")
            tor_touched = True
        elif raw_pw:
            Setting.set_val("tor_control_password_enc", encrypt_secret(raw_pw), value_type="str")
            tor_touched = True

    if tor_touched:
        tor_service.invalidate_cache()

    from app.services.download_engine import download_engine
    download_engine.wake()

    return jsonify({"ok": True, "system": Setting.get_all_public_dict()})


@settings_api_bp.get("/users")
@login_required
@admin_required
def list_users():
    users = User.query.order_by(User.id.asc()).all()
    out = []
    for u in users:
        info = u.to_dict()
        info["storage"] = get_user_quota_summary(u)
        out.append(info)
    return jsonify({"ok": True, "users": out})


@settings_api_bp.post("/users")
@login_required
@admin_required
def create_user():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "user").strip().lower()
    quota_mb = max(0, int(data.get("quota_mb") or 0))

    if not username or len(username) < 2:
        return jsonify({"ok": False, "error": "Username must be at least 2 characters."}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "error": "Password must be at least 6 characters."}), 400
    if role not in ("admin", "user"):
        return jsonify({"ok": False, "error": "Role must be 'user' or 'admin'."}), 400

    if User.query.filter(db.func.lower(User.username) == username.lower()).first():
        return jsonify({"ok": False, "error": f"Username '{username}' already exists."}), 409

    u = User(username=username, role=role, quota_mb=quota_mb, is_active_account=True)
    u.set_password(password)
    db.session.add(u)
    db.session.commit()
    get_user_vault_root(u)

    return jsonify({"ok": True, "user": u.to_dict()}), 201


@settings_api_bp.put("/users/<int:uid>")
@login_required
@admin_required
def update_user(uid: int):
    u = db.session.get(User, uid)
    if not u:
        return jsonify({"ok": False, "error": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    if "username" in data and (data.get("username") or "").strip():
        ok, err = rename_user_account(u, data["username"])
        if not ok:
            return jsonify({"ok": False, "error": err}), 400
    if "quota_mb" in data:
        u.quota_mb = max(0, int(data["quota_mb"] or 0))
    if "is_active" in data:
        if u.id == current_user.id and not bool(data["is_active"]):
            return jsonify({"ok": False, "error": "You cannot deactivate your own active Admin account."}), 400
        u.is_active_account = bool(data["is_active"])
    if "role" in data and data["role"] in ("admin", "user"):
        if u.id == current_user.id and data["role"] != "admin":
            return jsonify({"ok": False, "error": "You cannot demote your own active Admin account."}), 400
        u.role = data["role"]
    if data.get("new_password"):
        if len(data["new_password"]) < 6:
            return jsonify({"ok": False, "error": "Password must be at least 6 characters."}), 400
        u.set_password(data["new_password"])

    db.session.commit()
    return jsonify({"ok": True, "user": u.to_dict()})


@settings_api_bp.delete("/users/<int:uid>")
@login_required
@admin_required
def delete_user(uid: int):
    u = db.session.get(User, uid)
    if not u:
        return jsonify({"ok": False, "error": "User not found."}), 404
    if u.id == current_user.id:
        return jsonify({"ok": False, "error": "You cannot delete your own active Admin account."}), 400

    purge_files = request.args.get("purge_files", "true").lower() in ("1", "true", "yes")
    vault_dir = get_user_vault_root(u)
    db.session.delete(u)
    db.session.commit()

    if purge_files and vault_dir.exists():
        shutil.rmtree(vault_dir, ignore_errors=True)

    return jsonify({"ok": True})


@settings_api_bp.get("/tls")
@login_required
@admin_required
def get_tls_settings():
    from app.services.tls_service import get_tls_status

    return jsonify({"ok": True, "tls": get_tls_status()})


@settings_api_bp.post("/tls/upload")
@login_required
@admin_required
def upload_tls_certificate():
    from app.services.tls_service import save_and_apply_custom_cert

    if request.content_type and "multipart/form-data" in request.content_type:
        cf = request.files.get("cert_file")
        kf = request.files.get("key_file")
        if not cf or not kf:
            return jsonify({"ok": False, "error": "Both certificate (.crt/.pem) and private key (.key) files are required."}), 400
        cert_pem = cf.read(256 * 1024 + 1)
        key_pem = kf.read(256 * 1024 + 1)
    else:
        data = request.get_json(silent=True) or {}
        cert_pem = (data.get("cert_pem") or "").encode("utf-8")
        key_pem = (data.get("key_pem") or "").encode("utf-8")

    try:
        res = save_and_apply_custom_cert(cert_pem, key_pem)
        return jsonify(res), (200 if res.get("ok") else 400)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@settings_api_bp.post("/tls/self-signed")
@login_required
@admin_required
def generate_tls_self_signed():
    from app.services.tls_service import generate_and_apply_self_signed

    data = request.get_json(silent=True) or {}
    hosts = (data.get("hosts") or "").strip()
    try:
        days = int(data.get("validity_days") or 3650)
    except (TypeError, ValueError):
        days = 3650
    res = generate_and_apply_self_signed(hosts, validity_days=days)
    return jsonify(res), (200 if res.get("ok") else 400)


@settings_api_bp.post("/tls/letsencrypt")
@login_required
@admin_required
def issue_tls_letsencrypt():
    from app.services.tls_service import issue_letsencrypt

    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip()
    email = (data.get("email") or "").strip()
    staging = bool(data.get("staging", True))
    method = (data.get("method") or "standalone").strip().lower()
    try:
        tls_port = int(data.get("tls_port") or 5443)
    except (TypeError, ValueError):
        tls_port = 5443
    res = issue_letsencrypt(domain, email, staging=staging, method=method, tls_port=tls_port)
    return jsonify(res), (200 if res.get("ok") else 400)


@settings_api_bp.post("/tls/renew")
@login_required
@admin_required
def renew_tls_letsencrypt():
    from app.services.tls_service import renew_letsencrypt

    res = renew_letsencrypt()
    return jsonify(res), (200 if res.get("ok") else 400)


@settings_api_bp.get("/tls/certificate.crt")
@login_required
@admin_required
def download_public_tls_cert():
    from app.services.tls_service import get_public_cert_bytes

    data, fname = get_public_cert_bytes()
    if not data:
        return jsonify({"ok": False, "error": "No TLS certificate found on server."}), 404
    return Response(
        data,
        mimetype="application/x-x509-ca-cert",
        headers={"Content-Disposition": f'attachment; filename="{fname or "torloader.crt"}"'},
    )


# =========================================================================
# ADMIN-ONLY GITHUB RELEASE UPDATE CHECKER & LIVE INSTALLER
# =========================================================================

@settings_api_bp.get("/updates/status")
@login_required
@admin_required
def get_update_status():
    from app.services.update_service import update_service

    return jsonify(
        {
            "ok": True,
            "update_status": update_service.get_cached_status(),
            "install_status": update_service.get_install_status(),
        }
    )


@settings_api_bp.post("/updates/check")
@login_required
@admin_required
def check_updates_now():
    from app.services.update_service import update_service

    st = update_service.check_for_updates(force=True)
    return jsonify(
        {
            "ok": True,
            "update_status": st,
            "install_status": update_service.get_install_status(),
        }
    )


@settings_api_bp.post("/updates/dismiss")
@login_required
@admin_required
def dismiss_update_version():
    from app.services.update_service import update_service

    data = request.get_json(silent=True) or {}
    version = str(data.get("version") or "").strip()
    st = update_service.dismiss_version(version)
    return jsonify({"ok": True, "update_status": st})


@settings_api_bp.post("/updates/install")
@login_required
@admin_required
def install_update_now():
    from app.services.update_service import update_service

    data = request.get_json(silent=True) or {}
    target_tag = str(data.get("tag_name") or "").strip()
    force_interrupt = bool(data.get("force_interrupt", False))
    ok, msg, ist = update_service.start_install(
        current_app._get_current_object(),
        target_tag=target_tag,
        force_interrupt=force_interrupt,
    )
    http_code = 202 if ok else (400 if "disabled inside" in msg.lower() else 409)
    return jsonify({"ok": ok, "message": msg, "error": ("" if ok else msg), "install_status": ist}), http_code


@settings_api_bp.get("/updates/install-status")
@login_required
@admin_required
def get_update_install_status():
    from app.services.update_service import update_service

    return jsonify(
        {
            "ok": True,
            "install_status": update_service.get_install_status(),
            "update_status": update_service.get_cached_status(),
        }
    )
