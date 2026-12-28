"""
TorLoader - Authentication & Session Endpoints
"""
import secrets
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import db
from app.models.user import ExtensionApiToken, User
from app.services.storage_service import rename_user_account

auth_bp = Blueprint("auth", __name__)

_EXT_LOGIN_LOCK = threading.Lock()
_EXT_LOGIN_FAILS: dict[tuple[str, str], list[float]] = defaultdict(list)
_EXT_LOGIN_WINDOW_SEC = 300.0
_EXT_LOGIN_MAX_FAILS = 10


def _ext_login_key(username: str) -> tuple[str, str]:
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
    return (ip, (username or "").strip().lower())


def _ext_login_is_rate_limited(key: tuple[str, str]) -> bool:
    now = time.monotonic()
    with _EXT_LOGIN_LOCK:
        recent = [ts for ts in _EXT_LOGIN_FAILS.get(key, []) if (now - ts) < _EXT_LOGIN_WINDOW_SEC]
        _EXT_LOGIN_FAILS[key] = recent
        return len(recent) >= _EXT_LOGIN_MAX_FAILS


def _ext_login_record_fail(key: tuple[str, str]) -> None:
    now = time.monotonic()
    with _EXT_LOGIN_LOCK:
        recent = [ts for ts in _EXT_LOGIN_FAILS.get(key, []) if (now - ts) < _EXT_LOGIN_WINDOW_SEC]
        recent.append(now)
        _EXT_LOGIN_FAILS[key] = recent


def _ext_login_clear_fails(key: tuple[str, str]) -> None:
    with _EXT_LOGIN_LOCK:
        _EXT_LOGIN_FAILS.pop(key, None)


def _extract_bearer_token() -> str:
    hdr = (request.headers.get("Authorization") or "").strip()
    if hdr.startswith("Bearer "):
        return hdr[7:].strip()
    return ""


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    remember = bool(data.get("remember", True))

    if not username or not password:
        return jsonify({"ok": False, "error": "Username and password are required."}), 400

    user = User.query.filter(db.func.lower(User.username) == username.lower()).first()
    if not user or not user.check_password(password):
        return jsonify({"ok": False, "error": "Invalid username or password."}), 401

    if not user.is_active_account:
        return jsonify({"ok": False, "error": "Account is disabled. Contact the Administrator."}), 403

    user.last_login_at = datetime.now(timezone.utc)
    db.session.commit()
    login_user(user, remember=remember)
    return jsonify({"ok": True, "user": user.to_dict()})


@auth_bp.post("/extension-login")
def extension_login():
    """Mints a revocable Bearer API token (SHA-256 hashed at rest) for the Companion Browser Extension."""
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    raw_label = (data.get("device_label") or "Browser Extension").strip()
    device_label = raw_label[:80] or "Browser Extension"

    if not username or not password:
        return jsonify({"ok": False, "error": "Username and password are required."}), 400

    rk = _ext_login_key(username)
    if _ext_login_is_rate_limited(rk):
        return jsonify({"ok": False, "error": "Too many failed attempts. Try again in 5 minutes."}), 429

    user = User.query.filter(db.func.lower(User.username) == username.lower()).first()
    if not user or not user.check_password(password):
        _ext_login_record_fail(rk)
        return jsonify({"ok": False, "error": "Invalid username or password."}), 401

    if not user.is_active_account:
        return jsonify({"ok": False, "error": "Account is disabled. Contact the Administrator."}), 403

    _ext_login_clear_fails(rk)
    raw_token = f"tl_ext_{secrets.token_urlsafe(32)}"
    now = datetime.now(timezone.utc)
    tok = ExtensionApiToken(
        user_id=user.id,
        label=device_label,
        token_prefix=f"{raw_token[:12]}…",
        token_hash=ExtensionApiToken.hash_token(raw_token),
        created_at=now,
        last_used_at=now,
    )
    user.last_login_at = now
    db.session.add(tok)
    db.session.commit()

    return jsonify({
        "ok": True,
        "token": raw_token,
        "token_id": tok.id,
        "server_version": current_app.config.get("APP_VERSION", "1.0.0"),
        "user": user.to_dict(),
    })


@auth_bp.post("/extension-logout")
@login_required
def extension_logout():
    raw_token = _extract_bearer_token()
    if raw_token.startswith("tl_ext_"):
        tok = ExtensionApiToken.query.filter_by(
            token_hash=ExtensionApiToken.hash_token(raw_token),
            user_id=current_user.id,
        ).first()
        if tok:
            db.session.delete(tok)
            db.session.commit()
    logout_user()
    return jsonify({"ok": True})


@auth_bp.get("/extension-tokens")
@login_required
def list_extension_tokens():
    if current_user.is_admin and request.args.get("all") == "1":
        rows = ExtensionApiToken.query.order_by(ExtensionApiToken.last_used_at.desc(), ExtensionApiToken.id.desc()).all()
    else:
        rows = (
            ExtensionApiToken.query.filter_by(user_id=current_user.id)
            .order_by(ExtensionApiToken.last_used_at.desc(), ExtensionApiToken.id.desc())
            .all()
        )
    return jsonify({"ok": True, "tokens": [t.to_dict() for t in rows]})


@auth_bp.delete("/extension-tokens/<int:token_id>")
@login_required
def revoke_extension_token(token_id: int):
    tok = db.session.get(ExtensionApiToken, token_id)
    if not tok:
        return jsonify({"ok": False, "error": "Extension token not found."}), 404
    if not current_user.is_admin and tok.user_id != current_user.id:
        return jsonify({"ok": False, "error": "Access denied."}), 403
    db.session.delete(tok)
    db.session.commit()
    return jsonify({"ok": True, "revoked_id": token_id})


@auth_bp.post("/logout")
@login_required
def logout():
    logout_user()
    return jsonify({"ok": True})


@auth_bp.get("/me")
def me():
    if not current_user.is_authenticated:
        return jsonify({"ok": True, "authenticated": False, "user": None})
    return jsonify({"ok": True, "authenticated": True, "user": current_user.to_dict()})


@auth_bp.post("/password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    current_pw = data.get("current_password") or ""
    new_pw = data.get("new_password") or ""

    if not current_user.check_password(current_pw):
        return jsonify({"ok": False, "error": "Current password is incorrect."}), 400
    if len(new_pw) < 6:
        return jsonify({"ok": False, "error": "New password must be at least 6 characters long."}), 400

    current_user.set_password(new_pw)
    db.session.commit()
    return jsonify({"ok": True, "message": "Password updated successfully."})


@auth_bp.post("/rename")
@login_required
def rename_self():
    data = request.get_json(silent=True) or {}
    ok, err = rename_user_account(current_user, data.get("username") or "")
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, "user": current_user.to_dict()})
