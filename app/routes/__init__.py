"""TorLoader Routes Package"""
from functools import wraps
from flask import jsonify
from flask_login import current_user


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({"ok": False, "error": "Authentication required"}), 401
        if not current_user.is_admin:
            return jsonify({"ok": False, "error": "Administrator privileges required"}), 403
        return fn(*args, **kwargs)

    return wrapper
