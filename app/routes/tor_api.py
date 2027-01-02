"""
TorLoader - Tor Network Status, Active RAG Connection Test, Subsystem Probes & NEWNYM Endpoints
"""
from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from app.models.transfer_profile import TorAudit
from app.routes import admin_required
from app.services.tor_service import SUBSYSTEM_BY_ID, SUBSYSTEM_DEFS, tor_service

tor_api_bp = Blueprint("tor_api", __name__)


@tor_api_bp.get("/status")
@login_required
def get_status():
    raw = tor_service.probe_tor_connection(force=False, trigger="auto")
    status = tor_service.apply_subsystem_overlay(raw, include_admin=current_user.is_admin)
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.post("/test")
@login_required
def test_connection():
    raw = tor_service.probe_tor_connection(force=True, trigger="manual_test")
    # Fast (<1ms) local check for the Extension Proxy Bridge (:9052) alongside the core probe
    tor_service.probe_subsystem("proxy_bridge", user_id=current_user.id)
    status = tor_service.apply_subsystem_overlay(raw, include_admin=current_user.is_admin)
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.post("/test-subsystem")
@login_required
def test_subsystem():
    data = request.get_json(silent=True) or {}
    sub = str(data.get("subsystem") or "").strip().lower()
    if not sub:
        return jsonify({"ok": False, "error": "Subsystem name is required."}), 400
    if sub == "updates" and not current_user.is_admin:
        return jsonify({"ok": False, "error": "Administrator access required."}), 403
    if sub != "all" and sub not in SUBSYSTEM_BY_ID:
        return jsonify({"ok": False, "error": f"Unknown subsystem '{sub}'."}), 400

    tested = []
    if sub == "all":
        for sdef in SUBSYSTEM_DEFS:
            if sdef["admin_only"] and not current_user.is_admin:
                continue
            tested.append(tor_service.probe_subsystem(sdef["id"], user_id=current_user.id))
    else:
        tested.append(tor_service.probe_subsystem(sub, user_id=current_user.id))

    raw = tor_service.probe_tor_connection(force=False, trigger="auto")
    status = tor_service.apply_subsystem_overlay(raw, include_admin=current_user.is_admin)
    return jsonify({"ok": True, "tested": tested, "tor": status})


@tor_api_bp.post("/newnym")
@login_required
@admin_required
def rotate_newnym():
    raw = tor_service.rotate_circuit_newnym()
    status = tor_service.apply_subsystem_overlay(raw, include_admin=True)
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.get("/audits")
@login_required
def list_audits():
    audits = TorAudit.query.order_by(TorAudit.id.desc()).limit(25).all()
    return jsonify({"ok": True, "audits": [a.to_dict() for a in audits]})
