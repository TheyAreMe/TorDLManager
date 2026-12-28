"""
TorLoader - Tor Network Status, Active RAG Connection Test & NEWNYM Endpoints
"""
from flask import Blueprint, jsonify
from flask_login import login_required

from app.models.transfer_profile import TorAudit
from app.routes import admin_required
from app.services.tor_service import tor_service

tor_api_bp = Blueprint("tor_api", __name__)


@tor_api_bp.get("/status")
@login_required
def get_status():
    status = tor_service.probe_tor_connection(force=False, trigger="auto")
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.post("/test")
@login_required
def test_connection():
    status = tor_service.probe_tor_connection(force=True, trigger="manual_test")
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.post("/newnym")
@login_required
@admin_required
def rotate_newnym():
    status = tor_service.rotate_circuit_newnym()
    return jsonify({"ok": True, "tor": status})


@tor_api_bp.get("/audits")
@login_required
def list_audits():
    audits = TorAudit.query.order_by(TorAudit.id.desc()).limit(25).all()
    return jsonify({"ok": True, "audits": [a.to_dict() for a in audits]})
