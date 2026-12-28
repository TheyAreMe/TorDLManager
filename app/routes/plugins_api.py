"""
TorLoader - Plugin Manager & Community Hoster Templates REST API
Standard users receive read-only plugin capabilities and can view/export community templates;
Admins can toggle, reprioritize, configure options, manage shared fallback Debrid/OCH secrets,
hot-reload plugins, and create/import/edit/test/delete declarative Community Hoster Templates.
"""
import json
from flask import Blueprint, Response, jsonify, request
from flask_login import current_user, login_required

from app.extensions import db
from app.models.plugin_config import PluginConfig
from app.plugins.template_engine import DeclarativeTemplatePlugin
from app.plugins.template_schema import (
    PLUGIN_ID_RE,
    STARTER_TEMPLATE_BLUEPRINTS,
    VALID_CATEGORIES,
    VALID_TEMPLATE_TYPES,
    get_templates_dir,
    validate_and_normalize_template,
)
from app.routes import admin_required
from app.services.plugin_manager import plugin_manager
from app.services.tor_service import TorKillSwitchError, tor_service

plugins_api_bp = Blueprint("plugins_api", __name__)


@plugins_api_bp.get("/")
@login_required
def get_plugins():
    plugins = plugin_manager.list_plugins(is_admin=current_user.is_admin)
    return jsonify({"ok": True, "plugins": plugins, "can_manage": current_user.is_admin})


@plugins_api_bp.put("/<plugin_id>")
@login_required
@admin_required
def update_plugin(plugin_id: str):
    data = request.get_json(silent=True) or {}
    row = db.session.get(PluginConfig, plugin_id)
    if row is None:
        return jsonify({"ok": False, "error": f"Plugin '{plugin_id}' not found."}), 404

    if "enabled" in data:
        if plugin_id == "direct_http" and not bool(data["enabled"]):
            return jsonify({"ok": False, "error": "Core fallback plugin direct_http cannot be disabled."}), 400
        row.enabled = bool(data["enabled"])

    if "priority" in data:
        try:
            row.priority = max(1, min(100, int(data["priority"])))
        except (TypeError, ValueError):
            pass

    if "config" in data and isinstance(data["config"], dict):
        merged = row.get_config()
        merged.update(data["config"])
        row.set_config(merged)

    if "shared_secrets" in data and isinstance(data["shared_secrets"], dict):
        existing_secrets = row.get_shared_secrets()
        for k, val in data["shared_secrets"].items():
            if val == "__CLEAR__":
                existing_secrets.pop(k, None)
            elif val is not None and str(val).strip() != "":
                existing_secrets[k] = str(val).strip()
        row.set_shared_secrets(existing_secrets)

    db.session.commit()
    return jsonify({"ok": True, "plugins": plugin_manager.list_plugins(is_admin=True)})


@plugins_api_bp.post("/reload")
@login_required
@admin_required
def reload_plugins():
    summary = plugin_manager.discover_and_sync()
    return jsonify(
        {
            "ok": True,
            "summary": summary,
            "plugins": plugin_manager.list_plugins(is_admin=True),
        }
    )


@plugins_api_bp.post("/debrid/sync-hosts")
@login_required
@admin_required
def sync_debrid_hosts():
    """Actively refreshes supported Debrid hoster domains over Tor SOCKS5h."""
    try:
        session, _ = tor_service.build_http_session(isolation_key="debrid_hosts_sync")
    except TorKillSwitchError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503

    try:
        plugin = plugin_manager.get_plugin("debrid_multihoster")
        ctx = plugin_manager.build_context(user_id=current_user.id, plugin_id="debrid_multihoster")
        domains = plugin.sync_supported_domains(session, ctx, force=True)
    finally:
        session.close()
    return jsonify(
        {
            "ok": True,
            "domain_count": len(domains),
            "domains": domains[:120],
            "plugins": plugin_manager.list_plugins(is_admin=True),
        }
    )


# =========================================================================
# COMMUNITY DECLARATIVE HOSTER TEMPLATES API
# =========================================================================

@plugins_api_bp.get("/templates/presets")
@login_required
def get_template_presets():
    return jsonify(
        {
            "ok": True,
            "presets": STARTER_TEMPLATE_BLUEPRINTS,
            "template_types": list(VALID_TEMPLATE_TYPES),
            "categories": list(VALID_CATEGORIES),
        }
    )


def _save_normalized_template(normalized: dict) -> dict:
    tpl_dir = get_templates_dir()
    pid = normalized["plugin_id"]
    target_path = tpl_dir / f"{pid}.json"
    target_path.write_text(json.dumps(normalized, indent=2), encoding="utf-8")

    # Sync priority if PluginConfig row already exists
    row = db.session.get(PluginConfig, pid)
    if row is not None:
        row.priority = normalized["priority"]
        db.session.commit()

    summary = plugin_manager.discover_and_sync()
    return summary


@plugins_api_bp.post("/templates")
@login_required
@admin_required
def save_community_template():
    data = request.get_json(silent=True) or {}
    raw_manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else data
    try:
        normalized = validate_and_normalize_template(raw_manifest)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    summary = _save_normalized_template(normalized)
    return jsonify(
        {
            "ok": True,
            "manifest": normalized,
            "summary": summary,
            "plugins": plugin_manager.list_plugins(is_admin=True),
        }
    )


@plugins_api_bp.post("/templates/import")
@login_required
@admin_required
def import_community_template():
    raw_manifest = None

    if "file" in request.files and request.files["file"]:
        uploaded = request.files["file"]
        raw_bytes = uploaded.read(256 * 1024)  # 256 KB strict cap
        try:
            raw_manifest = json.loads(raw_bytes.decode("utf-8", errors="strict"))
        except Exception as exc:
            return jsonify({"ok": False, "error": f"Invalid UTF-8 JSON file: {exc}"}), 400
    else:
        data = request.get_json(silent=True) or {}
        if isinstance(data.get("manifest"), dict):
            raw_manifest = data["manifest"]
        elif isinstance(data.get("manifest_json"), str):
            try:
                raw_manifest = json.loads(data["manifest_json"])
            except Exception as exc:
                return jsonify({"ok": False, "error": f"Invalid JSON syntax: {exc}"}), 400
        elif isinstance(data, dict) and data.get("plugin_id"):
            raw_manifest = data

    if not isinstance(raw_manifest, dict):
        return jsonify({"ok": False, "error": "Please upload a valid .json template file or provide a JSON manifest."}), 400

    try:
        normalized = validate_and_normalize_template(raw_manifest)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    summary = _save_normalized_template(normalized)
    return jsonify(
        {
            "ok": True,
            "manifest": normalized,
            "summary": summary,
            "plugins": plugin_manager.list_plugins(is_admin=True),
        }
    )


@plugins_api_bp.get("/templates/<plugin_id>/export")
@login_required
def export_community_template(plugin_id: str):
    pid = (plugin_id or "").strip().lower()
    if not PLUGIN_ID_RE.match(pid):
        return jsonify({"ok": False, "error": "Invalid template plugin_id."}), 400

    target_path = get_templates_dir() / f"{pid}.json"
    if not target_path.exists():
        return jsonify({"ok": False, "error": f"Community template '{pid}' not found."}), 404

    content = target_path.read_text(encoding="utf-8")
    return Response(
        content,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{pid}.json"'},
    )


@plugins_api_bp.delete("/templates/<plugin_id>")
@login_required
@admin_required
def delete_community_template(plugin_id: str):
    pid = (plugin_id or "").strip().lower()
    if not PLUGIN_ID_RE.match(pid):
        return jsonify({"ok": False, "error": "Invalid template plugin_id."}), 400

    target_path = get_templates_dir() / f"{pid}.json"
    existed = False
    if target_path.exists():
        target_path.unlink()
        existed = True

    row = db.session.get(PluginConfig, pid)
    if row is not None:
        db.session.delete(row)
        db.session.commit()
        existed = True

    if not existed:
        return jsonify({"ok": False, "error": f"Community template '{pid}' not found."}), 404

    summary = plugin_manager.discover_and_sync()
    return jsonify(
        {
            "ok": True,
            "summary": summary,
            "plugins": plugin_manager.list_plugins(is_admin=True),
        }
    )


@plugins_api_bp.post("/templates/test")
@login_required
@admin_required
def test_community_template():
    """Live dry-run tester: validates manifest, tests URL match/captures, and optionally probes over Tor."""
    data = request.get_json(silent=True) or {}
    raw_manifest = data.get("manifest")
    test_url = (data.get("test_url") or "").strip()
    run_probe = bool(data.get("run_probe", True))

    if not isinstance(raw_manifest, dict):
        return jsonify({"ok": False, "error": "A JSON 'manifest' object is required."}), 400
    if not test_url:
        return jsonify({"ok": False, "error": "Please enter a test URL to evaluate."}), 400

    try:
        plugin = DeclarativeTemplatePlugin(raw_manifest)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    ctx = plugin_manager.build_context(user_id=current_user.id, plugin_id=plugin.plugin_id)
    matched = plugin.can_handle(test_url, ctx)
    captures = plugin.extract_captures(test_url)

    result = {
        "ok": True,
        "plugin_id": plugin.plugin_id,
        "matched": matched,
        "captures": captures,
        "probed": False,
        "links": [],
        "probe_error": "",
    }

    if matched and run_probe:
        session = None
        try:
            session, _ = tor_service.build_http_session(isolation_key="tpl_test")
            links = plugin.probe(test_url, session, ctx)
            result["probed"] = True
            result["links"] = [
                {
                    "url": l.url,
                    "resolved_url": l.resolved_url,
                    "filename": l.filename,
                    "file_size_bytes": l.file_size_bytes,
                    "availability": l.availability,
                    "package_name": l.package_name,
                    "status_note": l.status_note,
                }
                for l in links
            ]
        except TorKillSwitchError as exc:
            result["probe_error"] = str(exc)
        except Exception as exc:
            result["probe_error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass

    return jsonify(result)


_COVERAGE_CACHE: dict | None = None


@plugins_api_bp.get("/coverage")
@login_required
def get_hoster_coverage():
    """Returns current vs. planned filehoster and CAPTCHA verification coverage."""
    global _COVERAGE_CACHE
    if _COVERAGE_CACHE is None:
        from pathlib import Path

        cov_path = Path(__file__).resolve().parent.parent / "data" / "hoster_coverage.json"
        if not cov_path.is_file():
            return jsonify({"ok": False, "error": "Coverage dataset not available."}), 404
        _COVERAGE_CACHE = json.loads(cov_path.read_text(encoding="utf-8"))
    return jsonify({"ok": True, **_COVERAGE_CACHE})
