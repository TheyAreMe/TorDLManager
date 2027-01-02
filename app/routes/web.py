"""
TorLoader - Single-Shell SPA Entry Routes & Unified Adaptive JSON Poller (/api/poll)
"""
from flask import Blueprint, current_app, jsonify, render_template, request
from flask_login import current_user, login_required

from app.extensions import db
from app.models.linkgrabber_item import LinkGrabberItem
from app.models.package import DownloadPackage
from app.models.transfer_profile import RemoteTransferJob, TorAudit, TransferProfile
from app.models.user import User
from app.routes.downloads_api import ACTIVE_PACKAGE_STATUSES
from app.services.challenge_service import challenge_store
from app.services.linkgrabber_service import linkgrabber_service
from app.services.storage_service import (
    get_host_disk_stats,
    get_user_quota_summary,
    prune_missing_completed_packages,
)
from app.services.tor_service import tor_service

web_bp = Blueprint("web", __name__)


@web_bp.route("/")
@web_bp.route("/downloads")
@web_bp.route("/linkgrabber")
@web_bp.route("/browser")
@web_bp.route("/transfers")
@web_bp.route("/settings")
@web_bp.route("/plugins")
def index():
    is_auth = current_user.is_authenticated
    user_dict = current_user.to_dict() if is_auth else None
    theme = current_user.theme if is_auth else "dark"
    return render_template(
        "base.html",
        app_name=current_app.config.get("APP_NAME", "TorLoader"),
        app_version=current_app.config.get("APP_VERSION", "1.0.0"),
        is_authenticated=is_auth,
        initial_user=user_dict,
        initial_theme=theme,
    )


@web_bp.get("/api/poll")
@login_required
def adaptive_poll():
    """
    Lightweight single-request JSON poller (1.5s active / 8s idle).
    Returns Tor RAG telemetry, active download queue, summary counters, and SFTP job status.
    """
    user_filter = request.args.get("user_id", "").strip()
    tor_raw = tor_service.probe_tor_connection(force=False, trigger="auto")
    tor_status = tor_service.apply_subsystem_overlay(tor_raw, include_admin=current_user.is_admin)

    pkg_query = DownloadPackage.query.filter(DownloadPackage.status.in_(ACTIVE_PACKAGE_STATUSES))
    completed_query = DownloadPackage.query.filter_by(status="completed")

    if current_user.is_admin and user_filter == "all":
        pass
    elif current_user.is_admin and user_filter.isdigit():
        pkg_query = pkg_query.filter(DownloadPackage.user_id == int(user_filter))
        completed_query = completed_query.filter(DownloadPackage.user_id == int(user_filter))
    else:
        pkg_query = pkg_query.filter(DownloadPackage.user_id == current_user.id)
        completed_query = completed_query.filter(DownloadPackage.user_id == current_user.id)

    active_pkgs = pkg_query.order_by(DownloadPackage.priority.desc(), DownloadPackage.id.desc()).all()
    pkgs_json = []
    for p in active_pkgs:
        pd = p.to_dict(include_items=True)
        if p.status == "waiting_captcha":
            pd["has_image_challenge"] = challenge_store.has_image_challenge(p.id)
        pkgs_json.append(pd)

    aggregate_speed_bps = sum(p["speed_bps"] for p in pkgs_json)
    downloading_count = sum(1 for p in pkgs_json if p["status"] in ("downloading", "extracting"))

    # Auto-prune any completed package history whose files were removed from the vault
    if current_user.is_admin and user_filter == "all":
        prune_missing_completed_packages(user=None)
    elif current_user.is_admin and user_filter.isdigit():
        target_u = db.session.get(User, int(user_filter))
        prune_missing_completed_packages(user=target_u)
    else:
        prune_missing_completed_packages(user=current_user)

    staged_count = LinkGrabberItem.query.filter_by(user_id=current_user.id).count()
    staged_prompts = [
        i.to_dict()
        for i in LinkGrabberItem.query.filter(
            LinkGrabberItem.user_id == current_user.id,
            LinkGrabberItem.availability.in_(["password_required", "captcha_required"]),
        )
        .order_by(LinkGrabberItem.id.desc())
        .limit(5)
        .all()
    ]
    completed_count = completed_query.count()

    recent_completed = [
        p.to_dict(include_items=False)
        for p in completed_query.order_by(
            DownloadPackage.completed_at.desc(), DownloadPackage.id.desc()
        )
        .limit(25)
        .all()
    ]
    # Also surface individually completed files from still-active multi-file packages
    # so they appear immediately in "Recently Completed (In Vault)" as soon as they finish.
    if len(recent_completed) < 25:
        existing_completed_names = {p["name"] for p in recent_completed}
        for pkg_dict in pkgs_json:
            for item in pkg_dict.get("items") or []:
                if item.get("status") == "completed" and len(recent_completed) < 25:
                    fname = item.get("filename") or ""
                    if fname and fname not in existing_completed_names:
                        existing_completed_names.add(fname)
                        recent_completed.append(
                            {
                                "id": item["id"],
                                "name": fname,
                                "total_bytes": item.get("total_bytes") or item.get("downloaded_bytes") or 0,
                                "transport_via_tor": item.get("transport_via_tor", True),
                                "transport_label": item.get("transport_label", "Traffic is routed through Tor"),
                                "completed_at": item.get("updated_at") or pkg_dict.get("created_at"),
                            }
                        )

    transfer_jobs = (
        RemoteTransferJob.query.filter_by(user_id=current_user.id)
        .order_by(RemoteTransferJob.id.desc())
        .limit(15)
        .all()
    )
    jobs_json = [j.to_dict() for j in transfer_jobs]
    active_transfers = sum(1 for j in jobs_json if j["status"] in ("queued", "transferring"))

    user_profiles = (
        TransferProfile.query.filter_by(user_id=current_user.id)
        .order_by(TransferProfile.auto_connect.desc(), TransferProfile.id.desc())
        .all()
    )
    auto_prof = next((p for p in user_profiles if p.auto_connect), None)
    last_job = jobs_json[0] if jobs_json else None
    sftp_summary = {
        "favorites_count": len(user_profiles),
        "active_transfers": active_transfers,
        "auto_connect_profile": (
            {
                "id": auto_prof.id,
                "name": auto_prof.name,
                "protocol": auto_prof.protocol,
                "host": auto_prof.host,
                "port": auto_prof.port,
                "last_remote_path": auto_prof.last_remote_path or auto_prof.remote_base_path or ".",
            }
            if auto_prof
            else None
        ),
        "last_job": (
            {
                "status": last_job["status"],
                "protocol": last_job["protocol"],
                "host": last_job["host"],
                "port": last_job["port"],
                "transport_via_tor": bool(last_job["transport_via_tor"]),
                "error_message": (last_job.get("error_message") or "")[:160],
                "completed_at": last_job.get("completed_at"),
            }
            if last_job
            else None
        ),
    }

    recent_tor_audits = [
        a.to_dict()
        for a in TorAudit.query.order_by(TorAudit.id.desc()).limit(12).all()
    ]

    crawl_status = linkgrabber_service.get_crawl_status(current_user.id)

    crawl_active = bool(crawl_status.get("active"))
    has_active_work = (
        any(p["status"] in ("queued", "downloading", "extracting", "waiting_cooldown") for p in pkgs_json)
        or active_transfers > 0
        or crawl_active
    )

    resp = {
        "ok": True,
        "has_active_work": has_active_work,
        "recommended_interval_ms": 600 if crawl_active else (1500 if has_active_work else 8000),
        "tor": tor_status,
        "tor_audits": recent_tor_audits,
        "crawl_status": crawl_status,
        "packages": pkgs_json,
        "staged_prompts": staged_prompts,
        "recent_completed": recent_completed,
        "transfer_jobs": jobs_json,
        "sftp_summary": sftp_summary,
        "summary": {
            "active_packages": len(pkgs_json),
            "downloading_packages": downloading_count,
            "aggregate_speed_bps": aggregate_speed_bps,
            "staged_links": staged_count,
            "completed_packages_total": completed_count,
            "active_remote_transfers": active_transfers,
        },
        "quota": get_user_quota_summary(current_user),
        "host_disk": get_host_disk_stats(),
    }

    if current_user.is_admin:
        from app.services.update_service import update_service

        update_service.maybe_schedule_check(current_app._get_current_object())
        resp["update_status"] = update_service.get_cached_status()
        resp["users_filter_list"] = [
            {"id": u.id, "username": u.username, "role": u.role}
            for u in User.query.order_by(User.username.asc()).all()
        ]

    return jsonify(resp)
