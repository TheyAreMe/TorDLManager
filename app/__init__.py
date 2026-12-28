"""
TorLoader - Flask Application Factory
Ensures runtime directories, SQLite WAL schema, default settings, initial admin user,
built-in plugin registry, and background Download/Transfer workers are safely initialized.
"""
import logging
from pathlib import Path
from flask import Flask
from sqlalchemy import text

from app.config import Config
from app.extensions import cors, db, login_manager, migrate


def _ensure_directories(app: Flask) -> None:
    for p in (
        Path(app.config["INSTANCE_DIR"]),
        Path(app.config["DOWNLOAD_STORAGE_DIR"]),
        Path(app.config["TEMP_STORAGE_DIR"]),
    ):
        p.mkdir(parents=True, exist_ok=True)
        gitkeep = p / ".gitkeep"
        if p.name in ("downloads", "temp") and not gitkeep.exists():
            try:
                gitkeep.write_text("", encoding="utf-8")
            except OSError:
                pass


def _ensure_schema_upgrades() -> None:
    """Self-healing column migrations for existing SQLite deployments."""
    try:
        alter_stmts = []
        tp_rows = db.session.execute(text("PRAGMA table_info(transfer_profiles)")).fetchall()
        if tp_rows:
            tp_cols = {r[1] for r in tp_rows}
            if "last_remote_path" not in tp_cols:
                alter_stmts.append("ALTER TABLE transfer_profiles ADD COLUMN last_remote_path VARCHAR(512) NOT NULL DEFAULT '.'")
            if "is_favorite" not in tp_cols:
                alter_stmts.append("ALTER TABLE transfer_profiles ADD COLUMN is_favorite BOOLEAN NOT NULL DEFAULT 1")
            if "auto_connect" not in tp_cols:
                alter_stmts.append("ALTER TABLE transfer_profiles ADD COLUMN auto_connect BOOLEAN NOT NULL DEFAULT 0")

        u_rows = db.session.execute(text("PRAGMA table_info(users)")).fetchall()
        if u_rows:
            u_cols = {r[1] for r in u_rows}
            if "clipboard_monitor" not in u_cols:
                alter_stmts.append("ALTER TABLE users ADD COLUMN clipboard_monitor BOOLEAN NOT NULL DEFAULT 0")
            if "clipboard_autostart" not in u_cols:
                alter_stmts.append("ALTER TABLE users ADD COLUMN clipboard_autostart BOOLEAN NOT NULL DEFAULT 0")
            if "create_subfolders" not in u_cols:
                alter_stmts.append("ALTER TABLE users ADD COLUMN create_subfolders BOOLEAN NOT NULL DEFAULT 1")

        pkg_rows = db.session.execute(text("PRAGMA table_info(download_packages)")).fetchall()
        if pkg_rows:
            pkg_cols = {r[1] for r in pkg_rows}
            if "retry_after" not in pkg_cols:
                alter_stmts.append("ALTER TABLE download_packages ADD COLUMN retry_after DATETIME")

        item_rows = db.session.execute(text("PRAGMA table_info(download_items)")).fetchall()
        if item_rows:
            item_cols = {r[1] for r in item_rows}
            if "retry_after" not in item_cols:
                alter_stmts.append("ALTER TABLE download_items ADD COLUMN retry_after DATETIME")
            if "resumable" not in item_cols:
                alter_stmts.append("ALTER TABLE download_items ADD COLUMN resumable BOOLEAN")
            if "remote_etag" not in item_cols:
                alter_stmts.append("ALTER TABLE download_items ADD COLUMN remote_etag VARCHAR(200) NOT NULL DEFAULT ''")
            if "sort_order" not in item_cols:
                alter_stmts.append("ALTER TABLE download_items ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0")

        lg_rows = db.session.execute(text("PRAGMA table_info(linkgrabber_items)")).fetchall()
        if lg_rows:
            lg_cols = {r[1] for r in lg_rows}
            if "source_url" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN source_url TEXT NOT NULL DEFAULT ''")
            if "hoster_domain" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN hoster_domain VARCHAR(120) NOT NULL DEFAULT ''")
            if "file_category" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN file_category VARCHAR(32) NOT NULL DEFAULT 'other'")
            if "archive_group" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN archive_group VARCHAR(160) NOT NULL DEFAULT ''")
            if "is_duplicate_in_downloads" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN is_duplicate_in_downloads BOOLEAN NOT NULL DEFAULT 0")
            if "priority" not in lg_cols:
                alter_stmts.append("ALTER TABLE linkgrabber_items ADD COLUMN priority INTEGER NOT NULL DEFAULT 0")

        rtj_rows = db.session.execute(text("PRAGMA table_info(remote_transfer_jobs)")).fetchall()
        if rtj_rows:
            rtj_cols = {r[1] for r in rtj_rows}
            if "delete_local_on_complete" not in rtj_cols:
                alter_stmts.append(
                    "ALTER TABLE remote_transfer_jobs ADD COLUMN delete_local_on_complete BOOLEAN NOT NULL DEFAULT 0"
                )
            if "cleanup_empty_parent" not in rtj_cols:
                alter_stmts.append(
                    "ALTER TABLE remote_transfer_jobs ADD COLUMN cleanup_empty_parent BOOLEAN NOT NULL DEFAULT 1"
                )
            if "rule_id" not in rtj_cols:
                alter_stmts.append("ALTER TABLE remote_transfer_jobs ADD COLUMN rule_id INTEGER")
            if "rule_name" not in rtj_cols:
                alter_stmts.append(
                    "ALTER TABLE remote_transfer_jobs ADD COLUMN rule_name VARCHAR(140) NOT NULL DEFAULT ''"
                )
            if "rule_batch_id" not in rtj_cols:
                alter_stmts.append(
                    "ALTER TABLE remote_transfer_jobs ADD COLUMN rule_batch_id VARCHAR(32) NOT NULL DEFAULT ''"
                )

        for stmt in alter_stmts:
            db.session.execute(text(stmt))
        if alter_stmts:
            db.session.commit()
    except Exception:
        db.session.rollback()


def _seed_defaults(app: Flask) -> None:
    from app.models import DEFAULT_SETTINGS, DownloadItem, DownloadPackage, RemoteTransferJob, Setting, User
    from app.services.crypto_service import encrypt_secret

    # 1. Seed default settings without overwriting existing user/admin values
    env_overrides = {
        "tor_socks_host": str(app.config.get("TOR_SOCKS_HOST", "127.0.0.1")),
        "tor_socks_port": str(app.config.get("TOR_SOCKS_PORT", 9050)),
        "tor_control_host": str(app.config.get("TOR_CONTROL_HOST", "127.0.0.1")),
        "tor_control_port": str(app.config.get("TOR_CONTROL_PORT", 9051)),
        "tor_strict_killswitch": "true" if app.config.get("TOR_STRICT_KILLSWITCH", True) else "false",
        "tor_stream_isolation": "true" if app.config.get("TOR_STREAM_ISOLATION", True) else "false",
        "max_concurrent_downloads": str(app.config.get("MAX_CONCURRENT_DOWNLOADS", 3)),
        "global_speed_limit_kbps": str(app.config.get("GLOBAL_SPEED_LIMIT_KBPS", 0)),
        "allow_lan_direct_transfer": "true" if app.config.get("ALLOW_LAN_DIRECT_TRANSFER", True) else "false",
        "default_user_quota_mb": str(app.config.get("DEFAULT_USER_QUOTA_MB", 0)),
    }
    ctrl_pw = app.config.get("TOR_CONTROL_PASSWORD", "")
    if ctrl_pw:
        env_overrides["tor_control_password_enc"] = encrypt_secret(ctrl_pw)

    changed = False
    for key, (default_val, vtype) in DEFAULT_SETTINGS.items():
        if db.session.get(Setting, key) is None:
            initial_val = env_overrides.get(key, default_val)
            db.session.add(Setting(key=key, value=initial_val, value_type=vtype))
            changed = True

    # 2. Seed initial Admin user if no admin exists yet
    admin_exists = User.query.filter_by(role="admin").first()
    if admin_exists is None:
        admin_username = app.config.get("ADMIN_USERNAME", "admin")
        admin_password = app.config.get("ADMIN_PASSWORD", "admin123")
        existing_same_name = User.query.filter_by(username=admin_username).first()
        if existing_same_name:
            existing_same_name.role = "admin"
            existing_same_name.is_active_account = True
        else:
            admin = User(
                username=admin_username,
                role="admin",
                is_active_account=True,
                theme="dark",
                auto_extract=True,
                create_subfolders=True,
            )
            admin.set_password(admin_password)
            db.session.add(admin)
        changed = True

    # 3. Crash-recovery: reset any items left in 'downloading' or 'transferring' state
    # from a previous abrupt shutdown back to 'queued' so they auto-resume cleanly.
    stuck_items = DownloadItem.query.filter(DownloadItem.status.in_(["downloading", "extracting"])).all()
    for item in stuck_items:
        item.status = "queued"
        item.speed_bps = 0
        changed = True

    stuck_pkgs = DownloadPackage.query.filter(DownloadPackage.status.in_(["downloading", "extracting"])).all()
    for pkg in stuck_pkgs:
        pkg.status = "queued"
        changed = True

    stuck_transfers = RemoteTransferJob.query.filter_by(status="transferring").all()
    for job in stuck_transfers:
        job.status = "queued"
        job.speed_bps = 0
        changed = True

    if changed:
        db.session.commit()

    # Ensure admin's storage directory exists
    for u in User.query.all():
        (Path(app.config["DOWNLOAD_STORAGE_DIR"]) / u.storage_slug).mkdir(parents=True, exist_ok=True)


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    if isinstance(config_class, dict):
        app.config.from_object(Config)
        app.config.update(config_class)
    else:
        app.config.from_object(config_class)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    _ensure_directories(app)

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    cors.init_app(app, resources={r"/api/cnl/*": {"origins": "*"}})

    # Import models so SQLAlchemy & Flask-Migrate see every table
    from app import models  # noqa: F401

    with app.app_context():
        db.create_all()
        _ensure_schema_upgrades()
        _seed_defaults(app)

    # Register blueprints
    from app.routes.auth import auth_bp
    from app.routes.web import web_bp
    from app.routes.tor_api import tor_api_bp
    from app.routes.plugins_api import plugins_api_bp
    from app.routes.linkgrabber_api import linkgrabber_api_bp
    from app.routes.downloads_api import downloads_api_bp
    from app.routes.transfers_api import transfers_api_bp
    from app.routes.settings_api import settings_api_bp
    from app.routes.browser_api import browser_api_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(tor_api_bp, url_prefix="/api/tor")
    app.register_blueprint(plugins_api_bp, url_prefix="/api/plugins")
    app.register_blueprint(linkgrabber_api_bp, url_prefix="/api/linkgrabber")
    app.register_blueprint(downloads_api_bp, url_prefix="/api/downloads")
    app.register_blueprint(transfers_api_bp, url_prefix="/api/transfers")
    app.register_blueprint(settings_api_bp, url_prefix="/api/settings")
    app.register_blueprint(browser_api_bp, url_prefix="/api/browser")

    # Initialize Plugin Manager & optional background workers
    with app.app_context():
        from app.services.plugin_manager import plugin_manager
        plugin_manager.discover_and_sync()

    if app.config.get("START_BACKGROUND_WORKERS", True):
        from app.services.download_engine import download_engine
        from app.services.sftp_transfer_service import sftp_transfer_manager
        from app.services.tor_proxy_bridge import tor_popup_bridge
        tor_popup_bridge.start(app)
        download_engine.start(app)
        sftp_transfer_manager.start(app)

    return app
