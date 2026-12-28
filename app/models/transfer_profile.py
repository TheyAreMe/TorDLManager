"""
TorLoader - Remote SFTP/FTPS/FTP Transfer Profiles, Jobs & TorAudit Log Models
"""
from datetime import datetime, timezone
from app.extensions import db
from app.services.crypto_service import decrypt_secret, encrypt_secret


def _utcnow():
    return datetime.now(timezone.utc)


class TransferProfile(db.Model):
    __tablename__ = "transfer_profiles"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    protocol = db.Column(db.String(16), nullable=False, default="sftp")  # sftp | ftps | ftp
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, nullable=False, default=22)
    username = db.Column(db.String(128), nullable=False, default="")
    auth_type = db.Column(db.String(24), nullable=False, default="password")  # password | private_key
    password_enc = db.Column(db.Text, nullable=False, default="")
    private_key_enc = db.Column(db.Text, nullable=False, default="")
    remote_base_path = db.Column(db.String(512), nullable=False, default=".")
    last_remote_path = db.Column(db.String(512), nullable=False, default=".")
    is_favorite = db.Column(db.Boolean, nullable=False, default=True)
    auto_connect = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    def get_password(self) -> str:
        return decrypt_secret(self.password_enc)

    def set_password(self, raw_pw: str | None) -> None:
        self.password_enc = encrypt_secret(raw_pw) if raw_pw else ""

    def get_private_key(self) -> str:
        return decrypt_secret(self.private_key_enc)

    def set_private_key(self, pem_str: str | None) -> None:
        self.private_key_enc = encrypt_secret(pem_str) if pem_str else ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "name": self.name,
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "auth_type": self.auth_type,
            "has_password": bool(self.password_enc),
            "has_private_key": bool(self.private_key_enc),
            "remote_base_path": self.remote_base_path or ".",
            "last_remote_path": self.last_remote_path or self.remote_base_path or ".",
            "is_favorite": bool(self.is_favorite),
            "auto_connect": bool(self.auto_connect),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class RemoteTransferJob(db.Model):
    __tablename__ = "remote_transfer_jobs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    direction = db.Column(db.String(16), nullable=False, default="upload")  # upload | download
    local_rel_path = db.Column(db.String(512), nullable=False)
    remote_path = db.Column(db.String(512), nullable=False)
    protocol = db.Column(db.String(16), nullable=False, default="sftp")
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, nullable=False, default=22)
    transport_via_tor = db.Column(db.Boolean, nullable=False, default=True)
    transport_label = db.Column(
        db.String(140),
        nullable=False,
        default="Traffic is routed through Tor",
    )
    # statuses: queued | transferring | completed | error | cancelled
    status = db.Column(db.String(24), nullable=False, default="queued", index=True)
    total_bytes = db.Column(db.BigInteger, nullable=False, default=0)
    transferred_bytes = db.Column(db.BigInteger, nullable=False, default=0)
    speed_bps = db.Column(db.BigInteger, nullable=False, default=0)
    error_message = db.Column(db.Text, nullable=False, default="")
    delete_local_on_complete = db.Column(db.Boolean, nullable=False, default=False)
    cleanup_empty_parent = db.Column(db.Boolean, nullable=False, default=True)
    rule_id = db.Column(
        db.Integer,
        db.ForeignKey("transfer_automation_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rule_name = db.Column(db.String(140), nullable=False, default="")
    rule_batch_id = db.Column(db.String(32), nullable=False, default="", index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_dict(self) -> dict:
        pct = 0.0
        if self.total_bytes > 0:
            pct = min(100.0, round((self.transferred_bytes / self.total_bytes) * 100.0, 1))
        elif self.status == "completed":
            pct = 100.0
        return {
            "id": self.id,
            "user_id": self.user_id,
            "direction": self.direction,
            "local_rel_path": self.local_rel_path,
            "remote_path": self.remote_path,
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "transport_via_tor": self.transport_via_tor,
            "transport_label": self.transport_label,
            "status": self.status,
            "total_bytes": self.total_bytes,
            "transferred_bytes": self.transferred_bytes,
            "progress_pct": pct,
            "speed_bps": self.speed_bps,
            "error_message": self.error_message,
            "delete_local_on_complete": bool(self.delete_local_on_complete),
            "cleanup_empty_parent": bool(self.cleanup_empty_parent),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name or "",
            "rule_batch_id": self.rule_batch_id or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }


class TransferAutomationRule(db.Model):
    __tablename__ = "transfer_automation_rules"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(140), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    priority = db.Column(db.Integer, nullable=False, default=100)
    trigger_scope = db.Column(db.String(16), nullable=False, default="item")  # item | package

    # Matching conditions (all optional; blank = match all)
    filename_pattern = db.Column(db.String(255), nullable=False, default="")
    package_pattern = db.Column(db.String(255), nullable=False, default="")
    file_category = db.Column(db.String(32), nullable=False, default="")
    min_size_bytes = db.Column(db.BigInteger, nullable=True)
    max_size_bytes = db.Column(db.BigInteger, nullable=True)

    # Transfer & post-upload actions
    profile_id = db.Column(
        db.Integer,
        db.ForeignKey("transfer_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    remote_dest_dir = db.Column(db.String(512), nullable=False, default="/")
    preserve_subfolder = db.Column(db.Boolean, nullable=False, default=False)
    delete_local_after_transfer = db.Column(db.Boolean, nullable=False, default=False)
    cleanup_empty_parent = db.Column(db.Boolean, nullable=False, default=True)

    # Telemetry & persistent error state
    trigger_count = db.Column(db.Integer, nullable=False, default=0)
    last_triggered_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_error = db.Column(db.Text, nullable=False, default="")
    last_error_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    profile = db.relationship("TransferProfile", lazy="joined")

    def to_dict(self) -> dict:
        prof = self.profile
        return {
            "id": self.id,
            "user_id": self.user_id,
            "name": self.name,
            "enabled": bool(self.enabled),
            "priority": int(self.priority),
            "trigger_scope": self.trigger_scope or "item",
            "filename_pattern": self.filename_pattern or "",
            "package_pattern": self.package_pattern or "",
            "file_category": self.file_category or "",
            "min_size_bytes": self.min_size_bytes,
            "max_size_bytes": self.max_size_bytes,
            "profile_id": self.profile_id,
            "profile_name": prof.name if prof else "",
            "protocol": prof.protocol if prof else "",
            "host": prof.host if prof else "",
            "port": prof.port if prof else None,
            "remote_dest_dir": self.remote_dest_dir or "/",
            "preserve_subfolder": bool(self.preserve_subfolder),
            "delete_local_after_transfer": bool(self.delete_local_after_transfer),
            "cleanup_empty_parent": bool(self.cleanup_empty_parent),
            "trigger_count": int(self.trigger_count or 0),
            "last_triggered_at": self.last_triggered_at.isoformat() if self.last_triggered_at else None,
            "last_error": self.last_error or "",
            "last_error_at": self.last_error_at.isoformat() if self.last_error_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class TransferAutomationLog(db.Model):
    __tablename__ = "transfer_automation_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = db.Column(
        db.Integer,
        db.ForeignKey("transfer_automation_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rule_name = db.Column(db.String(140), nullable=False, default="")
    job_id = db.Column(db.Integer, nullable=True)
    level = db.Column(db.String(16), nullable=False, default="info", index=True)  # info | warning | error
    local_rel_path = db.Column(db.String(512), nullable=False, default="")
    target_label = db.Column(db.String(255), nullable=False, default="")
    message = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name or "",
            "job_id": self.job_id,
            "level": self.level or "info",
            "local_rel_path": self.local_rel_path or "",
            "target_label": self.target_label or "",
            "message": self.message or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class TorAudit(db.Model):
    __tablename__ = "tor_audits"

    id = db.Column(db.Integer, primary_key=True)
    rag_status = db.Column(db.String(16), nullable=False)  # GREEN | AMBER | RED
    is_tor = db.Column(db.Boolean, nullable=False, default=False)
    outbound_ip = db.Column(db.String(64), nullable=False, default="")
    exit_nickname = db.Column(db.String(120), nullable=False, default="")
    exit_fingerprint = db.Column(db.String(64), nullable=False, default="")
    exit_country = db.Column(db.String(32), nullable=False, default="")
    latency_ms = db.Column(db.Integer, nullable=True)
    bootstrap_pct = db.Column(db.Integer, nullable=True)
    trigger = db.Column(db.String(32), nullable=False, default="auto")
    message = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "rag_status": self.rag_status,
            "is_tor": self.is_tor,
            "outbound_ip": self.outbound_ip,
            "exit_nickname": self.exit_nickname,
            "exit_fingerprint": self.exit_fingerprint,
            "exit_country": self.exit_country,
            "latency_ms": self.latency_ms,
            "bootstrap_pct": self.bootstrap_pct,
            "trigger": self.trigger,
            "message": self.message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
