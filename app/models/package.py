"""
TorLoader - DownloadPackage & DownloadItem Models
Active packages appear in the Downloads tab; once completed, they automatically
vanish from the active Downloads view and their files reside exclusively in the
user's isolated Transfers / SFTP vault (storage/downloads/<username>/<subfolder>/).
"""
from datetime import datetime, timezone
from app.extensions import db
from app.services.crypto_service import decrypt_secret, encrypt_secret


def _utcnow():
    return datetime.now(timezone.utc)


class DownloadPackage(db.Model):
    __tablename__ = "download_packages"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False)
    target_subfolder = db.Column(db.String(200), nullable=False, default="")
    link_password_enc = db.Column(db.Text, nullable=False, default="")
    auto_extract = db.Column(db.Boolean, nullable=False, default=True)
    priority = db.Column(db.Integer, nullable=False, default=0)
    # statuses: queued | downloading | paused | extracting | waiting_password | waiting_captcha | waiting_cooldown | completed | error | cancelled
    status = db.Column(db.String(24), nullable=False, default="queued", index=True)
    transport_via_tor = db.Column(db.Boolean, nullable=False, default=True)
    transport_label = db.Column(
        db.String(120),
        nullable=False,
        default="Traffic is routed through Tor",
    )
    error_message = db.Column(db.Text, nullable=False, default="")
    retry_after = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", backref=db.backref("packages", lazy="dynamic", cascade="all, delete-orphan"))
    items = db.relationship(
        "DownloadItem",
        backref="package",
        lazy="select",
        cascade="all, delete-orphan",
        order_by="DownloadItem.sort_order.asc(), DownloadItem.id.asc()",
    )

    def get_password(self) -> str:
        return decrypt_secret(self.link_password_enc)

    def set_password(self, raw_pw: str | None) -> None:
        self.link_password_enc = encrypt_secret(raw_pw) if raw_pw else ""

    def to_dict(self, include_items: bool = True) -> dict:
        downloaded_bytes = sum(max(0, i.downloaded_bytes or 0) for i in self.items)
        raw_total = sum(max(0, i.total_bytes or 0) for i in self.items)
        total_bytes = max(raw_total, downloaded_bytes) if raw_total > 0 else 0
        speed_bps = sum(max(0, i.speed_bps or 0) for i in self.items if i.status == "downloading")
        effective_status = self.status
        if self.items:
            item_statuses = {i.status for i in self.items}
            if "downloading" in item_statuses:
                effective_status = "downloading"
            elif "extracting" in item_statuses:
                effective_status = "extracting"

        progress_pct = 0.0
        if total_bytes > 0:
            raw_pct = (downloaded_bytes / total_bytes) * 100.0
            if effective_status == "downloading" and downloaded_bytes < total_bytes:
                progress_pct = min(99.9, round(raw_pct, 1))
            else:
                progress_pct = min(100.0, round(raw_pct, 1))
        elif self.items:
            done_cnt = sum(1 for i in self.items if i.status == "completed")
            progress_pct = round((done_cnt / len(self.items)) * 100.0, 1)

        remaining = max(0, total_bytes - downloaded_bytes)
        eta_seconds = int(remaining / speed_bps) if (speed_bps > 0 and total_bytes > 0) else None

        cooldown_rem = None
        if effective_status == "waiting_cooldown" and self.retry_after:
            ra = self.retry_after
            if ra.tzinfo is None:
                ra = ra.replace(tzinfo=timezone.utc)
            cooldown_rem = max(0, int((ra - _utcnow()).total_seconds()))

        data = {
            "id": self.id,
            "user_id": self.user_id,
            "owner_username": self.user.username if self.user else f"user-{self.user_id}",
            "name": self.name,
            "target_subfolder": self.target_subfolder,
            "has_password": bool(self.link_password_enc),
            "auto_extract": self.auto_extract,
            "priority": self.priority,
            "status": effective_status,
            "transport_via_tor": self.transport_via_tor,
            "transport_label": self.transport_label,
            "total_bytes": total_bytes,
            "downloaded_bytes": downloaded_bytes,
            "progress_pct": progress_pct,
            "speed_bps": speed_bps,
            "eta_seconds": eta_seconds,
            "cooldown_seconds": cooldown_rem,
            "retry_after": self.retry_after.isoformat() if self.retry_after else None,
            "item_count": len(self.items),
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
        if include_items:
            data["items"] = [item.to_dict() for item in self.items]
        return data


class DownloadItem(db.Model):
    __tablename__ = "download_items"

    id = db.Column(db.Integer, primary_key=True)
    package_id = db.Column(db.Integer, db.ForeignKey("download_packages.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    url = db.Column(db.Text, nullable=False)
    resolved_url = db.Column(db.Text, nullable=False, default="")
    filename = db.Column(db.String(255), nullable=False)
    sort_order = db.Column(db.Integer, nullable=False, default=0)
    plugin_id = db.Column(db.String(64), nullable=False, default="direct_http")
    # statuses: queued | downloading | paused | extracting | waiting_password | waiting_captcha | waiting_cooldown | completed | error | cancelled
    status = db.Column(db.String(24), nullable=False, default="queued", index=True)
    total_bytes = db.Column(db.BigInteger, nullable=False, default=0)
    downloaded_bytes = db.Column(db.BigInteger, nullable=False, default=0)
    speed_bps = db.Column(db.BigInteger, nullable=False, default=0)
    eta_seconds = db.Column(db.Integer, nullable=True)
    retries = db.Column(db.Integer, nullable=False, default=0)
    max_retries = db.Column(db.Integer, nullable=False, default=3)
    checksum_expected = db.Column(db.String(160), nullable=False, default="")
    extra_headers_json = db.Column(db.Text, nullable=False, default="{}")
    transport_via_tor = db.Column(db.Boolean, nullable=False, default=True)
    transport_label = db.Column(
        db.String(120),
        nullable=False,
        default="Traffic is routed through Tor",
    )
    exit_ip_used = db.Column(db.String(64), nullable=False, default="")
    temp_path = db.Column(db.String(512), nullable=False, default="")
    final_rel_path = db.Column(db.String(512), nullable=False, default="")
    error_message = db.Column(db.Text, nullable=False, default="")
    retry_after = db.Column(db.DateTime(timezone=True), nullable=True)
    resumable = db.Column(db.Boolean, nullable=True, default=None)
    remote_etag = db.Column(db.String(200), nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_dict(self) -> dict:
        dl_b = max(0, self.downloaded_bytes or 0)
        raw_tot = max(0, self.total_bytes or 0)
        tot_b = max(raw_tot, dl_b) if raw_tot > 0 else 0
        pct = 0.0
        if tot_b > 0:
            raw_pct = (dl_b / tot_b) * 100.0
            if self.status == "downloading" and dl_b < tot_b:
                pct = min(99.9, round(raw_pct, 1))
            else:
                pct = min(100.0, round(raw_pct, 1))
        elif self.status == "completed":
            pct = 100.0
        return {
            "id": self.id,
            "package_id": self.package_id,
            "user_id": self.user_id,
            "url": self.url,
            "filename": self.filename,
            "plugin_id": self.plugin_id,
            "status": self.status,
            "total_bytes": tot_b,
            "downloaded_bytes": dl_b,
            "progress_pct": pct,
            "speed_bps": self.speed_bps,
            "eta_seconds": self.eta_seconds,
            "retries": self.retries,
            "max_retries": self.max_retries,
            "checksum_expected": self.checksum_expected,
            "transport_via_tor": self.transport_via_tor,
            "transport_label": self.transport_label,
            "exit_ip_used": self.exit_ip_used,
            "final_rel_path": self.final_rel_path,
            "error_message": self.error_message,
            "resumable": self.resumable,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
