"""
TorLoader - LinkGrabber Staged Item & Filter/Packagizer Rule Models
Provides package staging, LinkFilter, and Packagizer models.
"""
from datetime import datetime, timezone
import json
from urllib.parse import urlparse

from app.extensions import db
from app.services.crypto_service import decrypt_secret, encrypt_secret


def _utcnow():
    return datetime.now(timezone.utc)


class LinkGrabberItem(db.Model):
    __tablename__ = "linkgrabber_items"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    package_name = db.Column(db.String(200), nullable=False, default="Default Package")
    target_subfolder = db.Column(db.String(200), nullable=False, default="Default_Package")
    url = db.Column(db.Text, nullable=False)
    resolved_url = db.Column(db.Text, nullable=False, default="")
    source_url = db.Column(db.Text, nullable=False, default="")
    hoster_domain = db.Column(db.String(120), nullable=False, default="")
    filename = db.Column(db.String(255), nullable=False, default="pending_file")
    file_category = db.Column(db.String(32), nullable=False, default="other")
    archive_group = db.Column(db.String(160), nullable=False, default="")
    file_size_bytes = db.Column(db.BigInteger, nullable=True)
    # availability: checking | online | offline | unverified | blocked_killswitch | password_required | captcha_required
    availability = db.Column(db.String(32), nullable=False, default="checking")
    plugin_id = db.Column(db.String(64), nullable=False, default="direct_http")
    plugin_name = db.Column(db.String(100), nullable=False, default="Direct HTTP/HTTPS")
    link_password_enc = db.Column(db.Text, nullable=False, default="")
    checksum_expected = db.Column(db.String(160), nullable=False, default="")
    extra_headers_json = db.Column(db.Text, nullable=False, default="{}")
    transport_via_tor = db.Column(db.Boolean, nullable=False, default=True)
    status_note = db.Column(db.String(255), nullable=False, default="")
    is_duplicate_in_downloads = db.Column(db.Boolean, nullable=False, default=False)
    priority = db.Column(db.Integer, nullable=False, default=0)
    selected = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    def get_password(self) -> str:
        return decrypt_secret(self.link_password_enc)

    def set_password(self, raw_pw: str | None) -> None:
        self.link_password_enc = encrypt_secret(raw_pw) if raw_pw else ""

    def to_dict(self) -> dict:
        domain = (self.hoster_domain or "").strip()
        if not domain and self.url:
            domain = (urlparse(self.url).hostname or "").lower().removeprefix("www.")
        selected_quality = ""
        quality_options: list[dict] = []
        if self.plugin_id == "ytdlp_media":
            try:
                hdrs = json.loads(self.extra_headers_json or "{}")
            except Exception:
                hdrs = {}
            if isinstance(hdrs, dict):
                selected_quality = str(hdrs.get("X-TL-Media-Preset") or "")
                raw_opts = hdrs.get("X-TL-Media-Options")
                if isinstance(raw_opts, str) and raw_opts:
                    try:
                        parsed_opts = json.loads(raw_opts)
                        if isinstance(parsed_opts, list):
                            quality_options = parsed_opts
                    except Exception:
                        quality_options = []
                elif isinstance(raw_opts, list):
                    quality_options = raw_opts
            if not quality_options:
                import shutil
                from app.plugins.ytdlp_media import DEFAULT_MEDIA_PRESET, extract_quality_options, pick_default_media_preset
                quality_options = extract_quality_options(None, has_ffmpeg=shutil.which("ffmpeg") is not None)
                selected_quality = pick_default_media_preset(selected_quality or DEFAULT_MEDIA_PRESET, quality_options)
            elif not selected_quality:
                from app.plugins.ytdlp_media import DEFAULT_MEDIA_PRESET, pick_default_media_preset
                selected_quality = pick_default_media_preset(DEFAULT_MEDIA_PRESET, quality_options)
        return {
            "id": self.id,
            "user_id": self.user_id,
            "package_name": self.package_name,
            "target_subfolder": self.target_subfolder,
            "url": self.url,
            "source_url": self.source_url or "",
            "hoster_domain": domain,
            "filename": self.filename,
            "file_category": self.file_category or "other",
            "archive_group": self.archive_group or "",
            "file_size_bytes": self.file_size_bytes,
            "availability": self.availability,
            "plugin_id": self.plugin_id,
            "plugin_name": self.plugin_name,
            "selected_quality": selected_quality,
            "quality_options": quality_options,
            "has_password": bool(self.link_password_enc),
            "checksum_expected": self.checksum_expected,
            "transport_via_tor": self.transport_via_tor,
            "transport_label": (
                "Traffic is routed through Tor"
                if self.transport_via_tor
                else "Traffic is NOT protected by Tor"
            ),
            "status_note": self.status_note,
            "is_duplicate_in_downloads": bool(self.is_duplicate_in_downloads),
            "priority": int(self.priority or 0),
            "selected": self.selected,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class LinkGrabberRule(db.Model):
    """Per-user LinkFilter & Packagizer rule."""

    __tablename__ = "linkgrabber_rules"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    # rule_type: "filter" (drop/ignore or uncheck) | "packagizer" (auto-package, subfolder, priority, uncheck)
    rule_type = db.Column(db.String(24), nullable=False, default="filter")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    sort_order = db.Column(db.Integer, nullable=False, default=100)

    # Conditions (all non-empty conditions must match; supports substring or regex)
    filename_pattern = db.Column(db.String(200), nullable=False, default="")
    hoster_pattern = db.Column(db.String(200), nullable=False, default="")
    file_category = db.Column(db.String(32), nullable=False, default="")  # empty = any
    min_size_bytes = db.Column(db.BigInteger, nullable=True)
    max_size_bytes = db.Column(db.BigInteger, nullable=True)

    # Actions
    # filter_action: "ignore" (drop from LinkGrabber) | "uncheck" (stage disabled/unchecked)
    filter_action = db.Column(db.String(24), nullable=False, default="ignore")
    set_package_name = db.Column(db.String(200), nullable=False, default="")
    set_subfolder = db.Column(db.String(200), nullable=False, default="")
    set_priority = db.Column(db.Integer, nullable=True)
    set_selected = db.Column(db.Boolean, nullable=True)  # False = uncheck, True = check, None = unchanged
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "name": self.name,
            "rule_type": self.rule_type,
            "enabled": bool(self.enabled),
            "sort_order": int(self.sort_order or 0),
            "filename_pattern": self.filename_pattern or "",
            "hoster_pattern": self.hoster_pattern or "",
            "file_category": self.file_category or "",
            "min_size_bytes": self.min_size_bytes,
            "max_size_bytes": self.max_size_bytes,
            "filter_action": self.filter_action or "ignore",
            "set_package_name": self.set_package_name or "",
            "set_subfolder": self.set_subfolder or "",
            "set_priority": self.set_priority,
            "set_selected": self.set_selected,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
