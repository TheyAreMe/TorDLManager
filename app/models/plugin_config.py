"""
TorLoader - PluginConfig & UserCredential Models
Supports per-user encrypted Debrid/Hoster credentials with optional Admin-configured
shared global fallback credentials in Plugin Manager.
"""
import json
from datetime import datetime, timezone
from app.extensions import db
from app.services.crypto_service import decrypt_secret, encrypt_secret, mask_secret


def _utcnow():
    return datetime.now(timezone.utc)


class PluginConfig(db.Model):
    __tablename__ = "plugin_configs"

    plugin_id = db.Column(db.String(64), primary_key=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    priority = db.Column(db.Integer, nullable=False, default=50)
    config_json = db.Column(db.Text, nullable=False, default="{}")
    shared_secret_enc = db.Column(db.Text, nullable=False, default="")
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    def get_config(self) -> dict:
        try:
            return json.loads(self.config_json or "{}")
        except json.JSONDecodeError:
            return {}

    def set_config(self, cfg: dict) -> None:
        self.config_json = json.dumps(cfg or {})

    def get_shared_secrets(self) -> dict:
        raw = decrypt_secret(self.shared_secret_enc)
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def set_shared_secrets(self, secrets_dict: dict) -> None:
        cleaned = {k: v for k, v in (secrets_dict or {}).items() if v is not None and str(v).strip() != ""}
        self.shared_secret_enc = encrypt_secret(json.dumps(cleaned)) if cleaned else ""

    def get_masked_shared_secrets(self) -> dict:
        sec = self.get_shared_secrets()
        return {k: mask_secret(str(v)) for k, v in sec.items()}


class UserCredential(db.Model):
    __tablename__ = "user_credentials"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    # provider: real_debrid | alldebrid | torbox | 1fichier | rapidgator | gofile | pixeldrain | nextcloud | http_basic
    provider = db.Column(db.String(64), nullable=False, index=True)
    label = db.Column(db.String(120), nullable=False, default="")
    account_username = db.Column(db.String(160), nullable=False, default="")
    secret_enc = db.Column(db.Text, nullable=False, default="")
    host_domain = db.Column(db.String(200), nullable=False, default="")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    def get_secret(self) -> str:
        return decrypt_secret(self.secret_enc)

    def set_secret(self, raw_secret: str | None) -> None:
        self.secret_enc = encrypt_secret(raw_secret) if raw_secret else ""

    def to_dict(self) -> dict:
        sec = self.get_secret()
        return {
            "id": self.id,
            "user_id": self.user_id,
            "provider": self.provider,
            "label": self.label or self.provider,
            "account_username": self.account_username,
            "host_domain": self.host_domain,
            "secret_masked": mask_secret(sec),
            "has_secret": bool(sec),
            "enabled": self.enabled,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
