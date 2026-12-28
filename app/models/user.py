"""
TorLoader - User Model & Role-Based Isolation Helpers
"""
import hashlib
import re
from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db, login_manager
from app.services.crypto_service import decrypt_secret, encrypt_secret


def _utcnow():
    return datetime.now(timezone.utc)


def sanitize_username_slug(username: str, user_id: int | None = None) -> str:
    clean = re.sub(r"[^a-z0-9_-]", "_", (username or "user").strip().lower())
    clean = re.sub(r"_+", "_", clean).strip("._-") or "user"
    return clean[:48]


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="user")  # 'admin' | 'user'
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    quota_mb = db.Column(db.Integer, nullable=False, default=0)  # 0 = unlimited / global default
    theme = db.Column(db.String(16), nullable=False, default="dark")  # 'dark' | 'bright'
    auto_extract = db.Column(db.Boolean, nullable=False, default=True)
    create_subfolders = db.Column(db.Boolean, nullable=False, default=True)
    clipboard_monitor = db.Column(db.Boolean, nullable=False, default=False)
    clipboard_autostart = db.Column(db.Boolean, nullable=False, default=False)
    archive_passwords_enc = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def is_active(self) -> bool:
        return bool(self.is_active_account)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def storage_slug(self) -> str:
        return sanitize_username_slug(self.username, self.id)

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        if not raw_password or not self.password_hash:
            return False
        return check_password_hash(self.password_hash, raw_password)

    def get_archive_passwords(self) -> list[str]:
        raw = decrypt_secret(self.archive_passwords_enc)
        if not raw:
            return []
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def set_archive_passwords(self, passwords: list[str] | str) -> None:
        if isinstance(passwords, list):
            joined = "\n".join(p.strip() for p in passwords if p and p.strip())
        else:
            joined = "\n".join(p.strip() for p in (passwords or "").splitlines() if p.strip())
        self.archive_passwords_enc = encrypt_secret(joined) if joined else ""

    def to_dict(self, include_archive_passwords: bool = False) -> dict:
        data = {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "is_admin": self.is_admin,
            "is_active": self.is_active_account,
            "quota_mb": self.quota_mb,
            "theme": self.theme,
            "auto_extract": self.auto_extract,
            "create_subfolders": bool(self.create_subfolders),
            "clipboard_monitor": bool(self.clipboard_monitor),
            "clipboard_autostart": bool(self.clipboard_autostart),
            "storage_slug": self.storage_slug,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
        }
        if include_archive_passwords:
            data["archive_passwords"] = self.get_archive_passwords()
        return data


class ExtensionApiToken(db.Model):
    """Revocable Bearer API token for remote Companion Browser Extension sessions (SHA-256 hashed)."""

    __tablename__ = "extension_api_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    label = db.Column(db.String(80), nullable=False, default="Browser Extension")
    token_prefix = db.Column(db.String(20), nullable=False, default="")
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_used_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", backref=db.backref("extension_tokens", lazy="dynamic", cascade="all, delete-orphan"))

    @staticmethod
    def hash_token(raw_token: str) -> str:
        return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username": self.user.username if self.user else "",
            "label": self.label,
            "token_prefix": self.token_prefix,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
        }


@login_manager.user_loader
def load_user(user_id: str):
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    user = db.session.get(User, uid)
    if user and user.is_active_account:
        return user
    return None


@login_manager.request_loader
def load_user_from_bearer_token(req):
    auth_hdr = (req.headers.get("Authorization") or "").strip()
    if not auth_hdr.startswith("Bearer "):
        return None
    raw_token = auth_hdr[7:].strip()
    if not raw_token.startswith("tl_ext_") or len(raw_token) < 20:
        return None
    tok_hash = ExtensionApiToken.hash_token(raw_token)
    tok = ExtensionApiToken.query.filter_by(token_hash=tok_hash).first()
    if not tok or not tok.user or not tok.user.is_active_account:
        return None
    now = _utcnow()
    try:
        last = tok.last_used_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if last is None or (now - last).total_seconds() >= 60:
            tok.last_used_at = now
            db.session.commit()
    except Exception:
        db.session.rollback()
    return tok.user
