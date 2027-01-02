"""
TorLoader - Global Key-Value Runtime Settings Model
"""
import json
from datetime import datetime, timezone
from app.extensions import db


def _utcnow():
    return datetime.now(timezone.utc)


DEFAULT_SETTINGS: dict[str, tuple[str, str]] = {
    "tor_socks_host": ("127.0.0.1", "str"),
    "tor_socks_port": ("9050", "int"),
    "tor_control_host": ("127.0.0.1", "str"),
    "tor_control_port": ("9051", "int"),
    "tor_control_password_enc": ("", "str"),
    "tor_strict_killswitch": ("true", "bool"),
    "tor_admin_clearnet_override": ("false", "bool"),
    "tor_stream_isolation": ("true", "bool"),
    "tor_auto_rotate_on_ratelimit": ("true", "bool"),
    "tor_high_latency_ms": ("8000", "int"),
    "max_concurrent_downloads": ("3", "int"),
    "global_speed_limit_kbps": ("0", "int"),
    "allow_lan_direct_transfer": ("true", "bool"),
    "default_user_quota_mb": ("0", "int"),
    "tls_mode": ("self_signed", "str"),  # 'self_signed' | 'custom' | 'letsencrypt'
    "tls_domain": ("", "str"),
    "tls_email": ("", "str"),
    "tls_port": ("5443", "int"),
    "tls_cert_path": ("/etc/ssl/torloader/torloader.crt", "str"),
    "tls_key_path": ("/etc/ssl/torloader/torloader.key", "str"),
    "tls_last_action": ("", "str"),
    "tls_last_error": ("", "str"),
    "update_check_enabled": ("true", "bool"),
    "update_check_include_prereleases": ("false", "bool"),
    "update_check_last_ts": ("", "str"),
    "update_check_etag": ("", "str"),
    "update_check_latest_json": ("", "str"),
    "update_check_last_status": ("", "str"),
    "update_check_last_error": ("", "str"),
    "update_dismissed_version": ("", "str"),
}

INTERNAL_SETTING_KEYS: set[str] = {
    "tor_control_password_enc",
    "update_check_last_ts",
    "update_check_etag",
    "update_check_latest_json",
    "update_check_last_status",
    "update_check_last_error",
    "update_dismissed_version",
}


class Setting(db.Model):
    __tablename__ = "settings"

    key = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.Text, nullable=False, default="")
    value_type = db.Column(db.String(16), nullable=False, default="str")
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    @classmethod
    def get_raw(cls, key: str, default: str = "") -> str:
        row = db.session.get(cls, key)
        if row is not None:
            return row.value
        if key in DEFAULT_SETTINGS:
            return DEFAULT_SETTINGS[key][0]
        return default

    @classmethod
    def get_str(cls, key: str, default: str = "") -> str:
        return cls.get_raw(key, default)

    @classmethod
    def get_int(cls, key: str, default: int = 0) -> int:
        raw = cls.get_raw(key, str(default))
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    @classmethod
    def get_bool(cls, key: str, default: bool = False) -> bool:
        raw = cls.get_raw(key, "true" if default else "false").strip().lower()
        return raw in ("1", "true", "yes", "on")

    @classmethod
    def get_json(cls, key: str, default=None):
        raw = cls.get_raw(key, "")
        if not raw:
            return default if default is not None else {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default if default is not None else {}

    @classmethod
    def set_val(cls, key: str, value, value_type: str | None = None) -> None:
        if value_type is None:
            if key in DEFAULT_SETTINGS:
                value_type = DEFAULT_SETTINGS[key][1]
            elif isinstance(value, bool):
                value_type = "bool"
            elif isinstance(value, int):
                value_type = "int"
            elif isinstance(value, (dict, list)):
                value_type = "json"
            else:
                value_type = "str"

        if value_type == "bool":
            serialized = "true" if (value in (True, "true", "True", "1", 1, "yes", "on")) else "false"
        elif value_type == "json":
            serialized = json.dumps(value)
        else:
            serialized = str(value)

        row = db.session.get(cls, key)
        if row is None:
            row = cls(key=key, value=serialized, value_type=value_type)
            db.session.add(row)
        else:
            row.value = serialized
            row.value_type = value_type
            row.updated_at = _utcnow()
        db.session.commit()

    @classmethod
    def get_all_public_dict(cls) -> dict:
        out = {}
        for k, (def_val, vtype) in DEFAULT_SETTINGS.items():
            if k.endswith("_enc") or k in INTERNAL_SETTING_KEYS:
                continue
            if vtype == "bool":
                out[k] = cls.get_bool(k, def_val == "true")
            elif vtype == "int":
                out[k] = cls.get_int(k, int(def_val))
            else:
                out[k] = cls.get_str(k, def_val)
        out["has_tor_control_password"] = bool(cls.get_str("tor_control_password_enc", ""))
        return out
