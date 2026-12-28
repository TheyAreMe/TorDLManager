"""
TorLoader - Environment & Application Configuration
"""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key and env_key != "change-this-to-a-long-random-secret-key-in-production":
        return env_key
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = INSTANCE_DIR / ".secret_key"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_urlsafe(48)
    try:
        secret_file.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated


def _resolve_database_uri() -> str:
    raw = os.environ.get("DATABASE_URL", "").strip()
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    if not raw:
        db_path = (INSTANCE_DIR / "torloader.db").as_posix()
        return f"sqlite:///{db_path}"
    if raw.startswith("sqlite:///") and not raw.startswith("sqlite:////") and ":" not in raw[10:]:
        rel_name = raw[len("sqlite:///"):]
        if rel_name != ":memory:":
            db_path = (INSTANCE_DIR / rel_name).as_posix()
            return f"sqlite:///{db_path}"
    return raw


def _resolve_storage_path(env_var: str, default_rel: str) -> Path:
    val = os.environ.get(env_var, default_rel).strip()
    p = Path(val)
    if not p.is_absolute():
        p = BASE_DIR / p
    return p.resolve()


class Config:
    APP_NAME = "TorLoader"
    APP_VERSION = "1.4.1"
    BASE_DIR = BASE_DIR
    INSTANCE_DIR = INSTANCE_DIR

    SECRET_KEY = _load_or_create_secret_key()
    SQLALCHEMY_DATABASE_URI = _resolve_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {
            "check_same_thread": False,
            "timeout": 20,
        },
        "pool_pre_ping": True,
    }

    DOWNLOAD_STORAGE_DIR = _resolve_storage_path("DOWNLOAD_STORAGE_DIR", "storage/downloads")
    TEMP_STORAGE_DIR = _resolve_storage_path("TEMP_STORAGE_DIR", "storage/temp")

    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

    TOR_SOCKS_HOST = os.environ.get("TOR_SOCKS_HOST", "127.0.0.1")
    TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
    TOR_CONTROL_HOST = os.environ.get("TOR_CONTROL_HOST", "127.0.0.1")
    TOR_CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
    TOR_CONTROL_PASSWORD = os.environ.get("TOR_CONTROL_PASSWORD", "")
    TOR_STRICT_KILLSWITCH = os.environ.get("TOR_STRICT_KILLSWITCH", "true").lower() in ("1", "true", "yes", "on")
    TOR_STREAM_ISOLATION = os.environ.get("TOR_STREAM_ISOLATION", "true").lower() in ("1", "true", "yes", "on")

    MAX_CONCURRENT_DOWNLOADS = int(os.environ.get("MAX_CONCURRENT_DOWNLOADS", "3"))
    GLOBAL_SPEED_LIMIT_KBPS = int(os.environ.get("GLOBAL_SPEED_LIMIT_KBPS", "0"))
    ALLOW_LAN_DIRECT_TRANSFER = os.environ.get("ALLOW_LAN_DIRECT_TRANSFER", "true").lower() in ("1", "true", "yes", "on")
    DEFAULT_USER_QUOTA_MB = int(os.environ.get("DEFAULT_USER_QUOTA_MB", "0"))

    GITHUB_REPO = os.environ.get("GITHUB_REPO", "TheyAreMe/TorDLManager").strip()
    UPDATE_CHECK_ENABLED = os.environ.get("UPDATE_CHECK_ENABLED", "true").lower() in ("1", "true", "yes", "on")
    UPDATE_CHECK_INTERVAL_SECONDS = int(os.environ.get("UPDATE_CHECK_INTERVAL_SECONDS", "21600"))

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32 MB upload limit for container files
    START_BACKGROUND_WORKERS = True


class TestingConfig(Config):
    TESTING = True
    SECRET_KEY = "torloader-pytest-deterministic-secret-key-0123456789"
    START_BACKGROUND_WORKERS = False
