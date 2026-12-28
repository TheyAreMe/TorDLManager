"""
TorLoader - Pytest Fixtures & Isolated Test Environment
"""
import pytest
from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.user import User


@pytest.fixture()
def app(tmp_path):
    instance_dir = tmp_path / "instance"
    dl_dir = tmp_path / "storage" / "downloads"
    temp_dir = tmp_path / "storage" / "temp"
    db_file = instance_dir / "test_torloader.db"
    instance_dir.mkdir(parents=True, exist_ok=True)

    class LocalTestConfig(TestingConfig):
        INSTANCE_DIR = instance_dir
        DOWNLOAD_STORAGE_DIR = dl_dir
        TEMP_STORAGE_DIR = temp_dir
        CUSTOM_TEMPLATES_DIR = tmp_path / "custom_templates"
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_file.as_posix()}"
        ADMIN_USERNAME = "admin"
        ADMIN_PASSWORD = "adminTestPassword123"
        START_BACKGROUND_WORKERS = False

    test_app = create_app(LocalTestConfig)
    yield test_app

    with test_app.app_context():
        db.session.remove()
        db.drop_all()
        db.engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def admin_client(app):
    c = app.test_client()
    resp = c.post("/api/auth/login", json={"username": "admin", "password": "adminTestPassword123"})
    assert resp.status_code == 200
    return c


@pytest.fixture()
def alice_client(app, admin_client):
    create_resp = admin_client.post(
        "/api/settings/users",
        json={"username": "alice", "password": "alicePassword123", "role": "user", "quota_mb": 50},
    )
    assert create_resp.status_code == 201
    c = app.test_client()
    login_resp = c.post("/api/auth/login", json={"username": "alice", "password": "alicePassword123"})
    assert login_resp.status_code == 200
    return c


@pytest.fixture()
def bob_client(app, admin_client):
    create_resp = admin_client.post(
        "/api/settings/users",
        json={"username": "bob", "password": "bobPassword123", "role": "user", "quota_mb": 50},
    )
    assert create_resp.status_code == 201
    c = app.test_client()
    login_resp = c.post("/api/auth/login", json={"username": "bob", "password": "bobPassword123"})
    assert login_resp.status_code == 200
    return c
