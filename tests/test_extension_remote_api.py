"""
TorLoader - Remote Browser Extension API & Bearer Token Auth Tests
"""
import io
import zipfile

from app.extensions import db
from app.models import DownloadItem, DownloadPackage, ExtensionApiToken, User
from app.routes import auth as auth_routes


def _clear_rate_limit():
    with auth_routes._EXT_LOGIN_LOCK:
        auth_routes._EXT_LOGIN_FAILS.clear()


def test_extension_login_hash_only_and_rate_limit(app):
    _clear_rate_limit()
    client = app.test_client()

    # Invalid password returns 401
    r_bad = client.post(
        "/api/auth/extension-login",
        json={"username": "admin", "password": "wrong", "device_label": "Unit Test Browser"},
    )
    assert r_bad.status_code == 401

    # Valid login mints tl_ext_ token and stores only its SHA-256 hash
    r_ok = client.post(
        "/api/auth/extension-login",
        json={"username": "admin", "password": "adminTestPassword123", "device_label": "Chrome Desktop"},
    )
    assert r_ok.status_code == 200
    body = r_ok.get_json()
    assert body["ok"] is True
    assert body["token"].startswith("tl_ext_")
    assert body["server_version"] == app.config["APP_VERSION"]
    assert body["user"]["username"] == "admin"

    with app.app_context():
        tok = db.session.get(ExtensionApiToken, body["token_id"])
        assert tok is not None
        assert tok.label == "Chrome Desktop"
        assert tok.token_hash != body["token"]
        assert tok.token_hash == ExtensionApiToken.hash_token(body["token"])
        assert "token_hash" not in tok.to_dict()

    # Repeated failed logins hit 429 rate limit
    _clear_rate_limit()
    for _ in range(10):
        r_fail = client.post("/api/auth/extension-login", json={"username": "admin", "password": "bad"})
        assert r_fail.status_code == 401
    r_rl = client.post("/api/auth/extension-login", json={"username": "admin", "password": "bad"})
    assert r_rl.status_code == 429
    _clear_rate_limit()


def test_extension_bearer_poll_add_control_challenge_and_revoke(app, monkeypatch):
    _clear_rate_limit()
    # Login via extension endpoint with a fresh cookie-less test client
    ext_client = app.test_client()
    r_login = ext_client.post(
        "/api/auth/extension-login",
        json={"username": "admin", "password": "adminTestPassword123", "device_label": "Firefox Remote"},
    )
    assert r_login.status_code == 200
    token = r_login.get_json()["token"]
    token_id = r_login.get_json()["token_id"]
    hdrs = {"Authorization": f"Bearer {token}"}

    # Unauthenticated request fails without Bearer header
    bare = app.test_client()
    assert bare.get("/api/poll").status_code == 401

    # Poll succeeds with Bearer token
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(
            user_id=admin.id,
            name="Remote Ext Pkg",
            status="waiting_captcha",
            error_message="Cloudflare Turnstile required",
        )
        db.session.add(pkg)
        db.session.flush()
        db.session.add(
            DownloadItem(
                package_id=pkg.id,
                user_id=admin.id,
                url="https://example.org/file.zip",
                filename="file.zip",
                plugin_id="one_click_hosters",
                status="waiting_captcha",
                total_bytes=1024,
            )
        )
        db.session.commit()
        pkg_id = pkg.id

    r_poll = bare.get("/api/poll", headers=hdrs)
    assert r_poll.status_code == 200
    p_data = r_poll.get_json()
    assert p_data["ok"] is True
    assert any(p["id"] == pkg_id and p["status"] == "waiting_captcha" for p in p_data["packages"])

    # Challenge endpoint works directly with Bearer token (no web tab needed)
    r_ch = bare.get(f"/api/downloads/package/{pkg_id}/challenge", headers=hdrs)
    assert r_ch.status_code == 200
    ch = r_ch.get_json()["challenge"]
    assert ch["extension_token"]
    assert ch["callback_url"].endswith(f"/api/downloads/package/{pkg_id}/extension-complete")

    # Remote package actions: pause -> resume -> cancel
    assert bare.post(
        f"/api/downloads/package/{pkg_id}/action", json={"action": "pause"}, headers=hdrs
    ).status_code == 200
    assert bare.post(
        f"/api/downloads/package/{pkg_id}/action", json={"action": "resume"}, headers=hdrs
    ).status_code == 200

    # Add links (stage & auto_start) via Bearer token
    from app.services.linkgrabber_service import linkgrabber_service

    calls = []

    def fake_stage_links(user, raw_text, package_name="", link_password="", deep_scan=False, force_media_extract=False, probe_online=True, async_crawl=False, auto_start=False):
        calls.append({"user": user.username, "raw_text": raw_text, "deep_scan": deep_scan, "auto_start": auto_start})
        return {"ok": True, "added": [{"id": 999}], "auto_started": auto_start, "auto_started_count": 1 if auto_start else 0}

    monkeypatch.setattr(linkgrabber_service, "stage_links", fake_stage_links)
    r_add = bare.post(
        "/api/linkgrabber/add",
        json={"urls": "https://pixeldrain.com/u/demo123", "auto_start": True, "deep_scan": False},
        headers=hdrs,
    )
    assert r_add.status_code == 200
    assert r_add.get_json()["auto_started_count"] == 1
    assert calls[0] == {
        "user": "admin",
        "raw_text": "https://pixeldrain.com/u/demo123",
        "deep_scan": False,
        "auto_start": True,
    }

    # Cancel deletes package cleanly
    r_cancel = bare.post(
        f"/api/downloads/package/{pkg_id}/action", json={"action": "cancel"}, headers=hdrs
    )
    assert r_cancel.status_code == 200
    assert r_cancel.get_json()["deleted"] is True

    # Token list never exposes raw token/hash
    r_list = bare.get("/api/auth/extension-tokens", headers=hdrs)
    assert r_list.status_code == 200
    listed = r_list.get_json()["tokens"]
    assert any(t["id"] == token_id for t in listed)
    assert all("token_hash" not in t and "token" not in t for t in listed)

    # Non-admin user cannot revoke admin's token
    with app.app_context():
        other = User(username="alice", role="user", is_active_account=True)
        other.set_password("alicepw1")
        db.session.add(other)
        db.session.commit()
    other_client = app.test_client()
    r_other = other_client.post("/api/auth/extension-login", json={"username": "alice", "password": "alicepw1"})
    other_hdrs = {"Authorization": f"Bearer {r_other.get_json()['token']}"}
    assert other_client.delete(f"/api/auth/extension-tokens/{token_id}", headers=other_hdrs).status_code == 403

    # Revoke admin token -> immediately rejected (401)
    assert bare.delete(f"/api/auth/extension-tokens/{token_id}", headers=hdrs).status_code == 200
    assert bare.get("/api/poll", headers=hdrs).status_code == 401

    # Logout endpoint revokes Alice's token cleanly
    alice_tok = r_other.get_json()["token"]
    alice_hdrs = {"Authorization": f"Bearer {alice_tok}"}
    assert bare.post("/api/auth/extension-logout", headers=alice_hdrs).status_code == 200
    assert bare.get("/api/poll", headers=alice_hdrs).status_code == 401


def test_companion_extension_zip_contains_updated_files(admin_client):
    resp = admin_client.get("/api/downloads/companion-extension.zip")
    assert resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp.data)) as zf:
        names = set(zf.namelist())
        for fn in (
            "manifest.json",
            "background.js",
            "popup.html",
            "popup.js",
            "torloader_bridge.js",
            "captcha_isolator.js",
        ):
            assert f"torloader-companion-extension/{fn}" in names
        assert '"version": "1.2.0"' in zf.read("torloader-companion-extension/manifest.json").decode("utf-8")
