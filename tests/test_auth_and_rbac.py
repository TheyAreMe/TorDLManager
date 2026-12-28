"""
Tests for Authentication, Role-Based Access Control (Admin vs. Standard User),
Multi-User Queue/Vault Isolation, SPA Routes, and Footer/Legal Modal Rendering.
"""
from app.extensions import db
from app.models.user import User
from app.services.storage_service import get_user_vault_root


def test_spa_routes_and_footer_legal_elements_render(client):
    for route in ("/", "/downloads", "/linkgrabber", "/transfers", "/settings", "/plugins"):
        resp = client.get(route)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "TorLoader" in html
        # Verify cleaned-up footer keeps Impressum trigger and full legal modal sections
        assert "openLegalModal('impressum')" in html
        assert "Impressum &amp; Legal Compliance Hub" in html
        assert "Liability Disclaimer" in html
        assert 'id="navTorIpText"' not in html
        assert 'id="appDialogModal"' in html


def test_unauthenticated_api_endpoints_blocked(client):
    for ep in ("/api/poll", "/api/tor/status", "/api/downloads/", "/api/linkgrabber/", "/api/transfers/vault", "/api/settings/", "/api/plugins/"):
        resp = client.get(ep)
        assert resp.status_code == 401


def test_standard_user_cannot_deactivate_tor_or_manage_users_or_plugins(alice_client):
    # Standard user cannot alter global Tor / Kill-Switch / Clearnet Override settings
    r1 = alice_client.put("/api/settings/system", json={"tor_strict_killswitch": False, "tor_admin_clearnet_override": True})
    assert r1.status_code == 403

    # Standard user cannot add or list users
    r2 = alice_client.get("/api/settings/users")
    assert r2.status_code == 403
    r3 = alice_client.post("/api/settings/users", json={"username": "mallory", "password": "password123"})
    assert r3.status_code == 403

    # Standard user cannot disable plugins or trigger global NEWNYM
    r4 = alice_client.put("/api/plugins/ytdlp_media", json={"enabled": False})
    assert r4.status_code == 403
    r5 = alice_client.post("/api/tor/newnym")
    assert r5.status_code == 403


def test_strict_per_user_vault_and_linkgrabber_isolation_with_admin_oversight(app, admin_client, alice_client, bob_client):
    # Stage link in Alice's LinkGrabber (without probing online)
    r_alice = alice_client.post(
        "/api/linkgrabber/add",
        json={"urls": "https://example.org/alice-secret.iso", "probe_online": False},
    )
    assert r_alice.status_code == 200
    assert r_alice.get_json()["added_count"] == 1

    # Bob's LinkGrabber must be completely empty
    r_bob_lg = bob_client.get("/api/linkgrabber/")
    assert r_bob_lg.get_json()["items"] == []

    # Place a completed file inside Alice's vault and verify Bob cannot see or download it
    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        bob = User.query.filter_by(username="bob").first()
        alice_id = alice.id
        alice_file = get_user_vault_root(alice) / "alice_report.txt"
        alice_file.write_text("confidential-alice-payload", encoding="utf-8")

    bob_vault = bob_client.get("/api/transfers/vault").get_json()["vault"]
    assert bob_vault["entries"] == []

    # Even if Bob passes ?user_id=<alice_id>, Bob stays sandboxed to Bob's own empty vault
    bob_attempt = bob_client.get(f"/api/transfers/vault/download?path=alice_report.txt&user_id={alice_id}")
    assert bob_attempt.status_code == 404

    # Path traversal outside user vault is strictly blocked
    traversal = bob_client.get("/api/transfers/vault/download?path=../alice/alice_report.txt")
    assert traversal.status_code == 404

    # Admin CAN inspect Alice's vault via ?user_id=<alice_id>
    admin_inspect = admin_client.get(f"/api/transfers/vault?user_id={alice_id}").get_json()
    assert admin_inspect["ok"] is True
    assert any(e["name"] == "alice_report.txt" for e in admin_inspect["vault"]["entries"])


def test_clipboard_monitor_preference_persists_per_user(alice_client, bob_client):
    r = alice_client.put(
        "/api/settings/personal",
        json={"clipboard_monitor": True, "clipboard_autostart": True},
    ).get_json()
    assert r["ok"] is True
    assert r["personal"]["clipboard_monitor"] is True
    assert r["personal"]["clipboard_autostart"] is True

    # Bob's clipboard monitor preference remains isolated (False by default)
    bob_settings = bob_client.get("/api/settings/").get_json()
    assert bob_settings["personal"]["clipboard_monitor"] is False
    assert bob_settings["personal"]["clipboard_autostart"] is False

    # Verify downloadable Windows background watcher script & signed token push endpoint
    ps1_resp = alice_client.get("/api/linkgrabber/clipboard-watcher.ps1")
    assert ps1_resp.status_code == 200
    ps1_text = ps1_resp.get_data(as_text=True)
    assert "$Token =" in ps1_text
    token = ps1_text.split('$Token = "')[1].split('"')[0]

    # Turn off autostart temporarily so we can verify LinkGrabber staging via clip-push
    alice_client.put("/api/settings/personal", json={"clipboard_autostart": False})
    push_res = alice_client.post(
        "/api/linkgrabber/clip-push",
        headers={"X-Clipboard-Token": token},
        json={"text": "Copied link: https://example.org/clipboard-captured.zip"},
    ).get_json()
    assert push_res["ok"] is True
    assert push_res["added_count"] == 1

    # Verify local-clipboard endpoint disables OS read when accessed through a LAN proxy (X-Forwarded-For)
    proxied = alice_client.get("/api/linkgrabber/local-clipboard", headers={"X-Forwarded-For": "192.168.178.20"}).get_json()
    assert proxied["supported"] is False

    # Verify auto_start=True on /api/linkgrabber/add promotes immediately to Downloads
    alice_client.put("/api/settings/personal", json={"clipboard_autostart": True})
    auto_res = alice_client.post(
        "/api/linkgrabber/add",
        json={
            "urls": "https://example.org/clipboard-autostart.zip",
            "probe_online": False,
            "auto_start": True,
        },
    ).get_json()
    assert auto_res["ok"] is True
    assert auto_res["auto_started"] is True
    assert auto_res["auto_started_count"] == 1
    assert auto_res["package_count"] == 1


def test_account_rename_self_and_admin_with_vault_migration(app, admin_client, alice_client, bob_client):
    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        bob = User.query.filter_by(username="bob").first()
        bob_id = bob.id
        (get_user_vault_root(alice) / "keep_me.txt").write_text("migrated-ok", encoding="utf-8")

    # 1. Standard user cannot rename another user via admin endpoint
    forbidden = alice_client.put(f"/api/settings/users/{bob_id}", json={"username": "hacked_bob"})
    assert forbidden.status_code == 403

    # 2. Standard user CAN rename their own account and their Vault files migrate seamlessly
    r_self = alice_client.post("/api/auth/rename", json={"username": "alice_prime"}).get_json()
    assert r_self["ok"] is True
    assert r_self["user"]["username"] == "alice_prime"

    vault_after = alice_client.get("/api/transfers/vault").get_json()["vault"]
    assert any(e["name"] == "keep_me.txt" for e in vault_after["entries"])

    # 3. Admin CAN rename any account
    r_admin = admin_client.put(f"/api/settings/users/{bob_id}", json={"username": "robert"}).get_json()
    assert r_admin["ok"] is True
    assert r_admin["user"]["username"] == "robert"



