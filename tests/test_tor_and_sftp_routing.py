"""
Tests for Tor RAG Telemetry (GREEN / AMBER / RED), Strict Tor Kill-Switch,
IsolateSOCKSAuth Stream Isolation, Fernet Credential Encryption, and
SFTP / FTP Tor vs. RFC1918 LAN Routing Policy & Badges.
"""
from unittest.mock import MagicMock, patch
import pytest

from app.models.transfer_profile import TransferProfile
from app.services.tor_service import TorKillSwitchError, tor_service


def test_tor_red_when_socks_unreachable_and_killswitch_blocks_clearnet(app, admin_client):
    with app.app_context():
        with patch.object(tor_service, "_check_tcp_reachable", return_value=False):
            tor_service.invalidate_cache()
            status = tor_service.probe_tor_connection(force=True, trigger="manual_test")
            assert status["rag_status"] == "RED"
            assert status["is_tor"] is False
            assert status["strict_killswitch"] is True

            with pytest.raises(TorKillSwitchError):
                tor_service.build_http_session(isolation_key="testpkg")


def test_tor_green_when_verified_over_socks5h_with_stream_isolation(app):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"IsTor": True, "IP": "185.220.101.33"}

    with app.app_context():
        with patch.object(tor_service, "_check_tcp_reachable", side_effect=lambda h, p, timeout=1.0: p == 9050), \
             patch("requests.Session.get", return_value=mock_resp):
            tor_service.invalidate_cache()
            status = tor_service.probe_tor_connection(force=True, trigger="manual_test")
            assert status["rag_status"] == "GREEN"
            assert status["is_tor"] is True
            assert status["outbound_ip"] == "185.220.101.33"
            assert status["transport_label"] == "Traffic is routed through Tor"

            sess, transport = tor_service.build_http_session(isolation_key="u1_pkg7")
            try:
                assert transport["via_tor"] is True
                assert transport["transport_label"] == "Traffic is routed through Tor"
                proxy = sess.proxies["https"]
                # Verify socks5h (remote DNS over Tor) + per-package IsolateSOCKSAuth credentials
                assert proxy.startswith("socks5h://tl_u1_pkg7_g")
                assert "@127.0.0.1:9050" in proxy
            finally:
                sess.close()


def test_admin_clearnet_override_sets_amber_and_unprotected_label(app, admin_client):
    resp = admin_client.put("/api/settings/system", json={"tor_admin_clearnet_override": True})
    assert resp.status_code == 200

    status_resp = admin_client.post("/api/tor/test").get_json()
    assert status_resp["tor"]["rag_status"] == "AMBER"
    assert status_resp["tor"]["transport_via_tor"] is False
    assert "NOT protected by Tor" in status_resp["tor"]["transport_label"]

    # Reset back to strict Tor protection
    admin_client.put("/api/settings/system", json={"tor_admin_clearnet_override": False})


def test_sftp_routing_policy_public_via_tor_vs_private_lan_direct(app, admin_client, alice_client):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"IsTor": True, "IP": "185.220.101.99"}

    with patch.object(tor_service, "_check_tcp_reachable", return_value=True), \
         patch("requests.Session.get", return_value=mock_resp):
        with app.app_context():
            tor_service.invalidate_cache()

        # 1. Public internet SFTP host -> routed through Tor
        pub = alice_client.get("/api/transfers/routing-preview?host=sftp.public-cloud.example.com").get_json()
        assert pub["ok"] is True
        assert pub["via_tor"] is True
        assert pub["transport_label"] == "Traffic is routed through Tor"

        # 2. .onion SFTP host -> routed through Tor
        onion = alice_client.get("/api/transfers/routing-preview?host=vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion").get_json()
        assert onion["via_tor"] is True
        assert onion["transport_label"] == "Traffic is routed through Tor"

        # 3. Private RFC1918 LAN NAS (192.168.178.45) -> direct LAN with explicit non-Tor warning label
        lan = alice_client.get("/api/transfers/routing-preview?host=192.168.178.45").get_json()
        assert lan["ok"] is True
        assert lan["via_tor"] is False
        assert "not protected by Tor" in lan["transport_label"]

        # 4. If Admin disables direct LAN transfers, RFC1918 LAN targets are blocked
        admin_client.put("/api/settings/system", json={"allow_lan_direct_transfer": False})
        lan_blocked = alice_client.get("/api/transfers/routing-preview?host=192.168.178.45").get_json()
        assert lan_blocked["ok"] is False
        assert lan_blocked["blocked"] is True


def test_transfer_profile_fernet_encryption_at_rest(app, alice_client):
    resp = alice_client.post(
        "/api/transfers/profiles",
        json={
            "name": "Home NAS SFTP",
            "protocol": "sftp",
            "host": "192.168.178.50",
            "port": 22,
            "username": "nasuser",
            "password": "SuperSecretNasPassword!",
            "remote_base_path": "/mnt/media",
        },
    )
    assert resp.status_code == 200
    prof_id = resp.get_json()["profile"]["id"]

    with app.app_context():
        from app.extensions import db
        prof = db.session.get(TransferProfile, prof_id)
        assert prof.password_enc != "SuperSecretNasPassword!"
        assert "SuperSecret" not in prof.password_enc
        assert prof.get_password() == "SuperSecretNasPassword!"


def test_tor_probe_recovers_from_transient_ssleoferror_on_check_torproject(app):
    """Regression test: transient SSLEOFError on check.torproject.org retries on a fresh circuit and stays GREEN."""
    import requests as req_lib

    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.json.return_value = {"IsTor": True, "IP": "185.220.101.88"}

    calls = []

    def flaky_get(self_sess, url, *args, **kwargs):
        calls.append((url, self_sess.proxies.get("https")))
        if len(calls) == 1:
            raise req_lib.exceptions.SSLError("EOF occurred in violation of protocol (_ssl.c:1081)")
        return ok_resp

    with app.app_context():
        with patch.object(tor_service, "_check_tcp_reachable", side_effect=lambda h, p, timeout=1.0: p == 9050), \
             patch("requests.Session.get", autospec=True, side_effect=flaky_get):
            tor_service.invalidate_cache()
            status = tor_service.probe_tor_connection(force=True, trigger="auto")
            assert status["rag_status"] == "GREEN"
            assert status["is_tor"] is True
            assert status["outbound_ip"] == "185.220.101.88"
            assert len(calls) == 2
            # Second attempt must use a distinct IsolateSOCKSAuth username so Tor picks a fresh circuit
            assert calls[0][1] != calls[1][1]


def test_favourite_sftp_targets_autoconnect_and_last_path_persistence(app, alice_client):
    r1 = alice_client.post(
        "/api/transfers/profiles",
        json={
            "name": "Media NAS",
            "protocol": "sftp",
            "host": "192.168.178.60",
            "port": 22,
            "username": "media",
            "password": "secret1",
            "remote_base_path": "/mnt/movies",
            "is_favorite": True,
            "auto_connect": True,
        },
    ).get_json()
    assert r1["ok"] is True
    p1_id = r1["profile"]["id"]
    assert r1["profile"]["is_favorite"] is True
    assert r1["profile"]["auto_connect"] is True

    # Adding a second auto_connect favourite automatically unpins auto_connect on the previous one
    r2 = alice_client.post(
        "/api/transfers/profiles",
        json={
            "name": "Backup Box",
            "protocol": "sftp",
            "host": "192.168.178.61",
            "port": 22,
            "username": "backup",
            "password": "secret2",
            "remote_base_path": "/srv/backups",
            "is_favorite": True,
            "auto_connect": True,
        },
    ).get_json()
    assert r2["ok"] is True
    p2_id = r2["profile"]["id"]

    profiles = {p["id"]: p for p in alice_client.get("/api/transfers/profiles").get_json()["profiles"]}
    assert profiles[p1_id]["auto_connect"] is False
    assert profiles[p2_id]["auto_connect"] is True

    # Navigating a remote folder with profile_id updates last_remote_path on that Favourite
    with patch(
        "app.routes.transfers_api.list_remote_directory",
        return_value={
            "ok": True,
            "current_path": "/srv/backups/2026",
            "parent_path": "/srv/backups",
            "entries": [],
            "via_tor": False,
            "transport_label": "Traffic is not protected by Tor (Direct LAN)",
        },
    ):
        browse = alice_client.post(
            "/api/transfers/remote/list",
            json={"profile_id": p2_id, "remote_path": "/srv/backups/2026"},
        ).get_json()
        assert browse["ok"] is True

    updated_profiles = {p["id"]: p for p in alice_client.get("/api/transfers/profiles").get_json()["profiles"]}
    assert updated_profiles[p2_id]["last_remote_path"] == "/srv/backups/2026"


def test_tor_exit_ip_geolocation_via_socks5h_and_offline_centroid_fallback(app, admin_client):
    onionoo_resp = MagicMock()
    onionoo_resp.status_code = 200
    onionoo_resp.json.return_value = {
        "relays": [
            {
                "nickname": "ForPrivacyNET",
                "fingerprint": "ABCD1234EF567890ABCD1234EF567890ABCD1234",
                "country": "de",
                "country_name": "Germany",
                "as": "AS205100",
                "as_name": "Stiftung Erneuerbare Freiheit",
                "latitude": None,
                "longitude": None,
                "city_name": None,
            }
        ]
    }
    geojs_resp = MagicMock()
    geojs_resp.status_code = 200
    geojs_resp.json.return_value = {
        "country_code": "DE",
        "country": "Germany",
        "region": "Hesse",
        "city": "Frankfurt am Main",
        "latitude": "50.1155",
        "longitude": "8.6842",
    }

    captured_proxies = []

    def fake_geo_get(self_sess, url, *args, **kwargs):
        captured_proxies.append((url, self_sess.proxies.get("https")))
        if "onionoo.torproject.org/details" in url:
            return onionoo_resp
        if "get.geojs.io" in url:
            return geojs_resp
        raise AssertionError(f"Unexpected URL: {url}")

    with app.app_context():
        tor_service._geo_cache.clear()
        cfg = tor_service.get_tor_settings()
        with patch("requests.Session.get", autospec=True, side_effect=fake_geo_get):
            geo = tor_service._geolocate_exit_ip(
                exit_ip="185.220.101.42",
                cfg=cfg,
                via_tor=True,
                allow_network=True,
            )

        assert geo["country_code"] == "DE"
        assert geo["country_name"] == "Germany"
        assert geo["city"] == "Frankfurt am Main"
        assert geo["lat"] == pytest.approx(50.1155)
        assert geo["lon"] == pytest.approx(8.6842)
        assert geo["nickname"] == "ForPrivacyNET"
        assert geo["fingerprint"] == "ABCD1234EF56"
        assert "AS205100" in geo["asn"]
        assert geo["location_label"] == "Frankfurt am Main, Germany"
        # Ensure every geolocation HTTP request traversed Tor socks5h:// (zero clearnet leak)
        assert len(captured_proxies) == 2
        assert all(p and p.startswith("socks5h://tl_geolookup_g") for _, p in captured_proxies)

        # Verify offline country centroid fallback when network lookup is disabled/unavailable
        offline_geo = tor_service._geolocate_exit_ip(
            exit_ip="179.43.175.10",
            cfg=cfg,
            via_tor=True,
            fallback_cc="CH",
            allow_network=False,
        )
        assert offline_geo["country_code"] == "CH"
        assert offline_geo["country_name"] == "Switzerland"
        assert offline_geo["lat"] is not None and offline_geo["lon"] is not None
        assert offline_geo["location_label"] == "Switzerland"

    # Verify Home dashboard renders the world map container, top popup container, and world_map.js bundle
    home_html = admin_client.get("/").get_data(as_text=True)
    assert 'id="homeTorMapContainer"' in home_html
    assert 'id="topInteractionPopup"' in home_html
    assert "js/world_map.js" in home_html


def test_tor_control_port_hop_geo_fallback(app):
    """Verifies Guard/Relay hops fall back to cached Tor-routed geolocation when ip-to-country is empty."""
    from stem import CircStatus

    fake_circ = MagicMock()
    fake_circ.status = CircStatus.BUILT
    fake_circ.purpose = "GENERAL"
    fake_circ.path = [
        ("FP_GUARD_1234", "GuardCH"),
        ("FP_RELAY_5678", "RelayNL"),
        ("FP_EXIT_90123", "ExitDE"),
    ]

    ns_map = {
        "FP_GUARD_1234": MagicMock(address="179.43.175.11"),
        "FP_RELAY_5678": MagicMock(address="192.42.116.12"),
        "FP_EXIT_90123": MagicMock(address="185.220.101.42"),
    }

    fake_ctrl = MagicMock()
    fake_ctrl.__enter__.return_value = fake_ctrl
    fake_ctrl.__exit__.return_value = False
    fake_ctrl.get_info.side_effect = lambda key, default="": (
        "NOTICE BOOTSTRAP PROGRESS=100 TAG=done"
        if key == "status/bootstrap-phase"
        else ("DE" if key == "ip-to-country/185.220.101.42" else "")
    )
    fake_ctrl.get_circuits.return_value = [fake_circ]
    fake_ctrl.get_network_status.side_effect = lambda fp, default=None: ns_map.get(fp, default)

    def fake_geo(exit_ip, cfg, via_tor=True, fallback_cc="", allow_network=None):
        assert via_tor is True
        if exit_ip == "179.43.175.11":
            return {"country_code": "CH", "country_name": "Switzerland", "lat": 47.37, "lon": 8.54}
        if exit_ip == "192.42.116.12":
            return {"country_code": "NL", "country_name": "Netherlands", "lat": 52.37, "lon": 4.90}
        return {"country_code": "DE", "country_name": "Germany", "lat": 50.11, "lon": 8.68}

    with app.app_context():
        cfg = tor_service.get_tor_settings()
        with (
            patch.object(tor_service, "_check_tcp_reachable", return_value=True),
            patch("stem.control.Controller.from_port", return_value=fake_ctrl),
            patch.object(tor_service, "_geolocate_exit_ip", side_effect=fake_geo) as geo_spy,
        ):
            meta = tor_service._query_control_port(cfg, exit_ip="185.220.101.42")

        assert meta["control_reachable"] is True
        assert len(meta["circuit_hops"]) == 3
        roles = [h["role"] for h in meta["circuit_hops"]]
        ccs = [h["country"] for h in meta["circuit_hops"]]
        assert roles == ["Guard", "Relay", "Exit"]
        assert ccs == ["CH", "NL", "DE"]
        assert meta["circuit_hops"][0]["lat"] == pytest.approx(47.37)
        assert meta["circuit_hops"][1]["lon"] == pytest.approx(4.90)
        assert geo_spy.call_count == 2


def test_transfer_automation_rules_crud_and_rbac(app, alice_client, bob_client):
    """Alice cannot reference Bob's profile or edit/delete/read Bob's automation rules or logs."""
    bob_prof = bob_client.post(
        "/api/transfers/profiles",
        json={
            "name": "Bob Private NAS",
            "protocol": "sftp",
            "host": "192.168.178.90",
            "port": 22,
            "username": "bob",
            "password": "bobsecret",
            "remote_base_path": "/bob",
        },
    ).get_json()["profile"]

    alice_prof = alice_client.post(
        "/api/transfers/profiles",
        json={
            "name": "Alice NAS",
            "protocol": "sftp",
            "host": "192.168.178.91",
            "port": 22,
            "username": "alice",
            "password": "alicesecret",
            "remote_base_path": "/media",
        },
    ).get_json()["profile"]

    # Alice trying to point a rule at Bob's profile must be rejected
    bad_cross = alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Steal Bob Server",
            "trigger_scope": "item",
            "profile_id": bob_prof["id"],
            "remote_dest_dir": "/steal",
        },
    )
    assert bad_cross.status_code == 400

    # Alice creates a valid item rule
    created = alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Archive MKVs",
            "trigger_scope": "item",
            "profile_id": alice_prof["id"],
            "remote_dest_dir": "/incoming/movies",
            "file_category": "video",
            "filename_pattern": "*.mkv",
            "preserve_subfolder": True,
            "delete_local_after_transfer": True,
            "priority": 10,
        },
    )
    assert created.status_code == 201
    rule = created.get_json()["rule"]
    assert rule["profile_name"] == "Alice NAS"
    assert rule["delete_local_after_transfer"] is True

    # Bob cannot see, edit, or delete Alice's rule
    assert bob_client.get("/api/transfers/rules").get_json()["rules"] == []
    assert bob_client.put(f"/api/transfers/rules/{rule['id']}", json={"enabled": False}).status_code == 404
    assert bob_client.delete(f"/api/transfers/rules/{rule['id']}").status_code == 404

    # Alice toggles enabled via lightweight PUT
    toggled = alice_client.put(f"/api/transfers/rules/{rule['id']}", json={"enabled": False})
    assert toggled.status_code == 200
    assert toggled.get_json()["rule"]["enabled"] is False

    # Transfers view renders the new automation rules card & log panel
    html = alice_client.get("/transfers").get_data(as_text=True)
    assert 'id="transferRulesCard"' in html
    assert 'id="trRuleForm"' in html
    assert 'id="trRuleLogsTableBody"' in html


def test_transfer_automation_matching_parallel_deferred_delete_and_failure_preserve(app, alice_client):
    """
    Verifies:
    - item vs package matching (glob, regex, category, min/max size, disabled skipped, priority order)
    - deleting rule + non-deleting rule both run; Vault copy is kept while sibling is queued/running
    - once both succeed, Vault copy is deleted & empty parent folder removed (Vault root intact)
    - when a sibling rule fails, Vault copy is preserved and error/warning persists in logs after Clear Finished
    """
    from app.extensions import db
    from app.models.package import DownloadItem, DownloadPackage
    from app.models.transfer_profile import RemoteTransferJob, TransferAutomationLog, TransferAutomationRule
    from app.models.user import User
    from app.services.sftp_transfer_service import sftp_transfer_manager
    from app.services.storage_service import get_user_vault_root
    from app.services.transfer_rules_service import (
        finalize_deferred_deletions,
        find_matching_rules,
        trigger_transfer_rules_for_completed_item,
    )

    p1 = alice_client.post(
        "/api/transfers/profiles",
        json={"name": "Primary NAS", "protocol": "sftp", "host": "192.168.178.10", "port": 22, "username": "u", "password": "pw"},
    ).get_json()["profile"]
    p2 = alice_client.post(
        "/api/transfers/profiles",
        json={"name": "Backup NAS", "protocol": "sftp", "host": "192.168.178.11", "port": 22, "username": "u", "password": "pw"},
    ).get_json()["profile"]

    r_del = alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Move Video",
            "trigger_scope": "item",
            "profile_id": p1["id"],
            "remote_dest_dir": "/movies",
            "file_category": "video",
            "filename_pattern": "*.mkv",
            "preserve_subfolder": True,
            "delete_local_after_transfer": True,
            "priority": 10,
        },
    ).get_json()["rule"]
    r_copy = alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Mirror Video",
            "trigger_scope": "item",
            "profile_id": p2["id"],
            "remote_dest_dir": "/backup",
            "package_pattern": "show",
            "min_size_bytes": 10,
            "max_size_bytes": 5000,
            "delete_local_after_transfer": False,
            "priority": 20,
        },
    ).get_json()["rule"]
    alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Disabled Rule",
            "trigger_scope": "item",
            "profile_id": p1["id"],
            "remote_dest_dir": "/nope",
            "enabled": False,
            "priority": 5,
        },
    )

    with app.app_context():
        user = User.query.filter_by(username="alice").first()
        vault_root = get_user_vault_root(user)
        sub_dir = vault_root / "MyShow"
        sub_dir.mkdir(parents=True, exist_ok=True)
        fpath = sub_dir / "ep01.mkv"
        fpath.write_bytes(b"X" * 128)

        pkg = DownloadPackage(user_id=user.id, name="MyShow S01", target_subfolder="MyShow", status="completed")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=user.id,
            url="https://example.com/ep01.mkv",
            filename="ep01.mkv",
            final_rel_path="MyShow/ep01.mkv",
            total_bytes=128,
            downloaded_bytes=128,
            status="completed",
        )
        db.session.add(item)
        db.session.commit()

        matched = find_matching_rules(user.id, scope="item", filename="ep01.mkv", package_name="MyShow S01", file_size_bytes=128)
        assert [r.id for r in matched] == [r_del["id"], r_copy["id"]]

        # Stub background submission so we can step completions in exact order
        with patch.object(sftp_transfer_manager, "submit_job", return_value=None):
            jobs = trigger_transfer_rules_for_completed_item(user, item, pkg, run_sync=False)
        assert len(jobs) == 2
        j_del, j_copy = jobs[0], jobs[1]
        assert j_del.delete_local_on_complete is True
        assert j_del.remote_path == "/movies/MyShow/ep01.mkv"
        assert j_copy.delete_local_on_complete is False
        assert j_copy.remote_path == "/backup/ep01.mkv"
        assert j_del.rule_batch_id == j_copy.rule_batch_id

        # Complete ONLY deleting rule first -> sibling is still queued -> Vault file MUST remain
        j_del.status = "completed"
        j_del.transferred_bytes = 128
        db.session.commit()
        finalize_deferred_deletions(user.id, j_del.id)
        assert fpath.exists()

        # Now complete sibling rule -> BOTH verified -> Vault file & empty parent folder removed, root intact
        j_copy.status = "completed"
        j_copy.transferred_bytes = 128
        db.session.commit()
        finalize_deferred_deletions(user.id, j_copy.id)
        assert not fpath.exists()
        assert not sub_dir.exists()
        assert vault_root.exists()

        # Second scenario: sibling fails -> Vault file MUST be preserved & error/warning logged persistently
        # (pkg was auto-pruned when its only Vault file was deleted!)
        pkg2 = DownloadPackage(user_id=user.id, name="MyShow S02", target_subfolder="MyShow2", status="completed")
        db.session.add(pkg2)
        db.session.flush()
        sub_dir2 = vault_root / "MyShow2"
        sub_dir2.mkdir(parents=True, exist_ok=True)
        fpath2 = sub_dir2 / "ep02.mkv"
        fpath2.write_bytes(b"Y" * 128)
        item2 = DownloadItem(
            package_id=pkg2.id,
            user_id=user.id,
            url="https://example.com/ep02.mkv",
            filename="ep02.mkv",
            final_rel_path="MyShow2/ep02.mkv",
            total_bytes=128,
            downloaded_bytes=128,
            status="completed",
        )
        db.session.add(item2)
        db.session.commit()

        with patch.object(sftp_transfer_manager, "submit_job", return_value=None):
            jobs2 = trigger_transfer_rules_for_completed_item(user, item2, pkg2, run_sync=False)
        j2_del, j2_copy = jobs2[0], jobs2[1]
        j2_del.status = "completed"
        j2_del.transferred_bytes = 128
        j2_copy.status = "error"
        j2_copy.error_message = "SSH authentication failed"
        db.session.commit()
        finalize_deferred_deletions(user.id, j2_copy.id)

        assert fpath2.exists()
        db.session.refresh(j2_del)
        assert "Vault copy kept" in j2_del.error_message
        assert "SSH authentication failed" in j2_del.error_message

        # Even after clearing finished jobs, the persistent automation log retains the explanation
        alice_client.post("/api/transfers/jobs/clear")
        logs = alice_client.get("/api/transfers/rules/logs").get_json()["logs"]
        assert any("Vault copy kept" in entry["message"] for entry in logs)


def test_package_rule_trigger_and_killswitch_error_log(app, alice_client):
    """Package-level rules trigger once per package and Tor Kill-Switch errors persist on rule & logs."""
    from app.extensions import db
    from app.models.package import DownloadItem, DownloadPackage
    from app.models.transfer_profile import RemoteTransferJob, TransferAutomationRule
    from app.models.user import User
    from app.services.sftp_transfer_service import sftp_transfer_manager
    from app.services.storage_service import get_user_vault_root
    from app.services.transfer_rules_service import trigger_transfer_rules_for_completed_package

    pub_prof = alice_client.post(
        "/api/transfers/profiles",
        json={"name": "Public Tor SFTP", "protocol": "sftp", "host": "sftp.public.example.com", "port": 22, "username": "u", "password": "pw"},
    ).get_json()["profile"]
    rule = alice_client.post(
        "/api/transfers/rules",
        json={
            "name": "Upload Full Show",
            "trigger_scope": "package",
            "profile_id": pub_prof["id"],
            "remote_dest_dir": "/shows",
            "package_pattern": "Yellowstone",
            "delete_local_after_transfer": True,
        },
    ).get_json()["rule"]

    with app.app_context():
        user = User.query.filter_by(username="alice").first()
        vault_root = get_user_vault_root(user)
        sub_dir = vault_root / "Yellowstone_S05"
        sub_dir.mkdir(parents=True, exist_ok=True)
        fpath = sub_dir / "ep14.mp4"
        fpath.write_bytes(b"Z" * 64)

        pkg = DownloadPackage(user_id=user.id, name="Yellowstone S05", target_subfolder="Yellowstone_S05", status="completed")
        db.session.add(pkg)
        db.session.flush()
        db.session.add(
            DownloadItem(
                package_id=pkg.id,
                user_id=user.id,
                url="https://example.com/ep14.mp4",
                filename="ep14.mp4",
                final_rel_path="Yellowstone_S05/ep14.mp4",
                total_bytes=64,
                downloaded_bytes=64,
                status="completed",
            )
        )
        db.session.commit()

        # Simulate Strict Tor Kill-Switch blocking dispatch to public host
        with patch.object(
            tor_service,
            "evaluate_remote_transfer_routing",
            side_effect=TorKillSwitchError("Tor SOCKS5 unreachable (Strict Kill-Switch active)"),
        ):
            jobs = trigger_transfer_rules_for_completed_package(user, pkg, run_sync=False)

        assert len(jobs) == 1
        assert jobs[0].status == "error"
        assert jobs[0].transport_via_tor is False
        assert jobs[0].local_rel_path == "Yellowstone_S05"
        assert fpath.exists()

        refreshed_rule = db.session.get(TransferAutomationRule, rule["id"])
        assert "Kill-Switch" in refreshed_rule.last_error
        assert refreshed_rule.last_error_at is not None

        err_logs = alice_client.get("/api/transfers/rules/logs?level=error").get_json()
        assert err_logs["error_count"] >= 1
        assert any("Kill-Switch" in e["message"] for e in err_logs["logs"])

        # Clearing logs resets persistent rule error indicator
        alice_client.delete("/api/transfers/rules/logs")
        refreshed_rule = db.session.get(TransferAutomationRule, rule["id"])
        assert refreshed_rule.last_error == ""

        # With LAN/Mock routing allowed, package trigger targets subfolder directly
        with patch.object(
            tor_service,
            "evaluate_remote_transfer_routing",
            return_value={"via_tor": True, "transport_label": "Traffic is routed through Tor"},
        ), patch.object(sftp_transfer_manager, "submit_job", return_value=None):
            ok_jobs = trigger_transfer_rules_for_completed_package(user, pkg, run_sync=False)
        assert len(ok_jobs) == 1
        assert ok_jobs[0].remote_path == "/shows/Yellowstone_S05"


def test_ftp_directory_upload_uses_ftp_mkdirs_not_sftp_mkdirs(app, alice_client):
    """Regression test for line 440 NameError: FTP directory upload must call _ftp_mkdirs(ftp, ...)."""
    from app.models.user import User
    from app.services.sftp_transfer_service import sftp_transfer_manager
    from app.services.storage_service import get_user_vault_root

    with app.app_context():
        user = User.query.filter_by(username="alice").first()
        vault_root = get_user_vault_root(user)
        folder = vault_root / "FtpPack"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "hello.txt").write_bytes(b"hello ftp")

        fake_ftp = MagicMock()
        fake_ftp.storbinary.side_effect = lambda cmd, f, blocksize=65536, callback=None: callback(f.read())

        with patch(
            "app.services.sftp_transfer_service._open_ftp_session",
            return_value=(fake_ftp, {"via_tor": False, "transport_label": "Traffic is not protected by Tor (Direct LAN)"}),
        ), patch.object(sftp_transfer_manager, "_ftp_mkdirs") as mkdirs_spy:
            job = sftp_transfer_manager.enqueue_upload(
                user=user,
                params={"protocol": "ftp", "host": "192.168.178.55", "port": 21, "username": "u", "password": "pw"},
                local_rel_path="FtpPack",
                remote_dest_dir="/uploads",
                run_sync=True,
            )

        assert job.status == "completed"
        assert job.transferred_bytes == 9
        mkdirs_spy.assert_any_call(fake_ftp, "/uploads/FtpPack")


def test_home_dashboard_tor_history_section_and_poll(app, admin_client):
    """Home Tor Status Overview card renders compact Recent Tor History populated via /api/poll."""
    from app.extensions import db
    from app.models.transfer_profile import TorAudit

    with app.app_context():
        db.session.add(
            TorAudit(
                rag_status="GREEN",
                is_tor=True,
                outbound_ip="185.220.101.173",
                exit_nickname="relayon0173",
                exit_country="DE",
                latency_ms=310,
                trigger="auto",
            )
        )
        db.session.commit()

    html = admin_client.get("/").get_data(as_text=True)
    assert 'id="homeTorHistoryList"' in html

    poll = admin_client.get("/api/poll").get_json()
    assert poll["ok"] is True
    assert isinstance(poll.get("tor_audits"), list)
    assert any(a.get("exit_nickname") == "relayon0173" for a in poll["tor_audits"])


def test_control_port_diagnostics_and_onionoo_fingerprint_fallback(app, admin_client):
    """
    Verifies:
    - ControlPort auth/cookie PermissionError is exposed in control_error (not swallowed)
    - When get_network_status() returns None for Guard/Relay, Onionoo ?lookup=<fp> runs strictly over socks5h://
    - Tor Diagnostics modal renders the new ControlPort & Circuit Hops panel
    """
    from stem import CircStatus

    # 1. Modal template renders diagnostic elements
    html = admin_client.get("/").get_data(as_text=True)
    for el_id in ("torDiagControlCard", "torDiagCtrlBadge", "torDiagCtrlDetail", "torDiagHopsRow"):
        assert f'id="{el_id}"' in html

    with app.app_context():
        cfg = tor_service.get_tor_settings()

        # 2. TCP unreachable surfaces explicit control_error
        with patch.object(tor_service, "_check_tcp_reachable", return_value=False):
            meta_down = tor_service._query_control_port(cfg, exit_ip="185.220.101.42", via_tor=True)
        assert meta_down["control_reachable"] is False
        assert "unreachable" in meta_down["control_error"].lower()

        # 3. Auth/cookie PermissionError is explicitly surfaced
        auth_ctrl = MagicMock()
        auth_ctrl.__enter__.return_value = auth_ctrl
        auth_ctrl.__exit__.return_value = False
        auth_ctrl.authenticate.side_effect = PermissionError("Unable to read /run/tor/control.authcookie")
        with (
            patch.object(tor_service, "_check_tcp_reachable", return_value=True),
            patch("stem.control.Controller.from_port", return_value=auth_ctrl),
        ):
            meta_auth = tor_service._query_control_port(cfg, exit_ip="185.220.101.42", via_tor=True)
        assert meta_auth["control_reachable"] is False
        assert "auth/query failed" in meta_auth["control_error"].lower()
        assert "PermissionError" in meta_auth["control_error"]

        # 4. Onionoo fingerprint lookup fallback over socks5h:// when get_network_status() lacks IPs
        fp_g = "A" * 40
        fp_r = "B" * 40
        fp_e = "C" * 40
        fake_circ = MagicMock()
        fake_circ.status = CircStatus.BUILT
        fake_circ.purpose = "GENERAL"
        fake_circ.path = [(fp_g, "GuardCH"), (fp_r, "RelayNL"), (fp_e, "ExitDE")]

        fake_ctrl = MagicMock()
        fake_ctrl.__enter__.return_value = fake_ctrl
        fake_ctrl.__exit__.return_value = False
        fake_ctrl.get_info.side_effect = lambda key, default="": (
            "NOTICE BOOTSTRAP PROGRESS=100 TAG=done"
            if key == "status/bootstrap-phase"
            else ("DE" if key == "ip-to-country/185.220.101.42" else "")
        )
        fake_ctrl.get_circuits.return_value = [fake_circ]
        fake_ctrl.get_network_status.return_value = None  # Simulate missing local consensus addresses

        captured_urls = []

        def fake_oo_get(self_sess, url, *args, **kwargs):
            proxy = self_sess.proxies.get("https") or ""
            assert proxy.startswith("socks5h://tl_geolookup_g")
            captured_urls.append(url)
            resp = MagicMock()
            resp.status_code = 200
            if fp_g in url:
                resp.json.return_value = {
                    "relays": [{"nickname": "GuardCH", "or_addresses": ["179.43.175.11:9001"], "country": "ch", "country_name": "Switzerland", "latitude": 47.37, "longitude": 8.54}]
                }
            elif fp_r in url:
                resp.json.return_value = {
                    "relays": [{"nickname": "RelayNL", "or_addresses": ["192.42.116.12:443"], "country": "nl", "country_name": "Netherlands", "latitude": 52.37, "longitude": 4.90}]
                }
            else:
                resp.json.return_value = {"relays": []}
            return resp

        tor_service._fp_geo_cache.clear()
        tor_service._enable_network_geo_in_tests = True
        try:
            with (
                patch.object(tor_service, "_check_tcp_reachable", return_value=True),
                patch("stem.control.Controller.from_port", return_value=fake_ctrl),
                patch("requests.Session.get", autospec=True, side_effect=fake_oo_get),
            ):
                meta_fp = tor_service._query_control_port(cfg, exit_ip="185.220.101.42", via_tor=True)
        finally:
            tor_service._enable_network_geo_in_tests = False

        assert meta_fp["control_reachable"] is True
        assert meta_fp["control_error"] == ""
        assert len(meta_fp["circuit_hops"]) == 3
        assert [h["country"] for h in meta_fp["circuit_hops"]] == ["CH", "NL", "DE"]
        assert meta_fp["circuit_hops"][0]["geo_source"] == "onionoo-fp"
        assert meta_fp["circuit_hops"][1]["geo_source"] == "onionoo-fp"
        assert "3/3 hops mapped" in meta_fp["hop_status"]
        assert any(f"lookup={fp_g}" in u for u in captured_urls)
        assert any(f"lookup={fp_r}" in u for u in captured_urls)


def test_query_control_port_matches_circuit_by_verified_exit_ip(app):
    """Prevents unrelated first GENERAL circuit (e.g. 'juniper') from masking the actual verified exit relay."""
    from stem import CircStatus

    circ_wrong = MagicMock()
    circ_wrong.status = CircStatus.BUILT
    circ_wrong.purpose = "GENERAL"
    circ_wrong.path = [("FP_G1", "GuardA"), ("FP_R1", "RelayA"), ("FP_WRONG", "juniper")]

    circ_right = MagicMock()
    circ_right.status = CircStatus.BUILT
    circ_right.purpose = "GENERAL"
    circ_right.path = [("FP_G2", "GuardB"), ("FP_R2", "RelayB"), ("FP_RIGHT", "NTH93R2")]

    ns_map = {
        "FP_G1": MagicMock(address="179.43.175.11"),
        "FP_R1": MagicMock(address="185.220.101.10"),
        "FP_WRONG": MagicMock(address="185.220.101.99"),
        "FP_G2": MagicMock(address="179.43.175.20"),
        "FP_R2": MagicMock(address="185.220.102.20"),
        "FP_RIGHT": MagicMock(address="192.42.116.93"),
    }

    fake_ctrl = MagicMock()
    fake_ctrl.__enter__.return_value = fake_ctrl
    fake_ctrl.__exit__.return_value = False
    fake_ctrl.get_info.side_effect = lambda key, default="": (
        "NOTICE BOOTSTRAP PROGRESS=100 TAG=done"
        if key == "status/bootstrap-phase"
        else ("NL" if key.endswith("192.42.116.93") else "DE")
    )
    fake_ctrl.get_circuits.return_value = [circ_wrong, circ_right]
    fake_ctrl.get_network_status.side_effect = lambda fp, default=None: ns_map.get(fp, default)

    with app.app_context():
        cfg = tor_service.get_tor_settings()
        with (
            patch.object(tor_service, "_check_tcp_reachable", return_value=True),
            patch("stem.control.Controller.from_port", return_value=fake_ctrl),
        ):
            meta_match = tor_service._query_control_port(cfg, exit_ip="192.42.116.93", via_tor=False)
            assert meta_match["matched_exit_ip"] is True
            assert meta_match["exit_nickname"] == "NTH93R2"

            # When exit_ip is not in any open circuit, matched_exit_ip is False and hop_status flags sample circuit
            meta_miss = tor_service._query_control_port(cfg, exit_ip="185.129.61.10", via_tor=False)
            assert meta_miss["matched_exit_ip"] is False
            assert "sample circuit" in meta_miss["hop_status"]








