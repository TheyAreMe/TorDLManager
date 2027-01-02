"""
Tests for per-subsystem SOCKS5h routing telemetry, anonymity-first RAG aggregation,
rolling-window high-latency hysteresis, and /api/tor/test-subsystem endpoints.
"""
from __future__ import annotations

import time
from unittest.mock import patch

from app.models.setting import Setting
from app.services.tor_service import SUBSYSTEM_ERROR_DECAY_SECONDS, TorService, is_tor_transport_error, tor_service


def _base_green():
    return {
        "rag_status": "GREEN",
        "is_tor": True,
        "socks_reachable": True,
        "admin_clearnet_override": False,
        "transport_via_tor": True,
        "transport_label": "Traffic is routed through Tor",
        "message": "Secured via Tor network.",
    }


def test_latency_hysteresis_ignores_single_spike_and_recovers(app):
    svc = TorService()
    with app.app_context():
        # Single slow spike stays GREEN with informational note
        deg1, note1 = svc._evaluate_latency_degraded(9500, 8000)
        assert deg1 is False
        assert "spike" in note1.lower()

        # Second consecutive slow probe triggers AMBER
        deg2, note2 = svc._evaluate_latency_degraded(9100, 8000)
        assert deg2 is True
        assert "sustained" in note2.lower()

        # Still inside hysteresis band (6400..8000) -> remains AMBER
        deg3, _ = svc._evaluate_latency_degraded(7000, 8000)
        assert deg3 is True

        # Drops below 0.8 * 8000 (6400) -> clears back to GREEN
        deg4, _ = svc._evaluate_latency_degraded(5200, 8000)
        assert deg4 is False

        # Median of last 3 above threshold triggers AMBER even with alternating spikes
        svc._latency_samples.clear()
        assert svc._evaluate_latency_degraded(8500, 8000)[0] is False
        assert svc._evaluate_latency_degraded(3000, 8000)[0] is False
        assert svc._evaluate_latency_degraded(9200, 8000)[0] is True

        # Threshold == 0 disables latency-triggered AMBER completely
        assert svc._evaluate_latency_degraded(25000, 0)[0] is False


def test_subsystem_rag_overlay_and_error_decay(app):
    svc = TorService()
    with app.app_context():
        # All IDLE -> global stays GREEN
        ov_idle = svc.apply_subsystem_overlay(_base_green(), include_admin=True)
        assert ov_idle["rag_status"] == "GREEN"
        assert len(ov_idle["subsystems"]) == 6

        # Intentional Direct LAN on SFTP -> card is DIRECT_LAN, global stays GREEN
        svc.record_subsystem_event("sftp", ok=True, via_tor=False, mode="direct_lan")
        ov_lan = svc.apply_subsystem_overlay(_base_green(), include_admin=False)
        assert ov_lan["rag_status"] == "GREEN"
        sftp_card = next(s for s in ov_lan["subsystems"] if s["id"] == "sftp")
        assert sftp_card["status"] == "DIRECT_LAN"

        # Single subsystem Tor/SOCKS error -> global GREEN degrades to AMBER and names LinkGrabber
        svc.record_subsystem_event("linkgrabber", ok=False, via_tor=False, error="SOCKS5 timeout")
        ov_deg = svc.apply_subsystem_overlay(_base_green(), include_admin=False)
        assert ov_deg["rag_status"] == "AMBER"
        assert "LinkGrabber" in ov_deg["message"]
        assert "LinkGrabber" in ov_deg["degraded_subsystems"]

        # Next successful event restores GREEN immediately
        svc.record_subsystem_event("linkgrabber", ok=True, via_tor=True, exit_ip="185.220.101.9")
        ov_ok = svc.apply_subsystem_overlay(_base_green(), include_admin=False)
        assert ov_ok["rag_status"] == "GREEN"

        # Stale error past decay window auto-expires cleanly
        svc.record_subsystem_event("browser", ok=False, via_tor=False, error="Old SOCKS hiccup")
        svc._subsystems["browser"]["last_error_mono"] = time.monotonic() - (SUBSYSTEM_ERROR_DECAY_SECONDS + 5.0)
        ov_exp = svc.apply_subsystem_overlay(_base_green(), include_admin=False)
        assert ov_exp["rag_status"] == "GREEN"
        assert next(s for s in ov_exp["subsystems"] if s["id"] == "browser")["last_error"] == ""

        # Unexpected non-LAN clearnet bypass forces global RED
        svc.record_subsystem_event("downloader", ok=True, via_tor=False, mode="clearnet_override")
        ov_byp = svc.apply_subsystem_overlay(_base_green(), include_admin=False)
        assert ov_byp["rag_status"] == "RED"
        assert "Downloader" in ov_byp["bypassed_subsystems"]


def test_is_tor_transport_error_distinguishes_http_errors():
    assert is_tor_transport_error(RuntimeError("HTTP 404 Not Found")) is False
    assert is_tor_transport_error(RuntimeError("Remote server returned HTTP 403")) is False
    assert is_tor_transport_error(RuntimeError("SOCKSHTTPSConnectionPool: Failed to establish a new connection")) is True
    assert is_tor_transport_error(RuntimeError("Strict Tor Kill-Switch blocked request")) is True


def test_test_subsystem_api_rbac_and_distinct_isolation_keys(app, admin_client, alice_client):
    with app.app_context():
        tor_service._subsystems.clear()
        tor_service.invalidate_cache()
        Setting.set_val("tor_admin_clearnet_override", False)

    seen_iso_keys: list[str | None] = []

    def fake_probe(cfg, isolation_key=None):
        seen_iso_keys.append(isolation_key)
        return True, False, "185.220.101.77", 420, "Verified test circuit"

    with patch.object(tor_service, "_check_tcp_reachable", return_value=True), \
         patch.object(tor_service, "_probe_via_socks", side_effect=fake_probe):
        # Standard user cannot see 'updates' card and gets 403 testing it
        alice_st = alice_client.get("/api/tor/status").get_json()["tor"]
        alice_ids = [s["id"] for s in alice_st["subsystems"]]
        assert "updates" not in alice_ids
        assert alice_client.post("/api/tor/test-subsystem", json={"subsystem": "updates"}).status_code == 403
        assert alice_client.post("/api/tor/test-subsystem", json={"subsystem": "bogus"}).status_code == 400

        # Admin sees 'updates' card and tests all sections cleanly with distinct isolation keys
        admin_res = admin_client.post("/api/tor/test-subsystem", json={"subsystem": "all"})
        assert admin_res.status_code == 200
        body = admin_res.get_json()
        assert body["ok"] is True
        ids = [t["id"] for t in body["tested"]]
        assert set(ids) == {"browser", "downloader", "linkgrabber", "sftp", "proxy_bridge", "updates"}
        assert any(k and k.startswith("browser_u") for k in seen_iso_keys)
        assert any(k and k.startswith("lg_u") for k in seen_iso_keys)
        assert any(k == "tlsftp_diag" for k in seen_iso_keys)
        assert any(k == "update_check_diag" for k in seen_iso_keys)

    # Setting validation for tor_high_latency_ms
    r = admin_client.put("/api/settings/system", json={"tor_high_latency_ms": 12000})
    assert r.status_code == 200
    assert r.get_json()["system"]["tor_high_latency_ms"] == 12000
    r0 = admin_client.put("/api/settings/system", json={"tor_high_latency_ms": 0})
    assert r0.status_code == 200
    assert r0.get_json()["system"]["tor_high_latency_ms"] == 0
    # Restore default
    admin_client.put("/api/settings/system", json={"tor_high_latency_ms": 8000})
