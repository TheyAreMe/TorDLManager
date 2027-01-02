"""Tests verifying optional Docker/Podman readiness without breaking bare-metal installs."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from app.services.tor_proxy_bridge import TorPopupProxyBridge
from app.services.tor_service import TorService
from app.services import update_service as upd_mod
from app.services.update_service import update_service

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_resolve_control_host_bare_metal_and_container() -> None:
    # Bare-metal IPv4 / IPv6 literals pass straight through without DNS lookups.
    with patch("app.services.tor_service.socket.gethostbyname") as mock_dns:
        assert TorService._resolve_control_host("127.0.0.1") == "127.0.0.1"
        assert TorService._resolve_control_host("::1") == "::1"
        mock_dns.assert_not_called()

    # Container service hostnames (e.g. 'tor') resolve to IPv4 for Stem 1.8.2.
    with patch("app.services.tor_service.socket.gethostbyname", return_value="172.20.0.2") as mock_dns:
        assert TorService._resolve_control_host("tor") == "172.20.0.2"
        mock_dns.assert_called_once_with("tor")


def test_bridge_lan_9050_toggle_preserves_bare_metal_default(monkeypatch) -> None:
    # Default (unset / bare metal): still attempts <LAN_IP>:9050 bind.
    monkeypatch.delenv("TOR_BRIDGE_BIND_LAN_9050", raising=False)
    b1 = TorPopupProxyBridge(bind_host="0.0.0.0", port=9052)
    bound_calls_default: list[tuple[str, int]] = []
    with (
        patch("app.services.tor_proxy_bridge._discover_local_lan_ips", return_value=["192.168.1.50"]),
        patch.object(b1, "_get_upstream_tor_addr", return_value=("127.0.0.1", 9050)),
        patch.object(
            b1,
            "_bind_listener",
            side_effect=lambda h, p: (bound_calls_default.append((h, p)), b1._server_socks.append(object()))[0],
        ),
    ):
        b1.start()
    assert ("0.0.0.0", 9052) in bound_calls_default
    assert ("192.168.1.50", 9050) in bound_calls_default

    # Container mode (TOR_BRIDGE_BIND_LAN_9050=false): binds :9052 only.
    monkeypatch.setenv("TOR_BRIDGE_BIND_LAN_9050", "false")
    b2 = TorPopupProxyBridge(bind_host="0.0.0.0", port=9052)
    bound_calls_container: list[tuple[str, int]] = []
    with (
        patch("app.services.tor_proxy_bridge._discover_local_lan_ips", return_value=["172.20.0.3"]),
        patch.object(b2, "_get_upstream_tor_addr", return_value=("tor", 9050)),
        patch.object(
            b2,
            "_bind_listener",
            side_effect=lambda h, p: (bound_calls_container.append((h, p)), b2._server_socks.append(object()))[0],
        ),
    ):
        b2.start()
    assert bound_calls_container == [("0.0.0.0", 9052)]


def test_container_detection_and_bare_metal_non_regression(monkeypatch) -> None:
    orig_exists = Path.exists

    def _fake_exists_none(self: Path) -> bool:
        if str(self).replace("\\", "/") in ("/.dockerenv", "/run/.containerenv"):
            return False
        return orig_exists(self)

    monkeypatch.delenv("TORLOADER_IN_DOCKER", raising=False)
    monkeypatch.delenv("TORLOADER_IN_CONTAINER", raising=False)
    monkeypatch.delenv("SERVER_SOFTWARE", raising=False)
    monkeypatch.delenv("GUNICORN_CMD_ARGS", raising=False)
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)

    with patch.object(Path, "exists", _fake_exists_none):
        assert upd_mod._is_container_env() == ""
        assert upd_mod._detect_restart_mode() == "manual"
        monkeypatch.setenv("SERVER_SOFTWARE", "gunicorn/22.0.0")
        assert upd_mod._detect_restart_mode() == "gunicorn"
        monkeypatch.delenv("SERVER_SOFTWARE", raising=False)
        monkeypatch.setenv("INVOCATION_ID", "abc123")
        assert upd_mod._detect_restart_mode() == "systemd"
        monkeypatch.delenv("INVOCATION_ID", raising=False)

    # Docker env override
    monkeypatch.setenv("TORLOADER_IN_DOCKER", "1")
    assert upd_mod._is_container_env() == "docker"
    assert upd_mod._detect_restart_mode() == "docker"
    monkeypatch.delenv("TORLOADER_IN_DOCKER", raising=False)

    # Podman marker file (/run/.containerenv)
    def _fake_exists_podman(self: Path) -> bool:
        if str(self).replace("\\", "/") == "/run/.containerenv":
            return True
        if str(self).replace("\\", "/") == "/.dockerenv":
            return False
        return orig_exists(self)

    with patch.object(Path, "exists", _fake_exists_podman):
        assert upd_mod._is_container_env() == "podman"
        assert upd_mod._detect_restart_mode() == "podman"


def test_update_install_blocked_in_container_mode(admin_client, app, monkeypatch) -> None:
    from app.models.setting import Setting

    with app.app_context():
        Setting.set_val(
            "update_check_latest_json",
            {
                "tag_name": "v9.9.9",
                "name": "v9.9.9",
                "html_url": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v9.9.9",
                "tarball_url": "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v9.9.9",
                "body": "Test release",
                "via_tor": True,
                "source": "github_api",
            },
            "json",
        )

    monkeypatch.setenv("TORLOADER_IN_DOCKER", "1")
    r_st = admin_client.get("/api/settings/updates/status")
    assert r_st.status_code == 200
    st = r_st.get_json()["update_status"]
    assert st["update_available"] is True
    assert st["container_runtime"] == "docker"
    assert st["install_mode"] == "docker"
    assert st["can_self_update"] is False

    r_inst = admin_client.post("/api/settings/updates/install", json={"tag_name": "v9.9.9"})
    assert r_inst.status_code == 400
    assert "docker compose" in (r_inst.get_json().get("error") or "").lower()

    # Outside container mode, can_self_update remains enabled on writable dirs.
    monkeypatch.delenv("TORLOADER_IN_DOCKER", raising=False)
    monkeypatch.delenv("TORLOADER_IN_CONTAINER", raising=False)
    with patch("app.services.update_service._is_container_env", return_value=""):
        with app.app_context():
            bare_st = update_service.get_cached_status()
            assert bare_st["container_runtime"] == ""
            assert bare_st["can_self_update"] is True


def test_docker_files_isolated_and_clean() -> None:
    expected = (
        ".dockerignore",
        "docker/Dockerfile",
        "docker/docker-compose.yml",
        "docker/.env.example",
        "docker/entrypoint.sh",
        "docker/tor/Dockerfile",
        "docker/tor/entrypoint.sh",
        "docs/INSTALL.md",
    )
    for rel in expected:
        assert (REPO_ROOT / rel).is_file(), f"Missing {rel}"

    # Verify container manifests stay isolated inside docker/ (not cluttering repo root).
    assert not (REPO_ROOT / "Dockerfile").exists()
    assert not (REPO_ROOT / "docker-compose.yml").exists()

    # Entrypoints must use LF line endings for Linux containers.
    for sh_rel in ("docker/entrypoint.sh", "docker/tor/entrypoint.sh"):
        raw = (REPO_ROOT / sh_rel).read_bytes()
        assert b"\r\n" not in raw, f"{sh_rel} must use LF line endings"
