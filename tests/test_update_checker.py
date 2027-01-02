"""
Tests for TorLoader GitHub Release Update Checker & Verified Self-Updater.
All network calls are mocked — zero external HTTP requests occur during tests.
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from app.models.package import DownloadItem, DownloadPackage
from app.models.setting import Setting
from app.services.tor_service import TorKillSwitchError
from app.services.update_service import (
    UpdateService,
    is_newer_version,
    is_valid_repo_slug,
    parse_semver,
    update_service,
)


def _make_tar_gz_bytes(files: dict[str, bytes], top_dir: str = "TheyAreMe-TorDLManager-abc123", extra_members=None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f"{top_dir}/{rel}" if top_dir else rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for m in extra_members or []:
            tf.addfile(m)
    return buf.getvalue()


def test_semver_parsing_and_comparison():
    assert parse_semver("v1.4.0") == (1, 4, 0, 1, ())
    assert parse_semver("1.5.0-beta.2") < parse_semver("1.5.0-beta.10")
    assert parse_semver("1.5.0-rc.1") < parse_semver("1.5.0")
    assert parse_semver("invalid") is None

    assert is_newer_version("v1.5.0", "1.4.0") is True
    assert is_newer_version("v1.4.1", "1.4.0") is True
    assert is_newer_version("v1.4.0", "1.4.0") is False
    assert is_newer_version("v1.3.9", "1.4.0") is False
    assert is_newer_version("v1.5.0-rc.1", "1.4.0") is True
    assert is_newer_version("v1.4.0-rc.1", "1.4.0") is False
    assert is_newer_version("nightly", "1.4.0") is False


def test_repo_slug_validation():
    assert is_valid_repo_slug("TheyAreMe/TorDLManager") is True
    assert is_valid_repo_slug("owner/repo-1.2_3") is True
    assert is_valid_repo_slug("https://evil.example/a/b") is False
    assert is_valid_repo_slug("../etc") is False
    assert is_valid_repo_slug("onlyone") is False


def test_check_for_updates_200_304_and_redirect_fallback(app):
    svc = UpdateService()
    with app.app_context():
        app.config["APP_VERSION"] = "1.4.0"

        # 1. 200 OK with newer release & checksum asset
        resp_200 = MagicMock()
        resp_200.status_code = 200
        resp_200.headers = {"ETag": '"etag-v150"'}
        resp_200.json.return_value = {
            "tag_name": "v1.5.0",
            "name": "TorLoader v1.5.0",
            "html_url": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.5.0",
            "tarball_url": "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0",
            "published_at": "2026-12-30T10:00:00Z",
            "prerelease": False,
            "draft": False,
            "body": "### What's New\n- Faster transfers\n<script>alert(1)</script>",
            "assets": [
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/TheyAreMe/TorDLManager/releases/download/v1.5.0/SHA256SUMS",
                }
            ],
        }
        sess = MagicMock()
        sess.get.return_value = resp_200

        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"})):
            st = svc.check_for_updates(force=True)

        assert st["update_available"] is True
        assert st["status"] == "update_available"
        assert st["latest_version"] == "1.5.0"
        assert st["via_tor"] is True
        assert st["source"] == "github_api"
        assert st["release"]["has_checksum"] is True
        assert Setting.get_str("update_check_etag") == '"etag-v150"'

        # 2. 304 Not Modified preserves cached release
        svc._last_manual_check_mono = 0.0
        resp_304 = MagicMock()
        resp_304.status_code = 304
        resp_304.headers = {}
        sess2 = MagicMock()
        sess2.get.return_value = resp_304

        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess2, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"})):
            st2 = svc.check_for_updates(force=True)

        assert st2["update_available"] is True
        assert st2["latest_version"] == "1.5.0"

        # 3. 403 rate limit falls back to github.com/releases/latest 302 Location header
        svc._last_manual_check_mono = 0.0
        resp_403 = MagicMock()
        resp_403.status_code = 403
        resp_403.headers = {}
        resp_302 = MagicMock()
        resp_302.status_code = 302
        resp_302.headers = {"Location": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.6.0"}
        sess3 = MagicMock()
        sess3.get.side_effect = [resp_403, resp_302]

        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess3, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"})):
            st3 = svc.check_for_updates(force=True)

        assert st3["update_available"] is True
        assert st3["latest_version"] == "1.6.0"
        assert st3["source"] == "github_redirect"


def test_check_for_updates_graceful_on_killswitch_and_offline(app):
    svc = UpdateService()
    with app.app_context():
        app.config["APP_VERSION"] = "1.4.0"
        Setting.set_val(
            "update_check_latest_json",
            {"tag_name": "v1.5.0", "name": "v1.5.0", "html_url": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.5.0", "via_tor": True, "source": "github_api"},
            "json",
        )

        with patch("app.services.update_service.tor_service.build_http_session", side_effect=TorKillSwitchError("Tor RED")):
            st = svc.check_for_updates(force=True)
        assert st["update_available"] is True  # keeps cached release
        assert Setting.get_str("update_check_last_status") == "unreachable"
        assert "Kill-Switch" in Setting.get_str("update_check_last_error")

        svc._last_manual_check_mono = 0.0
        sess = MagicMock()
        sess.get.side_effect = requests.ConnectionError("SOCKS5 unreachable")
        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"})):
            st2 = svc.check_for_updates(force=True)
        assert st2["latest_version"] == "1.5.0"
        assert Setting.get_str("update_check_last_status") == "unreachable"
        assert "SOCKSHTTPSConnectionPool" not in Setting.get_str("update_check_last_error")


def test_check_for_updates_retries_circuit_and_falls_back_on_timeout(app):
    svc = UpdateService()
    with app.app_context():
        app.config["APP_VERSION"] = "1.4.2"
        seen_iso = []

        resp_302 = MagicMock()
        resp_302.status_code = 302
        resp_302.headers = {"Location": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.4.3"}

        def fake_build(isolation_key=None, extra_headers=None):
            seen_iso.append(isolation_key)
            s = MagicMock()
            if len(seen_iso) <= 2:
                s.get.side_effect = requests.ConnectTimeout("connect timeout=18.0")
            else:
                s.get.return_value = resp_302
            return s, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"}

        with patch("app.services.update_service.tor_service.build_http_session", side_effect=fake_build):
            st = svc.check_for_updates(force=True)

        assert len(seen_iso) == 3
        assert len(set(seen_iso)) == 3  # 3 distinct isolated Tor circuits
        assert st["status"] == "update_available"
        assert st["latest_version"] == "1.4.3"
        assert st["source"] == "github_redirect"


def test_rbac_admin_only_and_internal_setting_guard(app, admin_client, alice_client):
    with app.app_context():
        Setting.set_val(
            "update_check_latest_json",
            {"tag_name": "v1.5.0", "name": "v1.5.0", "html_url": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.5.0", "body": "<script>alert(1)</script>"},
            "json",
        )

    # Standard user MUST NOT see update_status in /api/poll and gets 403 on all update endpoints
    with patch("app.services.tor_service.tor_service.probe_tor_connection", return_value={"rag_status": "GREEN", "is_tor": True}):
        alice_poll = alice_client.get("/api/poll").get_json()
        assert "update_status" not in alice_poll
        admin_poll = admin_client.get("/api/poll").get_json()
        assert admin_poll["update_status"]["update_available"] is True
        assert admin_poll["update_status"]["latest_version"] == "1.5.0"

    assert alice_client.get("/api/settings/updates/status").status_code == 403
    assert alice_client.post("/api/settings/updates/check").status_code == 403
    assert alice_client.post("/api/settings/updates/dismiss", json={"version": "1.5.0"}).status_code == 403
    assert alice_client.post("/api/settings/updates/install", json={"tag_name": "v1.5.0"}).status_code == 403
    assert alice_client.get("/api/settings/updates/install-status").status_code == 403

    # Footer renders plain static button for non-admin, active button for admin
    alice_html = alice_client.get("/").get_data(as_text=True)
    assert 'id="footerVersionBtn"' in alice_html
    assert "is-static" in alice_html
    admin_html = admin_client.get("/").get_data(as_text=True)
    assert 'id="footerVersionBtn"' in admin_html
    assert "disabled aria-disabled=true" not in admin_html

    # Internal cache keys cannot be overwritten via PUT /api/settings/system
    r = admin_client.put(
        "/api/settings/system",
        json={
            "update_check_enabled": False,
            "update_check_include_prereleases": True,
            "update_check_etag": '"spoofed"',
            "update_dismissed_version": "9.9.9",
            "update_check_latest_json": {"tag_name": "v9.9.9"},
        },
    )
    assert r.status_code == 200
    sys_dict = r.get_json()["system"]
    assert sys_dict["update_check_enabled"] is False
    assert sys_dict["update_check_include_prereleases"] is True
    assert "update_check_etag" not in sys_dict
    assert "update_check_latest_json" not in sys_dict
    with app.app_context():
        assert Setting.get_str("update_check_etag") == ""
        assert Setting.get_str("update_dismissed_version") == ""

    # Admin dismiss & restore
    d = admin_client.post("/api/settings/updates/dismiss", json={"version": "1.5.0"}).get_json()
    assert d["update_status"]["dismissed"] is True
    d2 = admin_client.post("/api/settings/updates/dismiss", json={"version": ""}).get_json()
    assert d2["update_status"]["dismissed"] is False


def test_safe_extract_blocks_traversal_and_symlinks(tmp_path):
    svc = UpdateService()
    # Path traversal member
    bad_tar = tmp_path / "bad_traversal.tar.gz"
    bad_tar.write_bytes(_make_tar_gz_bytes({"../evil.py": b"print('x')"}))
    with pytest.raises(ValueError, match="unsafe path"):
        svc._safe_extract_tarball(bad_tar, tmp_path / "out1")

    # Symlink member
    sym = tarfile.TarInfo(name="pkg/evil_link")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    bad_sym = tmp_path / "bad_sym.tar.gz"
    bad_sym.write_bytes(_make_tar_gz_bytes({"app/config.py": b"APP_VERSION = '1.5.0'\n", "wsgi.py": b""}, extra_members=[sym]))
    with pytest.raises(ValueError, match="unsafe link"):
        svc._safe_extract_tarball(bad_sym, tmp_path / "out2")


def test_self_update_installs_preserves_data_and_verifies_checksum(app, tmp_path):
    fake_base = tmp_path / "fake_app"
    (fake_base / "app" / "plugins" / "custom").mkdir(parents=True)
    (fake_base / "instance").mkdir(parents=True)
    (fake_base / "storage" / "downloads").mkdir(parents=True)
    (fake_base / "app" / "config.py").write_text('APP_VERSION = "1.4.0"\n', encoding="utf-8")
    (fake_base / "wsgi.py").write_text("x = 1\n", encoding="utf-8")
    (fake_base / "requirements.txt").write_text("Flask>=3.0\n", encoding="utf-8")
    (fake_base / ".env").write_text("SECRET_KEY=keep-me\n", encoding="utf-8")
    (fake_base / "app" / "plugins" / "custom" / "my_plugin.py").write_text("# user plugin\n", encoding="utf-8")
    (fake_base / "storage" / "downloads" / "kept.bin").write_bytes(b"precious")

    archive_bytes = _make_tar_gz_bytes(
        {
            "app/config.py": b'APP_VERSION = "1.5.0"\n',
            "app/new_file.py": b"VALUE = 42\n",
            "wsgi.py": b"x = 2\n",
            "requirements.txt": b"Flask>=3.0\n",
            ".env": b"SECRET_KEY=OVERWRITE_ATTEMPT\n",
            "app/plugins/custom/my_plugin.py": b"# overwritten\n",
            "storage/downloads/kept.bin": b"bad",
        }
    )
    good_sha = hashlib.sha256(archive_bytes).hexdigest()

    app.config["BASE_DIR"] = fake_base
    app.config["APP_VERSION"] = "1.4.0"

    svc = UpdateService()
    with app.app_context():
        Setting.set_val(
            "update_check_latest_json",
            {
                "tag_name": "v1.5.0",
                "name": "v1.5.0",
                "html_url": "https://github.com/TheyAreMe/TorDLManager/releases/tag/v1.5.0",
                "tarball_url": "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0",
                "checksum_url": "https://github.com/TheyAreMe/TorDLManager/releases/download/v1.5.0/SHA256SUMS",
            },
            "json",
        )

        # Fake streaming archive response + checksum response
        arch_resp = MagicMock()
        arch_resp.status_code = 200
        arch_resp.headers = {"Content-Length": str(len(archive_bytes))}
        arch_resp.iter_content.return_value = [archive_bytes]
        cs_resp = MagicMock()
        cs_resp.status_code = 200
        cs_resp.content = f"{good_sha}  v1.5.0.tar.gz\n".encode("utf-8")

        fake_sess = MagicMock()
        fake_sess.get.side_effect = [arch_resp, cs_resp]

        with patch("app.services.update_service.tor_service.build_http_session", return_value=(fake_sess, {"via_tor": True, "proxy_url": "socks5h://127.0.0.1:9050"})), \
             patch("app.services.update_service._detect_restart_mode", return_value="manual"):
            svc._run_install_worker(
                fake_base,
                Path(app.config["INSTANCE_DIR"]),
                "v1.5.0",
                "1.5.0",
                "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0",
                "https://github.com/TheyAreMe/TorDLManager/releases/download/v1.5.0/SHA256SUMS",
            )
            st = svc.get_install_status()

        assert st["phase"] == "completed"
        assert st["progress_pct"] == 100
        assert st["checksum_verified"] is True
        assert st["restart_required"] is True
        assert '1.5.0' in (fake_base / "app" / "config.py").read_text(encoding="utf-8")
        assert (fake_base / "app" / "new_file.py").is_file()
        # Preserved user data MUST remain untouched
        assert (fake_base / ".env").read_text(encoding="utf-8") == "SECRET_KEY=keep-me\n"
        assert (fake_base / "app" / "plugins" / "custom" / "my_plugin.py").read_text(encoding="utf-8") == "# user plugin\n"
        assert (fake_base / "storage" / "downloads" / "kept.bin").read_bytes() == b"precious"


def test_self_update_rolls_back_on_syntax_error_and_blocks_bad_checksum(app, tmp_path):
    fake_base = tmp_path / "fake_rb"
    (fake_base / "app").mkdir(parents=True)
    (fake_base / "app" / "config.py").write_text('APP_VERSION = "1.4.0"\n', encoding="utf-8")
    (fake_base / "wsgi.py").write_text("x = 1\n", encoding="utf-8")

    # 1. Bad syntax in wsgi.py -> rollback restores original wsgi.py & removes added file
    bad_syntax_bytes = _make_tar_gz_bytes(
        {
            "app/config.py": b'APP_VERSION = "1.5.0"\n',
            "app/temp_added.py": b"ok = True\n",
            "wsgi.py": b"def broken(:\n",
        }
    )
    arch_resp = MagicMock()
    arch_resp.status_code = 200
    arch_resp.headers = {"Content-Length": str(len(bad_syntax_bytes))}
    arch_resp.iter_content.return_value = [bad_syntax_bytes]
    sess = MagicMock()
    sess.get.return_value = arch_resp

    svc = UpdateService()
    with app.app_context():
        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess, {"via_tor": True, "proxy_url": None})), \
             patch("app.services.update_service._detect_restart_mode", return_value="manual"):
            svc._run_install_worker(
                fake_base,
                Path(app.config["INSTANCE_DIR"]),
                "v1.5.0",
                "1.5.0",
                "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0",
                "",
            )
            st = svc.get_install_status()

        assert st["phase"] == "failed"
        assert st["rolled_back"] is True
        assert (fake_base / "wsgi.py").read_text(encoding="utf-8") == "x = 1\n"
        assert (fake_base / "app" / "config.py").read_text(encoding="utf-8") == 'APP_VERSION = "1.4.0"\n'
        assert not (fake_base / "app" / "temp_added.py").exists()

    # 2. Bad checksum aborts BEFORE applying
    good_bytes = _make_tar_gz_bytes({"app/config.py": b'APP_VERSION = "1.5.0"\n', "wsgi.py": b"x = 9\n"})
    arch_resp2 = MagicMock()
    arch_resp2.status_code = 200
    arch_resp2.headers = {"Content-Length": str(len(good_bytes))}
    arch_resp2.iter_content.return_value = [good_bytes]
    bad_cs = MagicMock()
    bad_cs.status_code = 200
    bad_cs.content = b"0" * 64 + b"  v1.5.0.tar.gz\n"
    sess2 = MagicMock()
    sess2.get.side_effect = [arch_resp2, bad_cs]

    with app.app_context():
        with patch("app.services.update_service.tor_service.build_http_session", return_value=(sess2, {"via_tor": True, "proxy_url": None})):
            svc._run_install_worker(
                fake_base,
                Path(app.config["INSTANCE_DIR"]),
                "v1.5.0",
                "1.5.0",
                "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0",
                "https://github.com/TheyAreMe/TorDLManager/releases/download/v1.5.0/SHA256SUMS",
            )
            st2 = svc.get_install_status()

        assert st2["phase"] == "failed"
        assert "SHA-256 mismatch" in st2["error"]
        assert (fake_base / "wsgi.py").read_text(encoding="utf-8") == "x = 1\n"


def test_start_install_warns_when_active_downloads_exist(app, tmp_path):
    fake_base = tmp_path / "fake_active"
    (fake_base / "app").mkdir(parents=True)
    app.config["BASE_DIR"] = fake_base
    app.config["APP_VERSION"] = "1.4.0"

    with app.app_context():
        from app.extensions import db
        from app.models.user import User

        admin = User.query.filter_by(role="admin").first()
        pkg = DownloadPackage(user_id=admin.id, name="TestPkg", status="downloading")
        db.session.add(pkg)
        db.session.flush()
        db.session.add(DownloadItem(package_id=pkg.id, user_id=admin.id, url="https://example.com/a.bin", filename="a.bin", status="downloading"))
        db.session.commit()

        Setting.set_val(
            "update_check_latest_json",
            {"tag_name": "v1.5.0", "tarball_url": "https://api.github.com/repos/TheyAreMe/TorDLManager/tarball/v1.5.0"},
            "json",
        )
        ok, msg, _ = update_service.start_install(app, target_tag="v1.5.0", force_interrupt=False)
        assert ok is False
        assert "active download" in msg.lower()
