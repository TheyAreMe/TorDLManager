"""
Tests for Universal Plugin Suite (Debrid, Nextcloud/WebDAV, Cloud Shares, OCH, yt-dlp,
gallery-dl, HTML Scraper, Container Parser, Direct HTTP), LinkGrabber Staging,
Download Engine Auto-Extract & Auto-Vanish Lifecycle, Vault ZIP Download, and SFTP Upload.
"""
import io
import zipfile
from unittest.mock import MagicMock, patch

from app.services.download_engine import download_engine
from app.services.plugin_manager import plugin_manager
from app.services.tor_service import tor_service


def test_all_universal_plugins_registered_and_match_urls(app, alice_client):
    res = alice_client.get("/api/plugins/").get_json()
    assert res["ok"] is True
    ids = {p["plugin_id"] for p in res["plugins"]}
    expected = {
        "debrid_multihoster",
        "nextcloud_webdav",
        "cloud_shares",
        "one_click_hosters",
        "ytdlp_media",
        "gallery_extractor",
        "container_links",
        "generic_page_scraper",
        "direct_http",
    }
    assert expected.issubset(ids)

    with app.app_context():
        from app.models.user import User
        alice = User.query.filter_by(username="alice").first()

        # Nextcloud share link
        p_nc = plugin_manager.match_plugin_for_url("https://cloud.example.org/index.php/s/AbCdEf123456", alice.id)
        assert p_nc.plugin_id == "nextcloud_webdav"

        # Google Drive share
        p_gd = plugin_manager.match_plugin_for_url("https://drive.google.com/file/d/1A2B3C4D5E6F7G8H9I0J/view", alice.id)
        assert p_gd.plugin_id == "cloud_shares"

        # YouTube video
        p_yt = plugin_manager.match_plugin_for_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", alice.id)
        assert p_yt.plugin_id == "ytdlp_media"

        # Commercial OCH without Debrid key -> Native OCH plugin
        p_och = plugin_manager.match_plugin_for_url("https://rapidgator.net/file/12345/archive.7z.html", alice.id)
        assert p_och.plugin_id == "one_click_hosters"

    # Once Alice saves a personal Real-Debrid key, commercial OCH upgrades to debrid_multihoster (priority 95)!
    cred_resp = alice_client.post(
        "/api/settings/credentials",
        json={"provider": "real_debrid", "secret": "rd_personal_api_token_xyz"},
    )
    assert cred_resp.status_code == 200

    with app.app_context():
        from app.models.user import User
        alice = User.query.filter_by(username="alice").first()
        p_debrid = plugin_manager.match_plugin_for_url("https://rapidgator.net/file/12345/archive.7z.html", alice.id)
        assert p_debrid.plugin_id == "debrid_multihoster"


def test_end_to_end_download_auto_extract_vanish_to_vault_and_sftp_upload(app, alice_client):
    # Build an in-memory .zip archive containing hello.txt
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme_inside.txt", "TorLoader end-to-end verified payload!")
    zip_bytes = zip_buf.getvalue()

    def fake_tor_check_get(url, *args, **kwargs):
        resp = MagicMock()
        if "check.torproject.org" in url:
            resp.status_code = 200
            resp.json.return_value = {"IsTor": True, "IP": "185.220.101.77"}
            return resp
        # Simulated binary archive stream over Tor
        resp.status_code = 200
        resp.url = url
        resp.headers = {
            "Content-Length": str(len(zip_bytes)),
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="release_bundle.zip"',
        }
        resp.iter_content = lambda chunk_size=65536: [zip_bytes]
        resp.close = lambda: None
        return resp

    def fake_head(url, *args, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.url = url
        resp.headers = {
            "Content-Length": str(len(zip_bytes)),
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="release_bundle.zip"',
        }
        resp.close = lambda: None
        return resp

    with patch.object(tor_service, "_check_tcp_reachable", return_value=True), \
         patch("requests.Session.get", side_effect=fake_tor_check_get), \
         patch("requests.Session.head", side_effect=fake_head):

        with app.app_context():
            tor_service.invalidate_cache()

        # 1. Stage in LinkGrabber
        stage_res = alice_client.post(
            "/api/linkgrabber/add",
            json={"urls": "https://mirror.example.org/release_bundle.zip", "package_name": "ReleasePkg"},
        ).get_json()
        assert stage_res["ok"] is True
        assert stage_res["added"][0]["availability"] == "online"
        assert stage_res["added"][0]["transport_via_tor"] is True
        assert stage_res["added"][0]["transport_label"] == "Traffic is routed through Tor"

        # 2. Promote from LinkGrabber to Active Downloads Queue
        prom_res = alice_client.post("/api/linkgrabber/promote", json={}).get_json()
        assert prom_res["ok"] is True
        pkg_id = prom_res["promoted_packages"][0]["id"]
        item_id = prom_res["promoted_packages"][0]["items"][0]["id"]

        # Verify package is currently visible in /api/downloads/ with Tor transport badge
        active_before = alice_client.get("/api/downloads/").get_json()["packages"]
        assert len(active_before) == 1
        assert active_before[0]["id"] == pkg_id
        assert active_before[0]["transport_label"] == "Traffic is routed through Tor"

        # 3. Execute DownloadEngine worker synchronously
        download_engine.execute_item_sync(app, item_id)

        # 4. Verify completed package AUTOMATICALLY VANISHED from /api/downloads/!
        active_after = alice_client.get("/api/downloads/").get_json()["packages"]
        assert active_after == []

        # 5. Verify completed archive AND auto-extracted folder are browsable in Transfers / SFTP vault!
        vault_root = alice_client.get("/api/transfers/vault").get_json()["vault"]
        assert any(e["name"] == "ReleasePkg" and e["is_dir"] for e in vault_root["entries"])

        pkg_vault = alice_client.get("/api/transfers/vault?path=ReleasePkg").get_json()["vault"]
        entry_names = {e["name"] for e in pkg_vault["entries"]}
        assert "release_bundle.zip" in entry_names
        assert "release_bundle" in entry_names  # auto-extracted directory

        # 6. Verify direct browser file download & folder .zip streaming from Vault
        dl_txt = alice_client.get("/api/transfers/vault/download?path=ReleasePkg/release_bundle/readme_inside.txt")
        assert dl_txt.status_code == 200
        assert dl_txt.data == b"TorLoader end-to-end verified payload!"
        dl_txt.close()

        dl_zip = alice_client.get("/api/transfers/vault/download-zip?path=ReleasePkg")
        assert dl_zip.status_code == 200
        assert dl_zip.mimetype == "application/zip"
        _ = dl_zip.data
        dl_zip.close()

        # 7. Verify SFTP remote upload job records explicit non-Tor badge for LAN target
        fake_sftp = MagicMock()
        fake_sftp.open.return_value.__enter__.return_value = io.BytesIO()
        fake_transport = MagicMock()

        with patch(
            "app.services.sftp_transfer_service._open_sftp_session",
            return_value=(
                fake_transport,
                fake_sftp,
                {"via_tor": False, "transport_label": "Traffic is not protected by Tor (Direct LAN)"},
            ),
        ):
            from app.models.user import User
            from app.services.sftp_transfer_service import sftp_transfer_manager
            with app.app_context():
                alice = User.query.filter_by(username="alice").first()
                job = sftp_transfer_manager.enqueue_upload(
                    user=alice,
                    params={
                        "protocol": "sftp",
                        "host": "192.168.178.99",
                        "port": 22,
                        "username": "nas",
                        "password": "pw",
                    },
                    local_rel_path="ReleasePkg/release_bundle.zip",
                    remote_dest_dir="/backups",
                    run_sync=True,
                )
                assert job.status == "completed"
                assert job.transport_via_tor is False
                assert "not protected by Tor" in job.transport_label

        # 8. Verify 'Recently Completed (In Vault)' lists ReleasePkg before deletion and removes it once deleted!
        poll_before_del = alice_client.get("/api/poll").get_json()
        assert any(p["name"] == "ReleasePkg" for p in poll_before_del["recent_completed"])

        del_resp = alice_client.delete("/api/transfers/vault", json={"rel_path": "ReleasePkg"}).get_json()
        assert del_resp["ok"] is True
        vault_after_del = alice_client.get("/api/transfers/vault").get_json()["vault"]
        assert vault_after_del["entries"] == []

        poll_after_del = alice_client.get("/api/poll").get_json()
        assert poll_after_del["recent_completed"] == []
        assert poll_after_del["summary"]["completed_packages_total"] == 0


def test_zip_slip_archive_traversal_blocked_and_nextcloud_folder_crawl(app, tmp_path):
    from app.services.archive_service import extract_archive

    # 1. Zip-Slip malicious archive must be rejected
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside_escape.txt", "malicious")

    out_dir = tmp_path / "safe_extract"
    res = extract_archive(evil_zip, dest_dir=out_dir)
    assert res["ok"] is False
    assert not (tmp_path / "outside_escape.txt").exists()

    # 2. Nextcloud public share WebDAV PROPFIND folder crawl
    propfind_xml = """<?xml version="1.0"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/public.php/webdav/</d:href>
            <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
        </d:response>
        <d:response>
            <d:href>/public.php/webdav/Project_Spec.pdf</d:href>
            <d:propstat><d:prop><d:resourcetype/><d:getcontentlength>40960</d:getcontentlength></d:prop></d:propstat>
        </d:response>
    </d:multistatus>"""

    with app.app_context():
        plugin = plugin_manager.get_plugin("nextcloud_webdav")
        fake_sess = MagicMock()
        fake_resp = MagicMock()
        fake_resp.status_code = 207
        fake_resp.text = propfind_xml
        fake_sess.request.return_value = fake_resp

        links = plugin.probe(
            "https://nextcloud.example.org/s/SharedFolderToken123",
            fake_sess,
            {"link_password": "sharepw"},
        )
        assert len(links) == 1
        assert links[0].filename == "Project_Spec.pdf"
        assert links[0].file_size_bytes == 40960
        assert links[0].availability == "online"

        # 3. Single-file Nextcloud share where PROPFIND omits <d:displayname> (resolves via HEAD Content-Disposition
        #    and preserves original share URL so distinct single-file shares never collide at /public.php/webdav!)
        single_xml = """<?xml version="1.0"?>
        <d:multistatus xmlns:d="DAV:">
            <d:response>
                <d:href>/public.php/webdav/</d:href>
                <d:propstat><d:prop>
                    <d:getcontentlength>872020</d:getcontentlength>
                    <d:resourcetype/>
                    <d:getcontenttype>image/jpeg</d:getcontenttype>
                </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
            </d:response>
        </d:multistatus>"""
        fake_single = MagicMock()
        fake_single.status_code = 207
        fake_single.text = single_xml
        fake_head = MagicMock()
        fake_head.status_code = 200
        fake_head.headers = {
            "Content-Type": "image/jpeg",
            "Content-Length": "872020",
            "Content-Disposition": "attachment; filename*=UTF-8''sample-photo.jpg; filename=\"sample-photo.jpg\"",
        }
        fake_sess.request.return_value = fake_single
        fake_sess.head.return_value = fake_head

        share_url = "https://nextcloud.example.org/index.php/s/SingleFileToken99"
        s_links = plugin.probe(share_url, fake_sess, {})
        assert len(s_links) == 1
        assert s_links[0].url == share_url
        assert s_links[0].resolved_url == "https://nextcloud.example.org/public.php/webdav"
        assert s_links[0].filename == "sample-photo.jpg"
        assert s_links[0].file_size_bytes == 872020
        assert s_links[0].availability == "online"

        # 4. Calling stage_links(..., auto_start=True) on an already-staged URL promotes it immediately
        from app.extensions import db
        from app.models.linkgrabber_item import LinkGrabberItem
        from app.models.user import User
        from app.services.linkgrabber_service import linkgrabber_service
        admin = User.query.filter_by(username="admin").first()
        db.session.add(LinkGrabberItem(
            user_id=admin.id,
            url="https://example.org/already-staged.bin",
            filename="already-staged.bin",
            package_name="Already Staged",
            plugin_id="direct_http",
            plugin_name="Direct HTTP",
            availability="online",
            selected=True,
            transport_via_tor=True,
        ))
        db.session.commit()
        res_prom = linkgrabber_service.stage_links(
            user=admin,
            raw_text="https://example.org/already-staged.bin",
            probe_online=False,
            auto_start=True,
        )
        assert res_prom["ok"] is True
        assert res_prom["auto_started"] is True
        assert res_prom["auto_started_count"] == 1


def test_vault_delete_and_sftp_send_with_apostrophes_and_special_chars(app, alice_client):
    """Regression test: folders/files with apostrophes (e.g. \"It's Playable.webm\") transfer and delete cleanly."""
    from app.models.user import User
    from app.services.storage_service import get_user_vault_root

    folder_name = "I Spent 2 Weeks Making A Game With Claude... It's Playable"
    file_name = "I Spent 2 Weeks Making A Game With Claude... It's Playable.webm"

    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        pkg_dir = get_user_vault_root(alice) / folder_name
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / file_name).write_bytes(b"webm-video-bytes")

    # 1. Verify vault listing returns the exact uncorrupted rel_path
    listing = alice_client.get("/api/transfers/vault").get_json()["vault"]
    assert listing["entries"][0]["rel_path"] == folder_name

    # 2. Verify /api/transfers/remote/upload works with apostrophe folder path
    fake_sftp = MagicMock()
    fake_sftp.open.return_value.__enter__.return_value = io.BytesIO()
    fake_transport = MagicMock()
    with patch(
        "app.services.sftp_transfer_service._open_sftp_session",
        return_value=(
            fake_transport,
            fake_sftp,
            {"via_tor": False, "transport_label": "Traffic is not protected by Tor (Direct LAN)"},
        ),
    ):
        up_res = alice_client.post(
            "/api/transfers/remote/upload",
            json={
                "protocol": "sftp",
                "host": "192.168.178.55",
                "port": 22,
                "username": "nas",
                "password": "pw",
                "local_rel_path": folder_name,
                "remote_dest_dir": "/home/nas/uploads",
            },
        )
        assert up_res.status_code == 200
        assert up_res.get_json()["ok"] is True

    # 3. Verify POST /api/transfers/vault/delete removes the apostrophe folder cleanly
    del_res = alice_client.post(
        f"/api/transfers/vault/delete?path={folder_name}",
        json={"rel_path": folder_name},
    )
    assert del_res.status_code == 200
    assert del_res.get_json()["ok"] is True
    after = alice_client.get("/api/transfers/vault").get_json()["vault"]
    assert after["entries"] == []


def test_ytdlp_multistream_cumulative_progress_never_resets_or_mismatches(app, tmp_path):
    """Regression test: video + audio DASH streams report combined size and monotonic cumulative progress."""
    with app.app_context():
        plugin = plugin_manager.get_plugin("ytdlp_media")
        fake_info = {
            "title": "Real Resolved Video Title",
            "ext": "mp4",
            "requested_formats": [
                {"format_id": "137", "filesize": 200_000_000},
                {"format_id": "140", "filesize": 20_000_000},
            ],
        }
        assert plugin._estimate_combined_bytes(fake_info) == 220_000_000

        reported = []
        meta_captured = []

        class FakeYDL:
            def __init__(self, opts):
                self.opts = opts
                self.params = {"outtmpl": {"default": opts["outtmpl"]}}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def extract_info(self, url, download=False):
                return fake_info

            def process_ie_result(self, info, download=True):
                hook = self.opts["progress_hooks"][0]
                # Stream 1 (video: 200 MB)
                hook({"status": "downloading", "downloaded_bytes": 100_000_000, "total_bytes": 200_000_000, "speed": 1_000_000, "info_dict": {"format_id": "137"}})
                hook({"status": "finished", "downloaded_bytes": 200_000_000, "total_bytes": 200_000_000, "info_dict": {"format_id": "137"}})
                # Stream 2 (audio: 20 MB starts from 0 -> cumulative must stay >= 200 MB!)
                hook({"status": "downloading", "downloaded_bytes": 5_000_000, "total_bytes": 20_000_000, "speed": 500_000, "info_dict": {"format_id": "140"}})
                hook({"status": "finished", "downloaded_bytes": 20_000_000, "total_bytes": 20_000_000, "info_dict": {"format_id": "140"}})
                out_file = tmp_path / "Real Resolved Video Title.mp4"
                out_file.write_bytes(b"merged-mp4")
                return info

            def prepare_filename(self, info):
                return str(tmp_path / "Real Resolved Video Title.mp4")

        def on_meta(title, fname, tot):
            meta_captured.append((title, fname, tot))
            return tmp_path

        with patch("yt_dlp.YoutubeDL", FakeYDL):
            out = plugin.custom_download(
                item_ctx={"url": "https://www.youtube.com/watch?v=test", "filename": "media_www.youtube.com.mp4", "on_metadata": on_meta},
                transport={"proxy_url": "socks5h://127.0.0.1:9050"},
                dest_dir=tmp_path,
                progress_cb=lambda dl, tot, spd: reported.append((dl, tot)),
                cancel_check_cb=lambda: False,
            )
            assert out.name == "Real Resolved Video Title.mp4"
            assert meta_captured[0] == ("Real Resolved Video Title", "Real Resolved Video Title.mp4", 220_000_000)
            # Every progress snapshot must maintain total == 220_000_000 and strictly non-decreasing downloaded bytes
            dls = [r[0] for r in reported]
            tots = [r[1] for r in reported]
            assert all(t == 220_000_000 for t in tots)
            assert dls == sorted(dls)
            assert dls[-1] == 220_000_000


def test_linkgrabber_modify_delete_single_start_and_start_all(app, alice_client):
    # Stage 4 links without online probe
    stage = alice_client.post(
        "/api/linkgrabber/add",
        json={
            "urls": "\n".join([
                "https://files.example.org/part1.zip",
                "https://files.example.org/part2.zip",
                "https://files.example.org/part3.zip",
                "https://files.example.org/unwanted.zip",
            ]),
            "package_name": "InitialScan",
            "probe_online": False,
        },
    ).get_json()
    assert stage["ok"] is True
    assert stage["added_count"] == 4
    id1, id2, id3, id4 = [x["id"] for x in stage["added"]]

    # 1. Modify item 1 (filename, package_name, target_subfolder, url, password, checksum)
    mod = alice_client.patch(
        f"/api/linkgrabber/{id1}",
        json={
            "filename": "custom_part1.zip",
            "package_name": "CuratedPackage",
            "target_subfolder": "Curated_Folder",
            "url": "https://mirror2.example.org/custom_part1.zip",
            "link_password": "ArchivePassword123",
            "checksum_expected": "sha256:deadbeef",
        },
    ).get_json()
    assert mod["ok"] is True
    assert mod["item"]["filename"] == "custom_part1.zip"
    assert mod["item"]["package_name"] == "CuratedPackage"
    assert mod["item"]["target_subfolder"] == "Curated_Folder"
    assert mod["item"]["url"] == "https://mirror2.example.org/custom_part1.zip"
    assert mod["item"]["has_password"] is True
    assert mod["item"]["checksum_expected"] == "sha256:deadbeef"

    # 2. Delete unwanted scan result (item 4)
    del_res = alice_client.delete(f"/api/linkgrabber/{id4}").get_json()
    assert del_res["ok"] is True
    assert del_res["deleted_url"] == "https://files.example.org/unwanted.zip"
    remaining = alice_client.get("/api/linkgrabber/").get_json()["items"]
    assert [x["id"] for x in remaining] == [id1, id2, id3]

    # 3. Start ONLY a single download (item 1) -> items 2 & 3 remain staged in LinkGrabber
    single_start = alice_client.post("/api/linkgrabber/promote", json={"item_ids": [id1]}).get_json()
    assert single_start["ok"] is True
    assert single_start["package_count"] == 1
    assert single_start["promoted_packages"][0]["name"] == "CuratedPackage"
    assert single_start["promoted_packages"][0]["items"][0]["filename"] == "custom_part1.zip"

    still_staged = alice_client.get("/api/linkgrabber/").get_json()["items"]
    assert [x["id"] for x in still_staged] == [id2, id3]

    # 4. Uncheck item 2 (selected=False), then click "Start All Downloads" (promote_all=True)
    #    -> BOTH item 2 and item 3 must be promoted and started!
    alice_client.patch(f"/api/linkgrabber/{id2}", json={"selected": False})
    start_all = alice_client.post("/api/linkgrabber/promote", json={"promote_all": True}).get_json()
    assert start_all["ok"] is True
    assert len(start_all["promoted_packages"][0]["items"]) == 2
    assert alice_client.get("/api/linkgrabber/").get_json()["items"] == []


def test_password_protected_nextcloud_share_pauses_in_waiting_password_until_unlocked(app, alice_client):
    def fake_request(self_sess, method, url, *args, **kwargs):
        resp = MagicMock()
        if method == "PROPFIND":
            auth = (kwargs.get("headers") or {}).get("Authorization", "")
            # Basic base64("RioYGsd6QKemfMb:CorrectSecret") -> UmlvWUdzZDZRS2VtZk1iOkNvcnJlY3RTZWNyZXQ=
            if "OkNvcnJlY3RTZWNyZXQ=" in auth:
                resp.status_code = 207
                resp.text = """<?xml version="1.0"?>
                <d:multistatus xmlns:d="DAV:">
                    <d:response>
                        <d:href>/public.php/webdav/</d:href>
                        <d:propstat><d:prop>
                            <d:displayname>protected_doc.pdf</d:displayname>
                            <d:getcontentlength>4096</d:getcontentlength>
                        </d:prop></d:propstat>
                    </d:response>
                </d:multistatus>"""
            else:
                resp.status_code = 401
                resp.text = ""
            return resp
        raise AssertionError(f"Unexpected request: {method} {url}")

    tor_ok = MagicMock()
    tor_ok.status_code = 200
    tor_ok.json.return_value = {"IsTor": True, "IP": "185.220.101.55"}

    with patch.object(tor_service, "_check_tcp_reachable", return_value=True), \
         patch("requests.Session.get", return_value=tor_ok), \
         patch("requests.Session.request", autospec=True, side_effect=fake_request):

        with app.app_context():
            tor_service.invalidate_cache()

        # Quick-add password-protected Nextcloud link WITHOUT password -> must NOT start downloading HTML!
        qa = alice_client.post(
            "/api/downloads/quick-add",
            json={"url": "https://cloud.example.org/index.php/s/RioYGsd6QKemfMb"},
        ).get_json()
        assert qa["ok"] is True
        pkg = qa["promoted_packages"][0]
        assert pkg["status"] == "waiting_password"

        # Submitting wrong password returns 400 and keeps waiting_password
        wrong = alice_client.post(
            f"/api/downloads/package/{pkg['id']}/action",
            json={"action": "provide_password", "link_password": "WrongPassword"},
        )
        assert wrong.status_code == 400

        # Submitting the right password unlocks the share, resolves protected_doc.pdf, and queues it!
        unlocked = alice_client.post(
            f"/api/downloads/package/{pkg['id']}/action",
            json={"action": "provide_password", "link_password": "CorrectSecret"},
        ).get_json()
        assert unlocked["ok"] is True
        assert unlocked["package"]["status"] == "queued"
        assert unlocked["package"]["items"][0]["filename"] == "protected_doc.pdf"


def test_youtube_oembed_fallback_resolves_real_title_over_tor():
    plugin = plugin_manager.get_plugin("ytdlp_media")
    fake_sess = MagicMock()
    fake_sess.proxies = {"https": "socks5h://127.0.0.1:9050"}
    oembed_resp = MagicMock()
    oembed_resp.status_code = 200
    oembed_resp.json.return_value = {
        "title": "Tor Network Deep Dive Documentary",
        "author_name": "PrivacyChannel",
    }
    fake_sess.get.return_value = oembed_resp

    class BlockedYDL:
        def __init__(self, opts):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def extract_info(self, url, download=False):
            raise RuntimeError("ERROR: [youtube] VQP815PYpNg: Sign in to confirm you're not a bot")

    with patch("yt_dlp.YoutubeDL", BlockedYDL):
        links = plugin.probe("https://www.youtube.com/watch?v=VQP815PYpNg", fake_sess, {})
        assert len(links) == 1
        assert links[0].filename == "Tor Network Deep Dive Documentary.mp4"
        assert links[0].package_name == "Tor Network Deep Dive Documentary"
        assert links[0].availability == "online"


def test_ytdlp_custom_download_rotates_tor_circuits_and_passes_in_memory_cookies(tmp_path):
    from app.plugins.base import InteractionRequiredError

    plugin = plugin_manager.get_plugin("ytdlp_media")
    seen_proxies = []
    seen_cookie_streams = []
    seen_js_runtimes = []

    class FlakyExitThenSuccessYDL:
        def __init__(self, opts):
            self.opts = opts
            seen_proxies.append(opts.get("proxy"))
            seen_cookie_streams.append(opts.get("cookiefile"))
            seen_js_runtimes.append(opts.get("js_runtimes"))
            self.params = {"outtmpl": {"default": opts.get("outtmpl")}}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def extract_info(self, url, download=False):
            # First Tor exit circuit is bot-flagged by YouTube; second rotated circuit succeeds!
            if len(seen_proxies) == 1:
                raise RuntimeError("ERROR: [youtube] VQP815PYpNg: Sign in to confirm you’re not a bot.")
            return {"title": "Recovered Video", "ext": "mp4", "filesize": 1024}

        def process_ie_result(self, info, download=True):
            out = tmp_path / "Recovered Video.mp4"
            out.write_bytes(b"video-bytes")
            return info

        def prepare_filename(self, info):
            return str(tmp_path / "Recovered Video.mp4")

    with patch("yt_dlp.YoutubeDL", FlakyExitThenSuccessYDL):
        out_path = plugin.custom_download(
            item_ctx={
                "url": "https://www.youtube.com/watch?v=VQP815PYpNg",
                "filename": "Recovered Video.mp4",
                "credentials": {"youtube_cookies": {"secret": ".youtube.com\tTRUE\t/\tTRUE\t0\tSID\tabc123"}},
            },
            transport={"proxy_url": "socks5h://tl_u1_pkg1_g1:torloader@127.0.0.1:9050"},
            dest_dir=tmp_path,
            progress_cb=lambda d, t, s: None,
            cancel_check_cb=lambda: False,
        )

    assert out_path is not None and out_path.name == "Recovered Video.mp4"
    assert len(seen_proxies) == 2
    # Second attempt automatically switched to a fresh IsolateSOCKSAuth Tor circuit username!
    assert seen_proxies[0] != seen_proxies[1]
    assert seen_proxies[1].startswith("socks5h://tl_yt_a2_")
    # Node.js + Deno runtimes enabled for yt-dlp-ejs
    assert seen_js_runtimes[0] == {"deno": {}, "node": {}}
    # Cookies passed strictly in RAM via io.StringIO with Netscape header (no plaintext file on disk)
    cookie_stream = seen_cookie_streams[0]
    assert hasattr(cookie_stream, "read")
    assert cookie_stream.getvalue().startswith("# Netscape HTTP Cookie File\n")

    # Verify that if ALL rotated Tor exits are blocked, InteractionRequiredError('captcha') is raised for Top Popup
    class AlwaysBlockedYDL(FlakyExitThenSuccessYDL):
        def extract_info(self, url, download=False):
            raise RuntimeError("ERROR: [youtube] VQP815PYpNg: Sign in to confirm you’re not a bot.")

    import pytest
    with patch("yt_dlp.YoutubeDL", AlwaysBlockedYDL):
        with pytest.raises(InteractionRequiredError) as exc_info:
            plugin.custom_download(
                item_ctx={"url": "https://www.youtube.com/watch?v=VQP815PYpNg", "filename": "video.mp4"},
                transport={"proxy_url": "socks5h://tl_u1_pkg1_g1:torloader@127.0.0.1:9050"},
                dest_dir=tmp_path,
                progress_cb=lambda d, t, s: None,
                cancel_check_cb=lambda: False,
            )
        assert exc_info.value.kind == "captcha"
        assert "cookies.txt" in exc_info.value.message


def test_ytdlp_quality_selector_default_1080p_and_override_to_download(app, admin_client, tmp_path):
    """
    Verifies per-row YouTube / yt-dlp quality selection in LinkGrabber:
    1. Defaults to 1080p_mp4 where available, with combined video+audio byte estimates.
    2. PATCH /api/linkgrabber/<id> with media_preset='audio_mp3' updates extra_headers_json,
       filename extension (.mp4 -> .mp3), estimated size, and rejects invalid presets (400).
    3. oEmbed fallback probe still exposes the standard preset list (default 1080p_mp4).
    4. custom_download() honors item_ctx['media_format_preset'] over global PluginConfig.
    """
    import json
    from app.extensions import db
    from app.models.linkgrabber_item import LinkGrabberItem
    from app.models.user import User
    from app.plugins.ytdlp_media import extract_quality_options, pick_default_media_preset

    mock_info = {
        "title": "Sample 4K Talk",
        "ext": "mp4",
        "extractor_key": "Youtube",
        "formats": [
            {"vcodec": "avc1", "acodec": "none", "height": 2160, "ext": "mp4", "filesize": 500_000_000},
            {"vcodec": "avc1", "acodec": "none", "height": 1080, "ext": "mp4", "filesize": 120_000_000},
            {"vcodec": "avc1", "acodec": "none", "height": 720, "ext": "mp4", "filesize": 60_000_000},
            {"vcodec": "none", "acodec": "mp4a", "ext": "m4a", "filesize": 10_000_000},
        ],
    }

    opts = extract_quality_options(mock_info, has_ffmpeg=True)
    opt_ids = [o["id"] for o in opts]
    assert "best_video_mp4" in opt_ids
    assert "2160p_mp4" in opt_ids
    assert "1080p_mp4" in opt_ids
    assert "720p_mp4" in opt_ids
    assert "480p_mp4" not in opt_ids  # filtered because not offered by this video
    assert "audio_mp3" in opt_ids
    assert "audio_m4a" in opt_ids

    by_id = {o["id"]: o for o in opts}
    assert by_id["1080p_mp4"]["size_bytes"] == 130_000_000
    assert by_id["720p_mp4"]["size_bytes"] == 70_000_000
    assert by_id["audio_mp3"]["size_bytes"] == 10_000_000
    assert pick_default_media_preset("", opts) == "1080p_mp4"
    # Falls back cleanly when 1080p is not offered
    no_1080 = [o for o in opts if o["id"] != "1080p_mp4"]
    assert pick_default_media_preset("", no_1080) == "best_video_mp4"

    # Persist into LinkGrabberItem and verify to_dict() + PATCH media_preset
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        lg = LinkGrabberItem(
            user_id=admin.id,
            package_name="Sample 4K Talk",
            target_subfolder="Sample_4K_Talk",
            url="https://www.youtube.com/watch?v=abc123def45",
            hoster_domain="youtube.com",
            filename="Sample 4K Talk.mp4",
            file_size_bytes=130_000_000,
            availability="online",
            plugin_id="ytdlp_media",
            plugin_name="yt-dlp (Youtube)",
            extra_headers_json=json.dumps(
                {
                    "X-TL-Media-Preset": "1080p_mp4",
                    "X-TL-Media-Options": json.dumps(opts),
                }
            ),
        )
        db.session.add(lg)
        db.session.commit()
        lg_id = lg.id
        d = lg.to_dict()
        assert d["selected_quality"] == "1080p_mp4"
        assert len(d["quality_options"]) == len(opts)

    bad = admin_client.patch(f"/api/linkgrabber/{lg_id}", json={"media_preset": "bogus_999k"})
    assert bad.status_code == 400

    ok = admin_client.patch(f"/api/linkgrabber/{lg_id}", json={"media_preset": "audio_mp3"})
    assert ok.status_code == 200
    updated = ok.get_json()["item"]
    assert updated["selected_quality"] == "audio_mp3"
    assert updated["filename"] == "Sample 4K Talk.mp3"
    assert updated["file_size_bytes"] == 10_000_000

    # Verify custom_download honors media_format_preset override over global config
    plugin = plugin_manager.get_plugin("ytdlp_media")
    seen_formats = []

    class CaptureFormatYDL:
        def __init__(self, ydl_opts):
            seen_formats.append(ydl_opts.get("format"))
            self.params = {"outtmpl": {"default": ydl_opts.get("outtmpl")}}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def extract_info(self, url, download=False):
            return {"title": "Audio Track", "ext": "m4a", "filesize": 5000}

        def process_ie_result(self, info, download=True):
            out = tmp_path / "Audio Track.m4a"
            out.write_bytes(b"audio")
            return info

        def prepare_filename(self, info):
            return str(tmp_path / "Audio Track.m4a")

    with patch("yt_dlp.YoutubeDL", CaptureFormatYDL), patch("shutil.which", return_value="ffmpeg"):
        res_path = plugin.custom_download(
            item_ctx={
                "url": "https://www.youtube.com/watch?v=abc123def45",
                "filename": "Audio Track.mp3",
                "media_format_preset": "720p_mp4",
                "plugin_config": {"format_preset": "best_video_mp4"},
            },
            transport={"proxy_url": "socks5h://u:p@127.0.0.1:9050"},
            dest_dir=tmp_path,
            progress_cb=lambda d, t, s: None,
            cancel_check_cb=lambda: False,
        )
    assert res_path is not None
    assert "height<=720" in seen_formats[0]

    # Regression: [ext=mp4] must NOT downgrade 2160p webm to 1080p mp4, and audio_mp3 without ffmpeg must select audio
    import yt_dlp
    fmt_4k, _, _ = plugin._resolve_format_and_postprocessors("2160p_mp4", has_ffmpeg=True)
    sel_4k = yt_dlp.YoutubeDL({"quiet": True, "format": fmt_4k}).build_format_selector(fmt_4k)
    chosen_4k = list(sel_4k({
        "formats": [
            {"format_id": "140", "url": "https://x/140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a", "abr": 128},
            {"format_id": "137", "url": "https://x/137", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "height": 1080},
            {"format_id": "313", "url": "https://x/313", "ext": "webm", "vcodec": "vp9", "acodec": "none", "height": 2160},
        ],
        "incomplete_formats": False,
    }))
    assert chosen_4k[0]["format_id"] == "313+140"

    fmt_mp3_no_ff, pp_no_ff, ext_no_ff = plugin._resolve_format_and_postprocessors("audio_mp3", has_ffmpeg=False)
    assert "bestaudio" in fmt_mp3_no_ff
    assert pp_no_ff == []
    assert ext_no_ff == "m4a"


def test_ytdlp_hls_youtube_size_estimation_and_no_creeping_total(app, tmp_path):
    """
    Regression test for TODO #13:
    1) YouTube HLS/fragmented streams lacking explicit `filesize` compute full combined size upfront
       from bitrate*duration (or sibling DASH formats) and pre-seed both video + audio streams so
       total_bytes never creeps up byte-by-byte with downloaded_bytes.
    2) Truly unbounded live streams (no filesize, no duration, no fragments) report total_bytes=0
       instead of setting total_bytes=downloaded_bytes on every tick.
    """
    from app.plugins.ytdlp_media import extract_quality_options

    with app.app_context():
        plugin = plugin_manager.get_plugin("ytdlp_media")

        # Case A: HLS formats without filesize, using tbr/abr + duration (100s)
        hls_info = {
            "title": "HLS YouTube Video",
            "ext": "mp4",
            "duration": 100,
            "formats": [
                {"format_id": "hls-v1080", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "height": 1080, "tbr": 2000.0},
                {"format_id": "hls-a128", "ext": "m4a", "vcodec": "none", "acodec": "mp4a", "abr": 128.0},
            ],
            "requested_formats": [
                {"format_id": "hls-v1080", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "height": 1080, "tbr": 2000.0},
                {"format_id": "hls-a128", "ext": "m4a", "vcodec": "none", "acodec": "mp4a", "abr": 128.0},
            ],
        }
        # 2000 kbps * 125 * 100s = 25,000,000; 128 kbps * 125 * 100s = 1,600,000 -> 26,600,000 bytes
        assert plugin._estimate_combined_bytes(hls_info) == 26_600_000
        q_opts = extract_quality_options(hls_info, has_ffmpeg=True)
        opt_1080 = next(o for o in q_opts if o["id"] == "1080p_mp4")
        assert opt_1080["size_bytes"] == 26_600_000

        progress_ticks: list[tuple[int, int]] = []

        class HlsFakeYDL:
            def __init__(self, opts):
                self.opts = opts
                self.params = {"outtmpl": {"default": opts["outtmpl"]}}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def extract_info(self, url, download=False):
                return hls_info

            def process_ie_result(self, info, download=True):
                hook = self.opts["progress_hooks"][0]
                # Fragmented HLS hooks omit total_bytes & total_bytes_estimate!
                hook({"status": "downloading", "downloaded_bytes": 2_000_000, "speed": 500_000, "info_dict": {"format_id": "hls-v1080"}})
                hook({"status": "downloading", "downloaded_bytes": 12_000_000, "speed": 500_000, "info_dict": {"format_id": "hls-v1080"}})
                hook({"status": "finished", "downloaded_bytes": 25_000_000, "info_dict": {"format_id": "hls-v1080"}})
                hook({"status": "downloading", "downloaded_bytes": 500_000, "speed": 300_000, "info_dict": {"format_id": "hls-a128"}})
                hook({"status": "finished", "downloaded_bytes": 1_600_000, "info_dict": {"format_id": "hls-a128"}})
                out = tmp_path / "HLS YouTube Video.mp4"
                out.write_bytes(b"mp4data")
                return info

            def prepare_filename(self, info):
                return str(tmp_path / "HLS YouTube Video.mp4")

        with patch("yt_dlp.YoutubeDL", HlsFakeYDL), patch("shutil.which", return_value="ffmpeg"):
            out_p = plugin.custom_download(
                item_ctx={
                    "url": "https://www.youtube.com/watch?v=hls12345678",
                    "filename": "HLS YouTube Video.mp4",
                    "media_format_preset": "1080p_mp4",
                    "plugin_config": {},
                },
                transport={"proxy_url": "socks5h://u:p@127.0.0.1:9050"},
                dest_dir=tmp_path,
                progress_cb=lambda d, t, s: progress_ticks.append((d, t)),
                cancel_check_cb=lambda: False,
            )
        assert out_p is not None and out_p.exists()
        # Every single progress tick from 0 B through completion must report the full 26.6 MB total,
        # NOT creeping up with downloaded_bytes!
        assert all(tot == 26_600_000 for _, tot in progress_ticks)

        # Case B: Unbounded live stream with zero size metadata must pass total_bytes=0 (never dl_bytes)
        live_ticks: list[tuple[int, int]] = []
        live_info = {"title": "Live Stream", "ext": "mp4"}

        class LiveFakeYDL(HlsFakeYDL):
            def extract_info(self, url, download=False):
                return live_info

            def process_ie_result(self, info, download=True):
                hook = self.opts["progress_hooks"][0]
                hook({"status": "downloading", "downloaded_bytes": 1_000_000, "speed": 250_000, "info_dict": {"format_id": "live0"}})
                hook({"status": "downloading", "downloaded_bytes": 3_000_000, "speed": 250_000, "info_dict": {"format_id": "live0"}})
                out = tmp_path / "Live Stream.mp4"
                out.write_bytes(b"livedata")
                return info

            def prepare_filename(self, info):
                return str(tmp_path / "Live Stream.mp4")

        with patch("yt_dlp.YoutubeDL", LiveFakeYDL), patch("shutil.which", return_value="ffmpeg"):
            plugin.custom_download(
                item_ctx={
                    "url": "https://www.youtube.com/watch?v=live1234567",
                    "filename": "Live Stream.mp4",
                    "media_format_preset": "1080p_mp4",
                    "plugin_config": {},
                },
                transport={"proxy_url": "socks5h://u:p@127.0.0.1:9050"},
                dest_dir=tmp_path,
                progress_cb=lambda d, t, s: live_ticks.append((d, t)),
                cancel_check_cb=lambda: False,
            )
        assert live_ticks == [(1_000_000, 0), (3_000_000, 0)]


def test_ytdlp_quality_selector_aspect_ratios_reprobe_promote_and_restart(app, admin_client):
    """
    End-to-end verification of YouTube quality selection edge cases:
    1. Exact stream tier selection across 16:9 landscape, 9:16 Shorts/vertical, and 21:9 ultrawide.
    2. Without ffmpeg (`has_ffmpeg=False`), only genuinely pre-muxed (`video+audio`) resolutions are
       listed in `extract_quality_options(info, has_ffmpeg=False)` instead of unmergeable DASH tiers.
    3. End-to-end LinkGrabber probe -> PATCH quality -> Re-Probe via Tor (preserves chosen preset)
       -> Promote to Downloads -> Restart action (preserves X-TL-Media-Preset) -> Engine download.
    """
    import json
    from pathlib import Path
    import yt_dlp
    from app.extensions import db
    from app.models.package import DownloadItem
    from app.plugins.ytdlp_media import extract_quality_options
    from app.services.download_engine import download_engine
    from app.services.tor_service import tor_service

    plugin = plugin_manager.get_plugin("ytdlp_media")

    def _select_ids(preset: str, fmts: list[dict]) -> str:
        fmt_str, _, _ = plugin._resolve_format_and_postprocessors(preset, has_ffmpeg=True)
        opts = {"quiet": True, "format": fmt_str, "format_sort": ["res", "ext:mp4:m4a"]}
        with yt_dlp.YoutubeDL(opts) as ydl:
            res = ydl.process_video_result({"id": "vid1", "title": "T", "formats": [dict(f) for f in fmts]}, download=False)
            rf = res.get("requested_formats")
            return "+".join(x["format_id"] for x in rf) if rf else str(res.get("format_id"))

    # 1a. 9:16 Vertical / YouTube Shorts (1080x1920, 720x1280, 480x854, 360x640)
    portrait_fmts = [
        {"format_id": "18", "url": "https://x/18", "ext": "mp4", "vcodec": "avc1", "acodec": "mp4a", "width": 360, "height": 640, "filesize": 5_000_000},
        {"format_id": "140", "url": "https://x/140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a", "abr": 128, "filesize": 2_000_000},
        {"format_id": "135", "url": "https://x/135", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 480, "height": 854, "filesize": 12_000_000},
        {"format_id": "136", "url": "https://x/136", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 720, "height": 1280, "filesize": 25_000_000},
        {"format_id": "137", "url": "https://x/137", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 1080, "height": 1920, "filesize": 50_000_000},
    ]
    assert _select_ids("1080p_mp4", portrait_fmts) == "137+140"
    assert _select_ids("720p_mp4", portrait_fmts) == "136+140"
    assert _select_ids("480p_mp4", portrait_fmts) == "135+140"
    assert _select_ids("360p_mp4", portrait_fmts) == "18"

    portrait_opts_ff = extract_quality_options({"formats": portrait_fmts}, has_ffmpeg=True)
    assert [o["id"] for o in portrait_opts_ff] == [
        "best_video_mp4", "1080p_mp4", "720p_mp4", "480p_mp4", "360p_mp4", "audio_mp3", "audio_m4a"
    ]
    # 2. Without ffmpeg, only pre-muxed 360p (format 18) + audio_m4a are advertised
    portrait_opts_noff = extract_quality_options({"formats": portrait_fmts}, has_ffmpeg=False)
    assert [o["id"] for o in portrait_opts_noff] == ["best_video_mp4", "360p_mp4", "audio_m4a"]

    # 1b. 21:9 Ultrawide Cinema (1920x804, 1280x536, 854x358, 640x268)
    ultrawide_fmts = [
        {"format_id": "140", "url": "https://x/140", "ext": "m4a", "vcodec": "none", "acodec": "mp4a", "abr": 128},
        {"format_id": "134", "url": "https://x/134", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 640, "height": 268},
        {"format_id": "135", "url": "https://x/135", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 854, "height": 358},
        {"format_id": "136", "url": "https://x/136", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 1280, "height": 536},
        {"format_id": "137", "url": "https://x/137", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "width": 1920, "height": 804},
    ]
    assert _select_ids("1080p_mp4", ultrawide_fmts) == "137+140"
    assert _select_ids("720p_mp4", ultrawide_fmts) == "136+140"
    assert _select_ids("480p_mp4", ultrawide_fmts) == "135+140"
    assert _select_ids("360p_mp4", ultrawide_fmts) == "134+140"

    # 3. End-to-end LinkGrabber add -> PATCH 720p_mp4 -> Re-Probe -> Promote -> Restart -> Download
    fake_yt_info = {
        "id": "yt_e2e_123",
        "title": "Tor Privacy Keynote",
        "ext": "mp4",
        "extractor_key": "Youtube",
        "formats": portrait_fmts,
        "requested_formats": [portrait_fmts[4], portrait_fmts[1]],
    }
    captured_download_presets: list[str] = []

    class E2EYoutubeDL:
        def __init__(self, opts):
            self.opts = opts
            self.params = {"outtmpl": {"default": opts.get("outtmpl", "")}}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def extract_info(self, url, download=False):
            return dict(fake_yt_info)

        def process_ie_result(self, info, download=True):
            tmpl = self.params["outtmpl"]["default"]
            out_file = Path(tmpl.replace("%(ext)s", "mp4"))
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(b"720p-merged-mp4-payload")
            return info

        def prepare_filename(self, info):
            tmpl = self.params["outtmpl"]["default"]
            return tmpl.replace("%(ext)s", "mp4")

    orig_custom_dl = plugin.custom_download

    def _spy_custom_dl(item_ctx, transport, dest_dir, progress_cb, cancel_check_cb):
        captured_download_presets.append(item_ctx.get("media_format_preset"))
        return orig_custom_dl(item_ctx, transport, dest_dir, progress_cb, cancel_check_cb)

    fake_sess = MagicMock()
    fake_sess.proxies = {"https": "socks5h://u:p@127.0.0.1:9050"}
    fake_transport = {
        "via_tor": True,
        "transport_label": "Traffic is routed through Tor",
        "proxy_url": "socks5h://u:p@127.0.0.1:9050",
        "exit_ip": "185.220.101.7",
    }

    with (
        patch.object(tor_service, "build_http_session", return_value=(fake_sess, fake_transport)),
        patch("yt_dlp.YoutubeDL", E2EYoutubeDL),
        patch("shutil.which", return_value="ffmpeg"),
        patch.object(plugin, "custom_download", side_effect=_spy_custom_dl),
    ):
        add_resp = admin_client.post(
            "/api/linkgrabber/add",
            json={"urls": "https://www.youtube.com/watch?v=yt_e2e_123", "deep_scan": False, "async_crawl": False},
        )
        assert add_resp.status_code == 200
        added = add_resp.get_json()["added"]
        assert len(added) == 1
        lg_id = added[0]["id"]
        assert added[0]["selected_quality"] == "1080p_mp4"

        # Switch quality to 720p_mp4 and customize filename stem
        patch_resp = admin_client.patch(
            f"/api/linkgrabber/{lg_id}",
            json={"media_preset": "720p_mp4", "filename": "Custom_720p_Keynote.mp4"},
        )
        assert patch_resp.status_code == 200
        patched_item = patch_resp.get_json()["item"]
        assert patched_item["selected_quality"] == "720p_mp4"
        assert patched_item["file_size_bytes"] == 27_000_000  # 25 MB video + 2 MB audio

        # Re-Probe via Tor must preserve 720p_mp4 instead of resetting to 1080p_mp4
        reprobe_resp = admin_client.post("/api/linkgrabber/reprobe", json={})
        assert reprobe_resp.status_code == 200
        list_resp = admin_client.get("/api/linkgrabber/")
        staged_after_reprobe = list_resp.get_json()["items"][0]
        assert staged_after_reprobe["selected_quality"] == "720p_mp4"

        # Re-apply custom filename and promote to Active Downloads
        admin_client.patch(f"/api/linkgrabber/{lg_id}", json={"filename": "Custom_720p_Keynote.mp4"})
        with patch.object(download_engine, "wake", lambda: None):
            prom_resp = admin_client.post("/api/linkgrabber/promote", json={"item_ids": [lg_id]})
            assert prom_resp.status_code == 200
            assert prom_resp.get_json()["ok"] is True
            with app.app_context():
                dl_item_id = DownloadItem.query.filter_by(url="https://www.youtube.com/watch?v=yt_e2e_123").first().id

            # Restarting the download item must NOT wipe X-TL-Media-Preset from extra_headers_json
            rst_resp = admin_client.post(f"/api/downloads/item/{dl_item_id}/action", json={"action": "restart"})
            assert rst_resp.status_code == 200

        with app.app_context():
            dl_row = db.session.get(DownloadItem, dl_item_id)
            assert json.loads(dl_row.extra_headers_json).get("X-TL-Media-Preset") == "720p_mp4"
            download_engine._process_item(dl_item_id)
            db.session.refresh(dl_row)
            assert dl_row.status == "completed"
            assert dl_row.filename == "Custom_720p_Keynote.mp4"

    assert captured_download_presets == ["720p_mp4"]


def test_hoster_coverage_overview_modal_and_api(app, alice_client):
    """Plugins page exposes Hoster Coverage Overview modal with zero JD2 references and updated Current vs. Planned counts."""
    from app.plugins.xfilesharing_family import XFileSharingFamilyPlugin
    from app.plugins.yetishare_family import YetiShareFamilyPlugin

    html = alice_client.get("/plugins").get_data(as_text=True)
    assert 'id="btnHosterCoverage"' in html
    assert 'id="coverageModal"' in html
    assert "Hoster Coverage Overview" in html

    resp = alice_client.get("/api/plugins/coverage")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["ok"] is True
    assert payload["summary"]["total_hosters"] > 1000
    assert payload["summary"]["current_count"] >= 400
    assert payload["summary"]["planned_expansion_count"] == 0

    raw = resp.get_data(as_text=True).lower()
    for banned in ("jdownloader", "jd2", "core.jar", "janticaptcha", "examle_plugins"):
        assert banned not in raw, f"Unexpected reference '{banned}' in /api/plugins/coverage"

    # Expanded XFS & YetiShare family engines match newly added domains & subdomains cleanly
    xfs = XFileSharingFamilyPlugin()
    assert len(xfs.supported_domains) >= 400
    for url in (
        "https://10gb.com/abc123def456",
        "https://bigwarp.io/abc123def456",
        "https://file.al/abc123def456",
        "https://1f.al/abc123def456",
        "https://dl.uploadflix.cc/abc123def456",
        "https://www.myfiles.onl/abc123def456",
    ):
        assert xfs.can_handle(url, {}), f"XFS should handle {url}"
    assert not xfs.can_handle("https://example.org/file.zip", {})

    ys = YetiShareFamilyPlugin()
    assert len(ys.supported_domains) >= 60
    for url in (
        "https://1cloudfile.com/xyz",
        "https://iwara.zip/xyz",
        "https://mundofile.info/xyz",
        "https://drive.sgpedia.com/xyz",
    ):
        assert ys.can_handle(url, {}), f"YetiShare should handle {url}"
    assert not ys.can_handle("https://example.org/file.zip", {})










