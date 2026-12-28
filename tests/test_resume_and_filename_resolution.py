"""
Tests for:
- TODO #24: Download resume across Tor interruptions (premature EOF / ConnectionError
  preserving .part, HTTP Range 206 resume with ETag/If-Range, non-resumable 200 fallback,
  and automatic re-queueing when Tor recovers from Kill-Switch / interruption).
- TODO #25: Real filename resolution in LinkGrabber & scrapers (Content-Disposition &
  post-redirect filenames instead of URL slugs), 1-hop HTML download unwrapping, and
  refusing to silently "complete" an HTML landing page as a downloaded binary file.
"""
from pathlib import Path
from unittest.mock import patch
import requests

from app.extensions import db
from app.models import DownloadItem, DownloadPackage, LinkGrabberItem, User
from app.plugins.generic_page_scraper import GenericPageScraperPlugin
from app.services.download_engine import download_engine
from app.services.storage_service import get_user_vault_root
from app.services.tor_service import TorKillSwitchError, tor_service


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        headers: dict | None = None,
        chunks: list[bytes] | None = None,
        url: str = "",
        raise_after_chunks: Exception | None = None,
    ):
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = list(chunks or [])
        self.url = url
        self._raise_after_chunks = raise_after_chunks
        self.content = b"".join(self._chunks)
        self.text = self.content.decode("utf-8", errors="ignore")

    def iter_content(self, chunk_size: int = 65536):
        for c in self._chunks:
            yield c
        if self._raise_after_chunks is not None:
            raise self._raise_after_chunks

    def close(self):
        pass

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class _FakeSession:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[tuple[str, str, dict]] = []
        self.cookies = requests.cookies.RequestsCookieJar()

    def head(self, url, **kwargs):
        self.calls.append(("HEAD", url, kwargs.get("headers") or {}))
        return self._handler("HEAD", url, kwargs.get("headers") or {})

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs.get("headers") or {}))
        return self._handler("GET", url, kwargs.get("headers") or {})

    def close(self):
        pass


def test_tor_midstream_drop_resumes_via_range_206_byte_exact(app):
    """
    Simulates a Tor circuit drop after 10 bytes of a 26-byte payload (premature EOF /
    ConnectionError). Verifies that the .part file is preserved, the retry sends
    Range: bytes=10- + If-Range, resumes with 206 Partial Content, marks resumable=True,
    and writes the exact 26-byte file to the user's vault.
    """
    full_payload = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    assert len(full_payload) == 26
    seen_ranges: list[tuple[str | None, str | None]] = []
    call_idx = [0]

    def handler(method, url, headers):
        call_idx[0] += 1
        seen_ranges.append((headers.get("Range"), headers.get("If-Range")))
        if call_idx[0] == 1:
            # First attempt drops Tor mid-stream after 10 bytes!
            return _FakeResponse(
                status_code=200,
                headers={
                    "Content-Length": str(len(full_payload)),
                    "Accept-Ranges": "bytes",
                    "ETag": '"abc123"',
                    "Content-Type": "application/octet-stream",
                },
                chunks=[full_payload[:10]],
                url=url,
            )
        # Second attempt receives Range: bytes=10- and returns remaining 16 bytes
        assert headers.get("Range") == "bytes=10-"
        assert headers.get("If-Range") == '"abc123"'
        return _FakeResponse(
            status_code=206,
            headers={
                "Content-Length": str(len(full_payload) - 10),
                "Content-Range": f"bytes 10-25/{len(full_payload)}",
                "Accept-Ranges": "bytes",
                "ETag": '"abc123"',
                "Content-Type": "application/octet-stream",
            },
            chunks=[full_payload[10:]],
            url=url,
        )

    fake_sess = _FakeSession(handler)

    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=alice.id, name="ResumeTest", target_subfolder="ResumeTest", status="queued")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://files.example.org/payload.bin",
            filename="payload.bin",
            plugin_id="direct_http",
            status="queued",
            max_retries=3,
        )
        db.session.add(item)
        db.session.commit()
        item_id = item.id

    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(fake_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor", "exit_ip": "185.220.101.1"}),
    ), patch.object(tor_service, "rotate_circuit_newnym", return_value={"ok": True}), patch("time.sleep", return_value=None):
        download_engine.execute_item_sync(app, item_id)

    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        item = db.session.get(DownloadItem, item_id)
        assert item.status == "completed"
        assert item.resumable is True
        assert item.downloaded_bytes == 26
        assert len(seen_ranges) == 2
        vault_file = get_user_vault_root(alice) / item.final_rel_path
        assert vault_file.exists()
        assert vault_file.read_bytes() == full_payload


def test_tor_killswitch_pause_auto_resumes_when_tor_recovers(app):
    """
    When a download is paused by Strict Tor Kill-Switch or a Tor interruption,
    once Tor recovers to GREEN, _dispatch_queued_items() automatically re-queues it
    so it resumes seamlessly.
    """
    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(
            user_id=alice.id,
            name="AutoResumePkg",
            target_subfolder="AutoResumePkg",
            status="paused",
            error_message="Paused by Strict Tor Kill-Switch: Tor is RED",
        )
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://files.example.org/big.iso",
            filename="big.iso",
            plugin_id="direct_http",
            status="paused",
            downloaded_bytes=1024,
            total_bytes=4096,
            error_message="Paused by Strict Tor Kill-Switch: Tor is RED",
        )
        db.session.add(item)
        db.session.commit()
        item_id = item.id
        pkg_id = pkg.id

        # While Tor is RED, stays paused
        with patch.object(tor_service, "ensure_download_transport", side_effect=TorKillSwitchError("Tor is RED")):
            download_engine._dispatch_queued_items()
        assert db.session.get(DownloadItem, item_id).status == "paused"

        # Once Tor recovers to GREEN, item is auto-requeued and dispatched!
        submitted = []
        with patch.object(
            tor_service,
            "ensure_download_transport",
            return_value={"via_tor": True, "transport_label": "Traffic is routed through Tor"},
        ), patch.object(download_engine._executor, "submit", side_effect=lambda fn, *a: submitted.append(a)):
            download_engine._dispatch_queued_items()

        refreshed_item = db.session.get(DownloadItem, item_id)
        refreshed_pkg = db.session.get(DownloadPackage, pkg_id)
        assert refreshed_item.status == "downloading"
        assert refreshed_item.error_message == ""
        assert refreshed_pkg.status == "downloading"
        assert len(submitted) == 1


def test_html_landing_page_never_silently_completes_as_file(app):
    """
    TODO #25: If a LinkGrabber URL returns an HTML webpage with no direct binary
    download link, DownloadEngine MUST NOT save the HTML as a 'completed' file that
    immediately vanishes from Active Downloads — it must fail visibly with status='error'.
    """
    html_body = b"<html><head><title>Expired Download Page</title></head><body><p>Please log in to download.</p></body></html>"

    def handler(method, url, headers):
        return _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(html_body))},
            chunks=[html_body],
            url=url,
        )

    fake_sess = _FakeSession(handler)

    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=alice.id, name="BadHtml", target_subfolder="BadHtml", status="queued")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://host.example.org/dl/98765",
            filename="98765",
            plugin_id="direct_http",
            status="queued",
            max_retries=1,
        )
        db.session.add(item)
        db.session.commit()
        item_id = item.id

    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(fake_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor", "exit_ip": "185.220.101.1"}),
    ), patch("time.sleep", return_value=None):
        download_engine.execute_item_sync(app, item_id)

    with app.app_context():
        item = db.session.get(DownloadItem, item_id)
        pkg = db.session.get(DownloadPackage, item.package_id)
        assert item.status == "error"
        assert pkg.status == "error"
        assert "html webpage" in item.error_message.lower()
        assert item.final_rel_path == ""


def test_html_interstitial_unwraps_1_hop_and_uses_real_filename(app):
    """
    TODO #25: If a link leads to a 1-hop HTML redirect page (<meta http-equiv="refresh">
    or <a download>), DownloadEngine unwraps it and downloads the real binary file with
    the Content-Disposition filename instead of the URL slug!
    """
    interstitial = b'<html><head><meta http-equiv="refresh" content="0;url=https://cdn.example.org/files/real_bin"></head><body>Starting download...</body></html>'
    binary_data = b"PK\x03\x04REAL_ZIP_CONTENT_123456"

    def handler(method, url, headers):
        if "real_bin" in url:
            return _FakeResponse(
                status_code=200,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Disposition": 'attachment; filename="Ubuntu_Release_2026.zip"',
                    "Content-Length": str(len(binary_data)),
                    "Accept-Ranges": "bytes",
                },
                chunks=[binary_data],
                url=url,
            )
        return _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            chunks=[interstitial],
            url=url,
        )

    fake_sess = _FakeSession(handler)

    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=alice.id, name="UnwrapPkg", target_subfolder="UnwrapPkg", status="queued")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://mirror.example.org/download/12345",
            filename="12345",
            plugin_id="direct_http",
            status="queued",
            max_retries=2,
        )
        db.session.add(item)
        db.session.commit()
        item_id = item.id

    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(fake_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor", "exit_ip": "185.220.101.1"}),
    ):
        download_engine.execute_item_sync(app, item_id)

    with app.app_context():
        alice = User.query.filter_by(username="admin").first()
        item = db.session.get(DownloadItem, item_id)
        assert item.status == "completed"
        assert item.filename == "Ubuntu_Release_2026.zip"
        vault_file = get_user_vault_root(alice) / item.final_rel_path
        assert vault_file.exists()
        assert vault_file.read_bytes() == binary_data


def test_scraper_probes_slug_download_link_for_real_filename(app):
    """
    TODO #25: When GenericPageScraper discovers a slug download link like
    <a href="/download/99441" download>, it probes the link over Tor so LinkGrabber
    displays the real Content-Disposition filename & size instead of '99441'.
    """
    html = """
    <html><head><title>Release Mirror</title></head>
    <body>
        <a href="/download/99441" download>Download Now</a>
    </body></html>
    """

    def handler(method, url, headers):
        return _FakeResponse(
            status_code=200,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Disposition": 'attachment; filename="Debian_13_Netinst.iso"',
                "Content-Length": "734003200",
            },
            url="https://cdn.example.org/iso/Debian_13_Netinst.iso",
        )

    fake_sess = _FakeSession(handler)
    scraper = GenericPageScraperPlugin()

    with app.app_context():
        found = scraper.extract_from_html(
            html,
            "https://mirror.example.org/release",
            session=fake_sess,
            context={"user_id": 0},
        )
        assert len(found) == 1
        assert found[0].filename == "Debian_13_Netinst.iso"
        assert found[0].file_size_bytes == 734003200
        assert found[0].resolved_url == "https://cdn.example.org/iso/Debian_13_Netinst.iso"


def test_scraper_follows_html_download_subpage_and_head_html_get_binary(app):
    """
    Verifies two critical real-world LinkGrabber cases:
    1. A download button (<a href="/download/55123" class="download-btn">Download</a>)
       leads to an HTML interstitial subpage -> depth-2 crawl follows it and discovers
       the real binary file behind it instead of returning 'nothing found'.
    2. A download endpoint returns text/html on HEAD, but returns the real binary stream
       with Content-Disposition on GET -> HEAD->GET fallback catches the real file!
    """
    main_html = """
    <html><head><title>Releases</title></head>
    <body>
        <a href="/download/55123" class="download-btn">Download Mirror</a>
        <a href="/getfile.php?id=7" download>Direct Script</a>
    </body></html>
    """
    subpage_html = """
    <html><head><title>Mirror Ready</title></head>
    <body>
        <a href="https://cdn.example.org/releases/Film_2026.mkv">Click to download</a>
    </body></html>
    """

    def handler(method, url, headers):
        if "/download/55123" in url:
            return _FakeResponse(
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(subpage_html))},
                chunks=[subpage_html.encode("utf-8")],
                url=url,
            )
        if "getfile.php" in url:
            if method == "HEAD":
                # Server falsely reports text/html on HEAD
                return _FakeResponse(
                    status_code=200,
                    headers={"Content-Type": "text/html; charset=utf-8", "Content-Length": "1200"},
                    url=url,
                )
            return _FakeResponse(
                status_code=200,
                headers={
                    "Content-Type": "application/zip",
                    "Content-Disposition": 'attachment; filename="RealTool_v4.zip"',
                    "Content-Range": "bytes 0-0/5242880",
                },
                url=url,
            )
        return _FakeResponse(status_code=404, url=url)

    fake_sess = _FakeSession(handler)
    scraper = GenericPageScraperPlugin()

    with app.app_context():
        found = scraper.extract_from_html(
            main_html,
            "https://site.example.org/post/1",
            session=fake_sess,
            context={"user_id": 0},
        )
        names = {f.filename for f in found}
        assert "RealTool_v4.zip" in names
        assert "Film_2026.mkv" in names


def test_deep_scan_probe_never_downloads_large_binary_body_and_matches_full_ytdlp_catalog(app):
    """
    Verifies:
    1. GenericPageScraperPlugin.probe() uses stream=True and closes immediately on
       binary / Content-Disposition responses without reading iter_content() (preventing
       20s ReadTimeouts on large files over Tor when deep_scan=True!).
    2. YtDlpMediaPlugin.can_handle() matches all 1,750+ yt-dlp site extractors (not just
       the 21 hardcoded domains) + .m3u8/.mpd manifests, without hijacking .zip or generic HTML.
    3. Scraped .m3u8 streams in HTML pages route to ytdlp_media with a real video filename
       instead of staging master.m3u8 under direct_http, and SourceForge '.../file.exe/download'
       paths extract 'file.exe' cleanly.
    """
    from app.plugins.ytdlp_media import YtDlpMediaPlugin

    body_read_attempted = [False]

    class _BombBinaryResponse(_FakeResponse):
        def iter_content(self, chunk_size: int = 65536):
            body_read_attempted[0] = True
            raise requests.exceptions.ReadTimeout("Should NEVER stream binary body during probe()!")

    def handler(method, url, headers):
        return _BombBinaryResponse(
            status_code=200,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Disposition": 'attachment; filename="Huge_Linux_DVD.iso"',
                "Content-Length": "4700000000",
            },
            url=url,
        )

    fake_sess = _FakeSession(handler)
    scraper = GenericPageScraperPlugin()

    with app.app_context():
        res = scraper.probe(
            "https://mirror.example.org/get/iso99",
            session=fake_sess,
            context={"user_id": 1, "deep_scan": True},
        )
        assert body_read_attempted[0] is False
        assert len(res) == 1
        assert res[0].filename == "Huge_Linux_DVD.iso"
        assert res[0].file_size_bytes == 4700000000

        # Check full yt-dlp extractor catalog matching
        yt = YtDlpMediaPlugin()
        ok, _ = yt.is_dependency_available()
        if ok:
            # ARTE is not in the 21 hardcoded KNOWN_MEDIA_DOMAINS, yet yt-dlp supports it natively
            assert yt.can_handle("https://www.arte.tv/en/videos/115595-000-A/sample-doc/", {}) is True
            assert yt.can_handle("https://cdn.example.org/hls/master.m3u8", {}) is True
            assert yt.can_handle("https://cdn.example.org/files/archive.zip", {}) is False
            assert yt.can_handle("https://example.org/about/team.html", {}) is False

        # Check HTML page with .m3u8 stream + SourceForge '.../setup-2.0.exe/download' link
        page_html = """
        <html><head><title>Open Lecture 2026</title></head><body>
            <source src="https://stream.example.org/vod/master.m3u8">
            <a href="https://downloads.example.org/projects/tool/files/v2/Tool_Setup_2.0.exe/download">SF Mirror</a>
        </body></html>
        """
        found = scraper.extract_from_html(page_html, "https://uni.example.org/watch/42", session=None, context={"user_id": 1})
        by_plugin = {f.plugin_id: f for f in found}
        assert "direct_http" in by_plugin
        assert by_plugin["direct_http"].filename == "Tool_Setup_2.0.exe"
        if ok:
            assert "ytdlp_media" in by_plugin
            assert by_plugin["ytdlp_media"].filename == "Open Lecture 2026.mp4"


def test_nitroflare_login_form_not_mistaken_for_password_and_captcha_unlock_starts_download(app, admin_client):
    """
    Verifies:
    1. OCH pages (e.g. NitroFlare) with a site account login form (<input type="email"> +
       <input type="password">) are NEVER misclassified as 'password_required'.
    2. CAPTCHA widgets (g-recaptcha, hCaptcha, Turnstile, etc.) and commercial OCH free-tier
       pages are detected as 'waiting_captcha' / 'captcha_required'.
    3. Submitting an unlocked direct download URL from the CAPTCHA modal transitions the
       package from 'waiting_captcha' -> 'queued' with X-TL-Captcha-Unlocked ready to stream.
    """
    from app.plugins.base import detect_html_challenge_kind
    from app.plugins.one_click_hosters import OneClickHostersPlugin

    nitroflare_html = """
    <html><head><title>NitroFlare - Fire.Country.S05E08.mkv</title></head>
    <body>
        <form id="login-form" action="/login" method="POST">
            <input type="email" name="email" placeholder="Email">
            <input type="password" name="password" placeholder="Password">
            <button type="submit">Login</button>
        </form>
        <div class="download-box">
            <h1>Fire.Country.S05E08.1080p.WEB-DL.mkv</h1>
            <div class="g-recaptcha" data-sitekey="6LeTestKey"></div>
        </div>
    </body></html>
    """
    kind, msg = detect_html_challenge_kind(nitroflare_html, "https://nitroflare.com/view/ABC123/Fire.Country.S05E08.mkv")
    assert kind == "captcha"
    assert "recaptcha" in msg.lower()

    # Even without a visible reCAPTCHA widget on step 1, a login form must NEVER trigger 'password'
    nitroflare_step1_html = nitroflare_html.replace('class="g-recaptcha" data-sitekey="6LeTestKey"', 'class="free-btn"')
    kind_step1, _ = detect_html_challenge_kind(nitroflare_step1_html, "https://nitroflare.com/view/ABC123/Fire.Country.S05E08.mkv")
    assert kind_step1 is None

    # Genuine share password form (no email/username field) MUST still be detected as 'password'
    share_pw_html = """
    <html><head><title>Protected Share</title></head>
    <body>
        <form action="/unlock" method="POST">
            <p>This share is password-protected.</p>
            <input type="password" name="sharepassword">
        </form>
    </body></html>
    """
    pw_kind, _ = detect_html_challenge_kind(share_pw_html, "https://cloud.example.org/s/AbCd1234")
    assert pw_kind == "password"

    # Probing NitroFlare over OCH plugin marks captcha_required (NOT password_required)
    fake_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            chunks=[nitroflare_html.encode("utf-8")],
            url=url,
        )
    )
    och = OneClickHostersPlugin()
    probed = och.probe("https://nitroflare.com/view/ABC123/Fire.Country.S05E08.mkv", fake_sess, {})
    assert len(probed) == 1
    assert probed[0].availability == "captcha_required"

    # Submitting unlocked URL from the CAPTCHA modal queues the package immediately
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=admin.id, name="NitroPkg", target_subfolder="NitroPkg", status="waiting_captcha")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=admin.id,
            url="https://nitroflare.com/view/ABC123/Fire.Country.S05E08.mkv",
            filename="Fire.Country.S05E08.mkv",
            plugin_id="one_click_hosters",
            status="waiting_captcha",
        )
        db.session.add(item)
        db.session.commit()
        pkg_id = pkg.id
        item_id = item.id

    with patch.object(download_engine, "wake", return_value=None):
        resp = admin_client.post(
            f"/api/downloads/package/{pkg_id}/action",
            json={"action": "submit_unlocked_url", "unlocked_url": "https://s99.nitroflare.com/dl/token/Fire.Country.S05E08.mkv"},
        )
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True
    with app.app_context():
        refreshed_pkg = db.session.get(DownloadPackage, pkg_id)
        refreshed_item = db.session.get(DownloadItem, item_id)
        assert refreshed_pkg.status == "queued"
        assert refreshed_item.status == "queued"
        assert refreshed_item.resolved_url == "https://s99.nitroflare.com/dl/token/Fire.Country.S05E08.mkv"
        assert "X-TL-Captcha-Unlocked" in refreshed_item.extra_headers_json


def test_companion_extension_zip_and_signed_captcha_callback(app, admin_client):
    """
    Verifies the TorLoader Companion Browser Extension flow (Option 1):
    1. GET /api/downloads/companion-extension.zip returns a valid ZIP containing manifest.json,
       background.js, torloader_bridge.js, and captcha_isolator.js.
    2. GET /api/downloads/package/<id>/challenge issues a signed extension_token & callback_url.
    3. POST /api/downloads/package/<id>/extension-complete rejects tampered tokens (403) and
       accepts a valid signed token with unlocked_url + cookies to immediately start the download.
    """
    import io
    import zipfile

    z_resp = admin_client.get("/api/downloads/companion-extension.zip")
    assert z_resp.status_code == 200
    assert z_resp.mimetype == "application/zip"
    with zipfile.ZipFile(io.BytesIO(z_resp.data), "r") as zf:
        names = set(zf.namelist())
        assert "torloader-companion-extension/manifest.json" in names
        assert "torloader-companion-extension/background.js" in names
        assert "torloader-companion-extension/torloader_bridge.js" in names
        assert "torloader-companion-extension/captcha_isolator.js" in names

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=admin.id, name="ExtCapPkg", target_subfolder="ExtCapPkg", status="waiting_captcha")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=admin.id,
            url="https://nitroflare.com/view/XYZ999/Episode.mkv",
            filename="Episode.mkv",
            plugin_id="one_click_hosters",
            status="waiting_captcha",
        )
        db.session.add(item)
        db.session.commit()
        pkg_id = pkg.id
        item_id = item.id

    ch_resp = admin_client.get(f"/api/downloads/package/{pkg_id}/challenge")
    assert ch_resp.status_code == 200
    ch = ch_resp.get_json()["challenge"]
    assert ch["extension_token"]
    assert f"/api/downloads/package/{pkg_id}/extension-complete" in ch["callback_url"]
    assert f"/api/downloads/package/{pkg_id}/extension-rotate-tor" in ch["rotate_url"]
    assert ch["tor_socks_port_hint"] in (9050, 9052)

    # Reject tampered token (unauthenticated client, simulating cross-origin extension POST)
    raw_client = app.test_client()
    bad_resp = raw_client.post(
        f"/api/downloads/package/{pkg_id}/extension-complete",
        json={"token": "tampered.invalid.token", "unlocked_url": "https://cdn.nitroflare.com/dl/Episode.mkv"},
    )
    assert bad_resp.status_code == 403

    # Verify token-authenticated Tor circuit rotation from the CAPTCHA popup bar
    bad_rot = raw_client.post(
        f"/api/downloads/package/{pkg_id}/extension-rotate-tor",
        json={"token": "bad.token"},
    )
    assert bad_rot.status_code == 403

    with patch.object(
        tor_service,
        "rotate_circuit_newnym",
        return_value={"rag_status": "GREEN", "newnym_sent": True, "closed_circuits": 2, "rotation_note": "NEWNYM accepted", "exit_ip": "185.220.101.5"},
    ), patch.object(tor_service, "probe_unauthenticated_exit_ip", return_value="185.220.101.5"):
        ok_rot = raw_client.post(
            f"/api/downloads/package/{pkg_id}/extension-rotate-tor",
            json={"token": ch["extension_token"]},
        )
    assert ok_rot.status_code == 200
    assert ok_rot.get_json()["ok"] is True
    assert ok_rot.get_json()["exit_ip"] == "185.220.101.5"

    # Accept valid signed token from extension background worker
    with patch.object(download_engine, "wake", return_value=None):
        ok_resp = raw_client.post(
            f"/api/downloads/package/{pkg_id}/extension-complete",
            json={
                "token": ch["extension_token"],
                "unlocked_url": "https://cdn.nitroflare.com/dl/token123/Episode.mkv",
                "cookies": "nf_session=verified99",
                "referer": "https://nitroflare.com/view/XYZ999/Episode.mkv",
            },
        )
    assert ok_resp.status_code == 200
    assert ok_resp.get_json()["ok"] is True

    with app.app_context():
        p = db.session.get(DownloadPackage, pkg_id)
        it = db.session.get(DownloadItem, item_id)
        assert p.status == "queued"
        assert it.status == "queued"
        assert it.resolved_url == "https://cdn.nitroflare.com/dl/token123/Episode.mkv"
        assert "nf_session=verified99" in it.extra_headers_json
        assert "X-TL-Captcha-Unlocked" in it.extra_headers_json


def test_downloads_bulk_resume_and_pause_preserve_waiting_captcha_and_password(app, admin_client):
    """
    Verifies that clicking 'Pause All' or 'Resume All' in the Downloads tab only affects
    pausable/resumable packages and never overwrites 'waiting_captcha' or 'waiting_password'
    package states (which would otherwise hide the Solve Captcha / Password buttons).
    """
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        cap_pkg = DownloadPackage(
            user_id=admin.id,
            name="CaptchaWaiting",
            target_subfolder="CaptchaWaiting",
            status="waiting_captcha",
            error_message="CAPTCHA required",
        )
        paused_pkg = DownloadPackage(
            user_id=admin.id,
            name="PausedDownload",
            target_subfolder="PausedDownload",
            status="paused",
            error_message="Paused by user",
        )
        db.session.add_all([cap_pkg, paused_pkg])
        db.session.flush()
        db.session.add_all(
            [
                DownloadItem(
                    package_id=cap_pkg.id,
                    user_id=admin.id,
                    url="https://nitroflare.com/view/CAP1/a.mkv",
                    filename="a.mkv",
                    plugin_id="one_click_hosters",
                    status="waiting_captcha",
                    error_message="CAPTCHA required",
                ),
                DownloadItem(
                    package_id=paused_pkg.id,
                    user_id=admin.id,
                    url="https://cdn.example.org/b.iso",
                    filename="b.iso",
                    plugin_id="direct_http",
                    status="paused",
                ),
            ]
        )
        db.session.commit()
        cap_id = cap_pkg.id
        paused_id = paused_pkg.id

    with patch.object(download_engine, "wake", return_value=None):
        r_res = admin_client.post("/api/downloads/all/action", json={"action": "resume_all"})
        assert r_res.status_code == 200
        assert r_res.get_json()["affected_packages"] == 1

        with app.app_context():
            assert db.session.get(DownloadPackage, cap_id).status == "waiting_captcha"
            assert db.session.get(DownloadPackage, paused_id).status == "queued"

        r_pause = admin_client.post("/api/downloads/all/action", json={"action": "pause_all"})
        assert r_pause.status_code == 200
        assert r_pause.get_json()["affected_packages"] == 1

        with app.app_context():
            assert db.session.get(DownloadPackage, cap_id).status == "waiting_captcha"
            assert db.session.get(DownloadPackage, paused_id).status == "paused"


def test_unlocked_xfs_storage_port_183_blocked_by_tor_exit_falls_back_to_443_and_streams(app):
    """
    XFileSharingPro hosters (e.g. ClicknUpload) generate unlocked storage URLs on port :183
    (https://s42.clicknupload.click:183/d/token/archive.rar), which ~85% of Tor exit relays
    block in their Reduced ExitPolicy. Verifies DownloadEngine falls back to standard HTTPS
    port :443 on connect/proxy failure and streams the real file cleanly.
    """
    import json as _json

    payload = b"RAR_ARCHIVE_STREAM_DATA_9876543210"
    tried_urls: list[str] = []

    class _Port183BlockedSession:
        def __init__(self):
            self.cookies = requests.cookies.RequestsCookieJar()

        def get(self, url, **kwargs):
            tried_urls.append(url)
            if ":183/" in url:
                raise requests.exceptions.ProxyError("SOCKS5 general failure: Tor exit rejects port 183")
            return _FakeResponse(
                status_code=200,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(len(payload)),
                },
                chunks=[payload],
                url=url,
            )

        def close(self):
            pass

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=admin.id, name="ClicknUploadPkg", target_subfolder="ClicknUploadPkg", status="queued")
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=admin.id,
            url="https://clicknupload.click/j2n9sepcnush",
            resolved_url="https://s42.clicknupload.click:183/d/tok1234567890abcdef/Movie.rar",
            filename="Movie.rar",
            plugin_id="xfilesharing_family",
            status="queued",
            extra_headers_json=_json.dumps({"X-TL-Captcha-Unlocked": "1", "X-TL-Use-Default-Tor-Circuit": "1"}),
        )
        db.session.add(item)
        db.session.commit()
        item_id = item.id

    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(_Port183BlockedSession(), {"via_tor": True, "transport_label": "Traffic is routed through Tor", "exit_ip": "185.220.101.9"}),
    ):
        download_engine.execute_item_sync(app, item_id)

    assert tried_urls == [
        "https://s42.clicknupload.click:183/d/tok1234567890abcdef/Movie.rar",
        "https://s42.clicknupload.click/d/tok1234567890abcdef/Movie.rar",
    ]
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        done_item = db.session.get(DownloadItem, item_id)
        assert done_item.status == "completed"
        vault_file = get_user_vault_root(admin) / done_item.final_rel_path
        assert vault_file.read_bytes() == payload


def test_tor_popup_proxy_bridge_socks5_http_connect_lan_guard_and_circuit_sharing(app):
    """
    Verifies TorPopupProxyBridge:
    1. Rejects public internet IPs while allowing loopback, RFC1918 LAN, and Tailscale clients.
    2. Tunnels both SOCKS5 (ATYP=0x03 domain) and HTTP CONNECT seamlessly over Tor.
    3. Sends a valid RFC 1928 0x04 Host Unreachable reply on upstream failure so Chrome never
       blacklists the proxy with ERR_PROXY_CONNECTION_FAILED.
    4. Increments IsolateSOCKSAuth popup_gen on rotate_popup_circuit() and shares the exact
       same SOCKS5 username with TorService / DownloadEngine.
    """
    import socket
    import struct
    import threading
    from app.services.tor_proxy_bridge import TorPopupProxyBridge, _is_allowed_lan_client

    assert _is_allowed_lan_client("8.8.8.8") is False
    assert _is_allowed_lan_client("1.1.1.1") is False
    assert _is_allowed_lan_client("127.0.0.1") is True
    assert _is_allowed_lan_client("192.168.178.50") is True
    assert _is_allowed_lan_client("10.0.5.12") is True
    assert _is_allowed_lan_client("172.20.1.4") is True
    assert _is_allowed_lan_client("100.90.12.3") is True

    # Local echo target simulating remote hoster reached through Tor upstream
    echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo_srv.bind(("127.0.0.1", 0))
    echo_srv.listen(8)
    echo_port = echo_srv.getsockname()[1]
    seen_targets: list[tuple[str, int, str]] = []

    def _echo_loop():
        while True:
            try:
                c, _ = echo_srv.accept()
            except OSError:
                break
            data = c.recv(1024)
            if data:
                c.sendall(b"ECHO:" + data)
            c.close()

    threading.Thread(target=_echo_loop, daemon=True).start()

    bridge = TorPopupProxyBridge(bind_host="127.0.0.1", port=0)
    assert bridge.start(app) is True
    seen_proxies: list[tuple] = []

    class _FakeSocksSocket:
        def __init__(self):
            self._raw = None
            self._proxy_info = None

        def setsockopt(self, *args):
            pass

        def set_proxy(self, proxy_type=None, addr=None, port=None, rdns=None, username=None, password=None):
            self._proxy_info = (addr, port, rdns, username, password)

        def settimeout(self, t):
            if self._raw is not None:
                self._raw.settimeout(t)

        def connect(self, dest):
            target_host, target_port = dest
            if target_host == "unreachable.invalid":
                raise OSError("Tor exit could not reach host")
            seen_targets.append((target_host, target_port, self._proxy_info[3]))
            seen_proxies.append(self._proxy_info)
            self._raw = socket.create_connection(("127.0.0.1", echo_port), timeout=5.0)

        def fileno(self):
            return self._raw.fileno()

        def recv(self, bufsize):
            return self._raw.recv(bufsize)

        def sendall(self, data):
            return self._raw.sendall(data)

        def shutdown(self, how):
            if self._raw is not None:
                return self._raw.shutdown(how)

        def close(self):
            if self._raw is not None:
                return self._raw.close()

    try:
        # Patch socks.socksocket (NOT _open_tor_upstream!) so _open_tor_upstream runs for real on raw worker threads!
        with patch("app.services.tor_proxy_bridge.socks.socksocket", side_effect=_FakeSocksSocket):
            # 1. SOCKS5 domain CONNECT
            s5 = socket.create_connection(("127.0.0.1", bridge.port), timeout=5.0)
            s5.sendall(b"\x05\x01\x00")
            assert s5.recv(2) == b"\x05\x00"
            domain = b"clicknupload.click"
            s5.sendall(b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack("!H", 443))
            reply = s5.recv(10)
            assert reply[:2] == b"\x05\x00"
            s5.sendall(b"HELLO_TOR_SOCKS5")
            assert s5.recv(64) == b"ECHO:HELLO_TOR_SOCKS5"
            s5.close()

            # 2. HTTP CONNECT
            hc = socket.create_connection(("127.0.0.1", bridge.port), timeout=5.0)
            hc.sendall(b"CONNECT nitroflare.com:443 HTTP/1.1\r\nHost: nitroflare.com:443\r\n\r\n")
            resp_hdr = hc.recv(128)
            assert b"200 Connection Established" in resp_hdr
            hc.sendall(b"HELLO_HTTP_CONNECT")
            assert hc.recv(64) == b"ECHO:HELLO_HTTP_CONNECT"
            hc.close()

            # 3. Upstream failure returns RFC 1928 0x04 Host Unreachable (not silent EOF!)
            sf = socket.create_connection(("127.0.0.1", bridge.port), timeout=5.0)
            sf.sendall(b"\x05\x01\x00")
            assert sf.recv(2) == b"\x05\x00"
            bad_dom = b"unreachable.invalid"
            sf.sendall(b"\x05\x01\x00\x03" + bytes([len(bad_dom)]) + bad_dom + struct.pack("!H", 443))
            err_reply = sf.recv(10)
            assert err_reply[:2] == b"\x05\x04"
            sf.close()

        assert seen_targets[0][:2] == ("clicknupload.click", 443)
        assert seen_targets[1][:2] == ("nitroflare.com", 443)

        # 4. Exact SOCKS5 credential parity with TorService & rotation generation bump
        gen1 = bridge.get_popup_gen()
        iso1 = bridge.get_isolation_key(gen1)
        user1 = bridge.get_socks_username(gen1)
        with app.app_context():
            url1 = tor_service.build_socks5h_url(isolation_key=iso1)
        assert f"socks5h://{user1}:torloader@" in url1

        gen2 = bridge.rotate_popup_circuit()
        assert gen2 == gen1 + 1
        assert bridge.get_socks_username(gen2) != user1
    finally:
        bridge.stop()
        echo_srv.close()


def test_create_subfolders_setting_flat_vault_and_remote_filter_ui(app, admin_client):
    """
    Verifies TODO #27:
    1. Personal setting `create_subfolders` defaults to True, persists via PUT /api/settings/personal,
       and is returned in GET /api/settings/.
    2. When `create_subfolders` is False, LinkGrabber promotion clears `target_subfolder` and
       DownloadEngine places downloaded files directly in the Vault root (zero subfolders created),
       even for pre-queued packages that previously carried a non-empty `target_subfolder`.
    3. Both `#prefCreateSubfolders` and remote SFTP/FTP live filter controls render in the SPA shell.
    """
    from app.models.linkgrabber_item import LinkGrabberItem
    from app.services.linkgrabber_service import linkgrabber_service
    from app.services.storage_service import prune_missing_completed_packages

    # 1. Default True + UI controls present
    page_resp = admin_client.get("/settings")
    assert page_resp.status_code == 200
    html = page_resp.get_data(as_text=True)
    assert 'id="prefCreateSubfolders"' in html
    assert 'id="remoteSearchFilter"' in html
    assert 'id="remoteEntryTypeFilter"' in html
    assert 'id="btnRemoteFilterClear"' in html

    s_get = admin_client.get("/api/settings/")
    assert s_get.status_code == 200
    assert s_get.get_json()["personal"]["create_subfolders"] is True

    # 2. Disable create_subfolders
    s_put = admin_client.put("/api/settings/personal", json={"create_subfolders": False})
    assert s_put.status_code == 200
    assert s_put.get_json()["personal"]["create_subfolders"] is False
    assert admin_client.get("/api/settings/").get_json()["personal"]["create_subfolders"] is False

    # 3. LinkGrabber promotion creates package with empty target_subfolder
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        lg = LinkGrabberItem(
            user_id=admin.id,
            package_name="My Release Bundle",
            target_subfolder="My Release Bundle",
            url="https://example.org/files/flat_doc.pdf",
            filename="flat_doc.pdf",
            plugin_id="direct_http",
            plugin_name="Direct HTTP",
            availability="online",
            selected=True,
        )
        db.session.add(lg)
        db.session.commit()
        lg_id = lg.id

        with patch.object(download_engine, "wake", return_value=None):
            prom = linkgrabber_service.promote_to_downloads(admin, item_ids=[lg_id])
        assert prom["ok"] is True
        prom_pkg_id = prom["promoted_packages"][0]["id"]
        assert prom["promoted_packages"][0]["target_subfolder"] == ""

        # Pre-queued package with non-empty target_subfolder must STILL land in flat Vault root
        legacy_pkg = DownloadPackage(
            user_id=admin.id,
            name="PreQueuedSubfolderPkg",
            target_subfolder="PreQueuedSubfolderPkg",
            status="queued",
        )
        db.session.add(legacy_pkg)
        db.session.flush()
        legacy_item = DownloadItem(
            package_id=legacy_pkg.id,
            user_id=admin.id,
            url="https://example.org/files/legacy_flat.bin",
            filename="legacy_flat.bin",
            plugin_id="direct_http",
            status="queued",
        )
        db.session.add(legacy_item)
        db.session.commit()
        legacy_item_id = legacy_item.id

    payload = b"FLAT_VAULT_CONTENT_12345"
    fake_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            status_code=200,
            headers={"Content-Type": "application/octet-stream", "Content-Length": str(len(payload))},
            chunks=[payload],
            url=url,
        )
    )
    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(fake_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor", "exit_ip": "185.220.101.1"}),
    ):
        download_engine.execute_item_sync(app, legacy_item_id)

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        done = db.session.get(DownloadItem, legacy_item_id)
        assert done.status == "completed"
        assert done.final_rel_path == "legacy_flat.bin"
        vault_root = get_user_vault_root(admin)
        assert (vault_root / "legacy_flat.bin").read_bytes() == payload
        assert not (vault_root / "PreQueuedSubfolderPkg").exists()

        # Vault existence check keeps completed package alive when file sits in Vault root
        assert prune_missing_completed_packages(admin) == 0

        # Re-enabling create_subfolders restores normal package subfolder placement
        admin.create_subfolders = True
        lg2 = LinkGrabberItem(
            user_id=admin.id,
            package_name="NestedPkg",
            target_subfolder="NestedPkg",
            url="https://example.org/files/nested.bin",
            filename="nested.bin",
            plugin_id="direct_http",
            plugin_name="Direct HTTP",
            availability="online",
            selected=True,
        )
        db.session.add(lg2)
        db.session.commit()
        with patch.object(download_engine, "wake", return_value=None):
            prom2 = linkgrabber_service.promote_to_downloads(admin, item_ids=[lg2.id])
        assert prom2["promoted_packages"][0]["target_subfolder"] == "NestedPkg"


def test_linkgrabber_cancel_event_returns_cancelled_not_nothing_found(app):
    """
    Verifies cancelling a LinkGrabber crawl (e.g. clicking the X button on the
    clipboard progress toast) returns cancelled=True and nothing_found=False instead
    of misleadingly reporting 'Nothing downloadable found under this link.'.
    """
    import threading
    from app.services.linkgrabber_service import linkgrabber_service

    cancel_ev = threading.Event()
    cancel_ev.set()

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        res = linkgrabber_service._stage_links_sync(
            user=admin,
            new_urls=["https://example.org/file.zip"],
            skipped_duplicates=0,
            package_name="",
            link_password="",
            extra_ctx={"deep_scan": True},
            probe_online=True,
            cancel_event=cancel_ev,
        )
    assert res["ok"] is True
    assert res["cancelled"] is True
    assert res["nothing_found"] is False
    assert "cancelled" in res["message"].lower()


def test_linkgrabber_streams_items_incrementally_and_polls_fast_during_crawl(app, admin_client):
    """
    Verifies TODO #7:
    1. Instant direct download links on an HTML page are emitted via `on_link_found` immediately
       BEFORE slower hoster sub-probes run.
    2. LinkGrabberService commits each link into SQLite as soon as it is discovered (so the DB
       already holds item 1 while item 2 is still being evaluated!).
    3. /api/poll recommends a snappy 600ms interval while a crawl is active.
    """
    from app.plugins.base import PluginResolvedLink
    from app.services.linkgrabber_service import linkgrabber_service

    # 1. Verify instant emission order in GenericPageScraperPlugin
    emitted_names: list[str] = []
    probe_saw_emitted_count: list[int] = []

    class _SlowHosterPlugin:
        plugin_id = "mock_slow_hoster"
        name = "Mock Slow Hoster"

        def probe(self, url, sess, ctx):
            probe_saw_emitted_count.append(len(emitted_names))
            return [
                PluginResolvedLink(
                    url=url,
                    filename="mirror_slow.mkv",
                    availability="online",
                    plugin_id=self.plugin_id,
                    plugin_name=self.name,
                )
            ]

    page_html = """
    <html><head><title>Release</title></head><body>
      <a href="https://slow-host.example/view/abc123">Mirror</a>
      <a href="https://cdn.example.org/files/instant_direct.zip">Direct ZIP</a>
    </body></html>
    """
    fake_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            chunks=[page_html.encode("utf-8")],
            url=url,
        )
    )
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        from app.services.plugin_manager import plugin_manager

        orig_build_matcher = plugin_manager.build_url_matcher

        def _fake_build_matcher(user_id=0, extra_ctx=None):
            real_matcher = orig_build_matcher(user_id=user_id, extra_ctx=extra_ctx)
            return lambda url: _SlowHosterPlugin() if "slow-host.example" in url else real_matcher(url)

        with patch.object(plugin_manager, "build_url_matcher", side_effect=_fake_build_matcher):
            GenericPageScraperPlugin().extract_from_html(
                page_html,
                "https://index.example/release/1",
                session=fake_sess,
                context={
                    "user_id": admin.id,
                    "on_link_found": lambda rlink: emitted_names.append(rlink.filename),
                },
            )
    assert emitted_names == ["instant_direct.zip", "mirror_slow.mkv"]
    assert probe_saw_emitted_count == [1]

    # 2. Verify SQLite commits item 1 BEFORE URL 2 finishes probing
    counts_during_probe: list[int] = []

    def _fake_probe_single(self_lg, uid, target_u, s_obj, extra_ctx):
        counts_during_probe.append(LinkGrabberItem.query.filter_by(user_id=uid).count())
        if "first" in target_u:
            return [
                PluginResolvedLink(
                    url=target_u,
                    filename="first.zip",
                    availability="online",
                    plugin_id="direct_http",
                    plugin_name="Direct HTTP",
                )
            ]
        return [
            PluginResolvedLink(
                url=target_u,
                filename="second.zip",
                availability="online",
                plugin_id="direct_http",
                plugin_name="Direct HTTP",
            )
        ]

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        with patch.object(
            tor_service,
            "build_http_session",
            return_value=(fake_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
        ), patch.object(linkgrabber_service.__class__, "_probe_single_url_with_session", new=_fake_probe_single):
            res = linkgrabber_service._stage_links_sync(
                user=admin,
                new_urls=["https://cdn.example.org/first.zip", "https://cdn.example.org/second.zip"],
                skipped_duplicates=0,
                package_name="",
                link_password="",
                extra_ctx={},
                probe_online=True,
            )
        assert res["added_count"] == 2
        assert counts_during_probe == [0, 1]

    # 3. Verify /api/poll speeds up to 600ms while a crawl is active
    with patch.object(linkgrabber_service, "get_crawl_status", return_value={"active": True, "job_id": 9, "discovered_count": 1}), patch.object(
        tor_service, "probe_tor_connection", return_value={"rag_status": "RED", "is_tor": False, "outbound_ip": "", "socks_reachable": False}
    ):
        poll_data = admin_client.get("/api/poll").get_json()
    assert poll_data["ok"] is True
    assert poll_data["recommended_interval_ms"] == 600


def test_linkgrabber_threaded_prod_path_commits_without_detached_instance_error(app):
    """
    Regression test for the exact production ThreadPoolExecutor path (TESTING=False):
    ensures worker threads never hit SQLAlchemy DetachedInstanceError on `user.id`
    after the coordinator thread commits streamed items, and that both single-URL
    and multi-URL crawls persist all discovered items cleanly.
    """
    from app.plugins.base import PluginResolvedLink
    from app.services.linkgrabber_service import linkgrabber_service

    html_page = (
        '<html><head><title>Bundle</title></head><body>'
        '<a href="https://cdn.example.org/files/part_a.zip">Part A</a>'
        '<a href="https://cdn.example.org/files/part_b.zip">Part B</a>'
        '</body></html>'
    )

    def _fake_get(self_sess, url, **kwargs):
        return _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            chunks=[html_page.encode("utf-8")],
            url=url,
        )

    def _fake_head(self_sess, url, **kwargs):
        return _FakeResponse(status_code=200, headers={"Content-Type": "text/html; charset=utf-8"}, url=url)

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        fake_root_sess = requests.Session()
        orig_testing = app.config.get("TESTING", False)
        app.config["TESTING"] = False
        try:
            with patch.object(
                tor_service,
                "build_http_session",
                return_value=(
                    fake_root_sess,
                    {"via_tor": False, "proxy_url": None, "transport_label": "Test"},
                ),
            ), patch.object(requests.Session, "get", new=_fake_get), patch.object(
                requests.Session, "head", new=_fake_head
            ):
                res = linkgrabber_service._stage_links_sync(
                    user=admin,
                    new_urls=["https://index.example/bundle/1"],
                    skipped_duplicates=0,
                    package_name="",
                    link_password="",
                    extra_ctx={"deep_scan": True},
                    probe_online=True,
                )
        finally:
            app.config["TESTING"] = orig_testing

        assert res["ok"] is True
        assert res["added_count"] == 2
        names = sorted(i["filename"] for i in res["added"])
        assert names == ["part_a.zip", "part_b.zip"]
        assert LinkGrabberItem.query.filter_by(user_id=admin.id).count() == 2


def test_linkgrabber_classifies_hoster_links_before_direct_ext_and_marks_xfs_captcha(app):
    """
    Regression test for hoster misclassification & XFS CAPTCHA status:
    1. Commercial hoster links ending in .mkv/.rar/.zip (e.g. nitroflare.com/.../Show.mkv)
       or wrapped in 'Download' button anchors (e.g. rapidgator.net/.../Show.mkv.html)
       must match their dedicated hoster plugin (one_click_hosters), NOT direct_http.
    2. XFileSharingPro hosters (e.g. clicknupload.click) displaying a CAPTCHA challenge
       must report availability='captcha_required' instead of 'online'.
    3. Genuine direct CDN links (e.g. cdn.example.org/files/archive.zip) still classify
       as direct_http.
    """
    from app.services.linkgrabber_service import linkgrabber_service

    release_html = (
        '<html><head><title>Show S01E01 Release</title></head><body>'
        '<a href="https://nitroflare.com/view/ABC123/Show.S01E01.1080p.mkv">NF</a>'
        '<a class="btn-dl" href="https://rapidgator.net/file/123/Show.mkv.html">Download</a>'
        '<a class="download-btn" href="https://clicknupload.click/j2n9sepcnush">Free Download</a>'
        '<a href="https://cdn.example.org/files/archive.zip">Direct Archive</a>'
        '</body></html>'
    )
    captcha_html = (
        '<html><head><title>Download Show.mkv</title></head><body>'
        '<input type="hidden" name="fname" value="Show.S01E01.1080p.mkv">'
        '<div class="g-recaptcha" data-sitekey="6LeTestKey"></div>'
        '</body></html>'
    )

    def _fake_get(self_sess, url, **kwargs):
        if "index.example" in url:
            body = release_html
        else:
            body = captcha_html
        return _FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            chunks=[body.encode("utf-8")],
            url=url,
        )

    def _fake_head(self_sess, url, **kwargs):
        return _FakeResponse(status_code=200, headers={"Content-Type": "text/html; charset=utf-8"}, url=url)

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        fake_root_sess = requests.Session()
        orig_testing = app.config.get("TESTING", False)
        app.config["TESTING"] = False
        try:
            with patch.object(
                tor_service,
                "build_http_session",
                return_value=(
                    fake_root_sess,
                    {"via_tor": False, "proxy_url": None, "transport_label": "Test"},
                ),
            ), patch.object(requests.Session, "get", new=_fake_get), patch.object(
                requests.Session, "head", new=_fake_head
            ):
                res = linkgrabber_service._stage_links_sync(
                    user=admin,
                    new_urls=["https://index.example/release/show-s01e01"],
                    skipped_duplicates=0,
                    package_name="",
                    link_password="",
                    extra_ctx={"deep_scan": True},
                    probe_online=True,
                )
        finally:
            app.config["TESTING"] = orig_testing

        assert res["ok"] is True
        by_host = {item["hoster_domain"]: item for item in res["added"]}
        assert set(by_host.keys()) == {"nitroflare.com", "rapidgator.net", "clicknupload.click", "cdn.example.org"}

        assert by_host["nitroflare.com"]["plugin_id"] == "one_click_hosters"
        assert by_host["nitroflare.com"]["availability"] == "captcha_required"

        assert by_host["rapidgator.net"]["plugin_id"] == "one_click_hosters"
        assert by_host["rapidgator.net"]["availability"] == "captcha_required"

        assert by_host["clicknupload.click"]["plugin_id"] == "xfilesharing_family"
        assert by_host["clicknupload.click"]["availability"] == "captcha_required"

        assert by_host["cdn.example.org"]["plugin_id"] == "direct_http"
        assert by_host["cdn.example.org"]["availability"] == "online"


def test_scraper_crawls_suburls_open_dir_subfolders_iframes_and_html_ext_pages(app):
    """
    Regression test for crawling pages with sub-URLs:
    1. Open-directory indexes crawl child subfolders (e.g. 'sub/') even when root already has
       files, while skipping '../' parent links and '?C=N;O=D' sort links.
    2. Index pages with zero root direct links follow same-site '/go/...' mirror subpages
       (even without 'download' text/class), iframes, and HTML landing pages whose URL
       ends with '.zip', while skipping <nav>/login/about boilerplate.
    3. A HEAD returning text/html followed by a 403 on GET Range:0-0 still classifies the
       candidate as HTML (not a bogus direct binary file).
    """
    from app.plugins.generic_page_scraper import GenericPageScraperPlugin, _probe_direct_candidate

    requested_urls: list[str] = []

    open_dir_html = (
        '<html><head><title>Index of /files/</title></head><body>'
        '<a href="../">Parent Directory</a>'
        '<a href="?C=N;O=D">Name</a>'
        '<a href="root.zip">root.zip</a>'
        '<a href="sub/">sub/</a>'
        '</body></html>'
    )
    sub_dir_html = (
        '<html><head><title>Index of /files/sub/</title></head><body>'
        '<a href="../">Parent Directory</a>'
        '<a href="inner.tar.gz">inner.tar.gz</a>'
        '</body></html>'
    )
    index_html = (
        '<html><head><title>Release Hub</title></head><body>'
        '<nav><a href="/about">About</a><a href="/login">Login</a></nav>'
        '<div class="entry-content">'
        '<a href="/go/mirror1">Server 1</a>'
        '<a href="/dl/landing.zip">Mirror Page</a>'
        '<iframe src="/embed/links"></iframe>'
        '</div>'
        '</body></html>'
    )
    mirror_html = (
        '<html><body><a href="https://nitroflare.com/view/XYZ99/Ep01.mkv">NF</a></body></html>'
    )
    landing_html = (
        '<html><body><a href="https://cdn.example.org/real/real_payload.7z">File</a></body></html>'
    )
    iframe_html = (
        '<html><body><a href="https://clicknupload.click/abc12345">CU</a></body></html>'
    )
    captcha_html = (
        '<html><body><input type="hidden" name="fname" value="Ep01.mkv">'
        '<div class="g-recaptcha" data-sitekey="6LeTestKey"></div></body></html>'
    )

    def _handler(method, url, headers):
        requested_urls.append(f"{method} {url}")
        if url.endswith("/files/sub/"):
            return _FakeResponse(200, {"Content-Type": "text/html"}, [sub_dir_html.encode()], url=url)
        if url.endswith("/go/mirror1"):
            return _FakeResponse(200, {"Content-Type": "text/html"}, [mirror_html.encode()], url=url)
        if url.endswith("/dl/landing.zip"):
            return _FakeResponse(200, {"Content-Type": "text/html"}, [landing_html.encode()], url=url)
        if url.endswith("/embed/links"):
            return _FakeResponse(200, {"Content-Type": "text/html"}, [iframe_html.encode()], url=url)
        if "nitroflare.com" in url or "clicknupload.click" in url:
            return _FakeResponse(200, {"Content-Type": "text/html"}, [captcha_html.encode()], url=url)
        if url.endswith("/head-html-range-403"):
            if method == "HEAD":
                return _FakeResponse(200, {"Content-Type": "text/html", "Content-Length": "4096"}, url=url)
            return _FakeResponse(403, {"Content-Type": "text/html"}, url=url)
        return _FakeResponse(404, {"Content-Type": "text/plain"}, url=url)

    sess = _FakeSession(_handler)
    scraper = GenericPageScraperPlugin()

    with app.app_context():
        # 1. Open-directory subfolder crawling
        dir_found = scraper.extract_from_html(
            open_dir_html, "https://mirror.example.org/files/", session=sess, context={"user_id": 1}
        )
        dir_names = {f.filename for f in dir_found}
        assert {"root.zip", "inner.tar.gz"}.issubset(dir_names)
        assert not any("?C=N" in u for u in requested_urls)
        assert not any(u.endswith("https://mirror.example.org/") for u in requested_urls)

        # 2. Index page with same-site /go/, HTML .zip landing page, and iframe sub-URLs
        requested_urls.clear()
        idx_found = scraper.extract_from_html(
            index_html, "https://hub.example.org/release/1", session=sess, context={"user_id": 1}
        )
        by_plugin = {(f.plugin_id, f.filename) for f in idx_found}
        assert any(p == "one_click_hosters" for p, _ in by_plugin)
        assert any(p == "xfilesharing_family" for p, _ in by_plugin)
        assert ("direct_http", "real_payload.7z") in by_plugin
        assert not any("/about" in u or "/login" in u for u in requested_urls)

        # 3. HEAD text/html + GET Range 403 must still report is_html=True
        _, _, _, is_html = _probe_direct_candidate(
            "https://hub.example.org/head-html-range-403",
            sess,
            "https://hub.example.org/",
            "landing",
        )
        assert is_html is True


def test_rmz_sse_links_rapidrar_xfs_and_non_download_filtering(app):
    """
    Regression test modeled on real rmz.cr release pages:
    1. Extracts all <!--sse-->...<!--/sse--> hoster links (RapidRAR mirror domains,
       NitroFlare .mkv, ClicknUpload) with their exact hoster plugins.
    2. Filters out hoster billing/affiliate/help URLs (nitroflare.com/payment?webmaster=...,
       rapidrar.cr/?op=payments, rapidrar.cr/guide.html) while preserving real downloads
       like guide.pdf.
    3. Verifies preloaded plugin_manager.build_url_matcher() avoids SQLite query storms
       even with hundreds of same-site navigation links.
    """
    from app.plugins.generic_page_scraper import GenericPageScraperPlugin

    nav_links = "".join(
        f'<a href="/release/other-show-ep-{i}">Other Show {i}</a>' for i in range(250)
    )
    rmz_html = (
        '<html><head><title>RapidMoviez - [RR/NF/CU] Yellowstone S05E14</title></head><body>'
        f'<div class="sidebar">{nav_links}</div>'
        '<ul>'
        '<li><a href="https://rapidrar.cr/?op=payments">RapidRAR Premium</a></li>'
        '<li><a href="https://www.nitroflare.com/payment?webmaster=188221">Buy NitroFlare</a></li>'
        '<li><a href="https://rapidrar.cr/guide.html">Guide</a></li>'
        '</ul>'
        '<pre class="links"><!--sse-->https://rapidrar.cr/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://rapidrar.com/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://rapidrar.work/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://rapidrar.quest/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://rapidrar.site/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://nitroflare.com/view/913F8994252D42B/yellowstone.s05e14.480p.web.dl.x264.rmteam.mkv<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://clicknupload.click/whv51kbx9dgi\nhttps://clickndownload.link/ab12cd34ef56<br>https://clicknupload.download/zz99yy88xx77\nhttps://clickndownload.gg/aa11bb22cc33<!--/sse--></pre>'
        '<a href="https://cdn.example.org/docs/guide.pdf">User Guide PDF</a>'
        '</body></html>'
    )

    with app.app_context():
        found = GenericPageScraperPlugin().extract_from_html(
            rmz_html,
            "https://rmz.cr/release/yellowstone-2018-s05e14-life-is-a-promise-480p-web-dl-x264-rmteam",
            session=None,
            context={"user_id": 1},
        )
    by_url = {f.url: f.plugin_id for f in found}
    assert len(by_url) == 11
    for dom in ("rapidrar.cr", "rapidrar.com", "rapidrar.work", "rapidrar.quest", "rapidrar.site"):
        assert by_url[f"https://{dom}/rdqmcm95pl3c"] == "xfilesharing_family"
    assert by_url["https://nitroflare.com/view/913F8994252D42B/yellowstone.s05e14.480p.web.dl.x264.rmteam.mkv"] == "one_click_hosters"
    assert by_url["https://clicknupload.click/whv51kbx9dgi"] == "xfilesharing_family"
    assert by_url["https://clickndownload.link/ab12cd34ef56"] == "xfilesharing_family"
    assert by_url["https://clicknupload.download/zz99yy88xx77"] == "xfilesharing_family"
    assert by_url["https://clickndownload.gg/aa11bb22cc33"] == "xfilesharing_family"
    assert by_url["https://cdn.example.org/docs/guide.pdf"] == "direct_http"
    assert not any("payment" in u or "guide.html" in u for u in by_url)


def test_cloudflare_403_crawl_block_extension_handoff_and_reprobe_expansion(app, admin_client):
    """
    Verifies the end-to-end human-in-the-loop LinkGrabber webpage verification flow:
    1. GenericPageScraperPlugin.probe() inspects HTTP 403/503 Cloudflare challenge HTML
       BEFORE raise_for_status(), surfacing availability='captcha_required' with
       plugin_id='generic_page_scraper' and plugin_name='Protected Webpage'.
    2. GET /api/linkgrabber/<id>/challenge issues a signed mode='linkgrabber_crawl' payload.
    3. POST /api/linkgrabber/<id>/extension-complete rejects tampered tokens (403) and
       still-challenged HTML (400), and on verified page HTML deletes the placeholder and
       replaces it with all extracted release links (RapidRAR, NitroFlare, ClicknUpload).
    4. reprobe_user_items() on a crawl-blocked placeholder re-crawls with deep_scan=True
       and expands all discovered links into LinkGrabber when Tor exit passes.
    """
    from app.plugins.generic_page_scraper import GenericPageScraperPlugin
    from app.services.linkgrabber_service import linkgrabber_service

    cf_403_html = (
        "<html><head><title>Just a moment...</title></head><body>"
        '<div id="challenge-running">Checking your browser</div>'
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
        "</body></html>"
    )
    unlocked_rmz_html = (
        "<html><head><title>RapidMoviez - [RR/NF/CU] Yellowstone S05E14</title></head><body>"
        '<pre class="links"><!--sse-->https://rapidrar.cr/rdqmcm95pl3c<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://nitroflare.com/view/913F8994252D42B/yellowstone.s05e14.mkv<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://clicknupload.click/whv51kbx9dgi<!--/sse--></pre>'
        "</body></html>"
    )
    hoster_captcha_html = (
        '<html><body><input type="hidden" name="fname" value="yellowstone.s05e14.mkv">'
        '<div class="g-recaptcha" data-sitekey="6LeTestKey"></div></body></html>'
    )

    cf_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            403, {"Content-Type": "text/html; charset=utf-8"}, [cf_403_html.encode()], url=url
        )
    )

    with app.app_context():
        probed = GenericPageScraperPlugin().probe(
            "https://rmz.cr/release/yellowstone-2018-s05e14",
            cf_sess,
            {"user_id": 1, "deep_scan": True},
        )
        assert len(probed) == 1
        assert probed[0].availability == "captcha_required"
        assert probed[0].plugin_id == "generic_page_scraper"
        assert probed[0].plugin_name == "Protected Webpage"

        admin = User.query.filter_by(username="admin").first()
        placeholder = LinkGrabberItem(
            user_id=admin.id,
            package_name="yellowstone 2018 s05e14",
            target_subfolder="yellowstone_2018_s05e14",
            url="https://rmz.cr/release/yellowstone-2018-s05e14",
            hoster_domain="rmz.cr",
            filename="yellowstone-2018-s05e14",
            availability="captcha_required",
            plugin_id="generic_page_scraper",
            plugin_name="Protected Webpage",
            status_note="🛡️ Remote hoster requested Cloudflare Security Check human verification.",
        )
        db.session.add(placeholder)
        db.session.commit()
        lg_id = placeholder.id

    ch_resp = admin_client.get(f"/api/linkgrabber/{lg_id}/challenge")
    assert ch_resp.status_code == 200
    ch = ch_resp.get_json()["challenge"]
    assert ch["mode"] == "linkgrabber_crawl"
    assert ch["extension_token"]
    assert f"/api/linkgrabber/{lg_id}/extension-complete" in ch["callback_url"]

    # Tampered token rejected
    bad_resp = admin_client.post(
        f"/api/linkgrabber/{lg_id}/extension-complete",
        json={"token": "tampered", "page_html": unlocked_rmz_html},
    )
    assert bad_resp.status_code == 403

    unlocked_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            [(unlocked_rmz_html if "rmz.cr" in url else hoster_captcha_html).encode()],
            url=url,
        )
    )

    with patch.object(
        tor_service,
        "build_http_session",
        return_value=(unlocked_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
    ):
        # Still-blocked HTML rejected cleanly without deleting placeholder
        still_cf = admin_client.post(
            f"/api/linkgrabber/{lg_id}/extension-complete",
            json={"token": ch["extension_token"], "page_html": cf_403_html, "page_url": "https://rmz.cr/release/yellowstone-2018-s05e14"},
        )
        assert still_cf.status_code == 400

        # Verified page HTML replaces placeholder with all 3 hoster links
        ok_resp = admin_client.post(
            f"/api/linkgrabber/{lg_id}/extension-complete",
            json={
                "token": ch["extension_token"],
                "page_html": unlocked_rmz_html,
                "page_url": "https://rmz.cr/release/yellowstone-2018-s05e14",
                "cookies": "cf_clearance=demo_cookie_123",
            },
        )
        assert ok_resp.status_code == 200
        ok_data = ok_resp.get_json()
        assert ok_data["ok"] is True
        assert ok_data["added_count"] == 3

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        rows = LinkGrabberItem.query.filter_by(user_id=admin.id).all()
        assert len(rows) == 3
        assert not any(r.url == "https://rmz.cr/release/yellowstone-2018-s05e14" for r in rows)
        assert {r.hoster_domain for r in rows} == {"rapidrar.cr", "nitroflare.com", "clicknupload.click"}

        # Also verify reprobe_user_items() expands a crawl-blocked placeholder cleanly
        LinkGrabberItem.query.filter_by(user_id=admin.id).delete()
        ph2 = LinkGrabberItem(
            user_id=admin.id,
            package_name="yellowstone",
            target_subfolder="yellowstone",
            url="https://rmz.cr/release/yellowstone-2018-s05e14",
            hoster_domain="rmz.cr",
            filename="yellowstone-2018-s05e14",
            availability="captcha_required",
            plugin_id="generic_page_scraper",
            plugin_name="Protected Webpage",
            status_note="🛡️ Cloudflare Security Check",
        )
        db.session.add(ph2)
        db.session.commit()
        ph2_id = ph2.id

        with patch.object(
            tor_service,
            "build_http_session",
            return_value=(unlocked_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
        ):
            r_res = linkgrabber_service.reprobe_user_items(admin, item_ids=[ph2_id])
        assert r_res["ok"] is True
        assert r_res["updated_count"] == 3
        reprobed_rows = LinkGrabberItem.query.filter_by(user_id=admin.id).all()
        assert len(reprobed_rows) == 3
        assert not any(r.url == "https://rmz.cr/release/yellowstone-2018-s05e14" for r in reprobed_rows)
        assert {r.hoster_domain for r in reprobed_rows} == {
            "rapidrar.cr",
            "nitroflare.com",
            "clicknupload.click",
        }


def test_recrawl_already_staged_links_cf_block_and_tor_timeout_messages(app):
    """
    Ensures LinkGrabber never misreports 'Nothing downloadable found' when:
    1. All links extracted from a re-pasted release page are already staged in LinkGrabber.
    2. Cloudflare returns HTTP 403 'Attention Required / You have been blocked' (Server: cloudflare).
    3. Fetching the webpage over Tor hits a ReadTimeout / HTTP 522 origin error.
    """
    from app.services.linkgrabber_service import linkgrabber_service

    release_html = (
        '<html><head><title>Release</title></head><body>'
        '<pre class="links"><!--sse-->https://rapidrar.cr/abc123def456<!--/sse--></pre>'
        '<pre class="links"><!--sse-->https://clickndownload.link/xyz987uvw654<!--/sse--></pre>'
        '</body></html>'
    )
    cf_block_html = (
        "<html><head><title>Attention Required! | Cloudflare</title></head>"
        "<body><h1>Sorry, you have been blocked</h1><p>Cloudflare Ray ID: 12345</p></body></html>"
    )
    hoster_html = '<html><body><input type="hidden" name="fname" value="show.mkv"></body></html>'

    ok_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            [(release_html if "rmz.cr" in url else hoster_html).encode()],
            url=url,
        )
    )
    cf_block_sess = _FakeSession(
        lambda method, url, headers: _FakeResponse(
            403,
            {"Content-Type": "text/html; charset=utf-8", "Server": "cloudflare"},
            [cf_block_html.encode()],
            url=url,
        )
    )

    def _timeout_handler(method, url, headers):
        raise requests.exceptions.ReadTimeout("Tor circuit timed out")

    timeout_sess = _FakeSession(_timeout_handler)

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()

        # 1. Stage once, then re-paste the same release page URL -> must report already staged, NOT nothing found
        with patch.object(
            tor_service,
            "build_http_session",
            return_value=(ok_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
        ):
            r1 = linkgrabber_service.stage_links(
                user=admin, raw_text="https://rmz.cr/release/test-1", deep_scan=True, probe_online=True
            )
            assert r1["added_count"] == 2

            r2 = linkgrabber_service.stage_links(
                user=admin, raw_text="https://rmz.cr/release/test-1", deep_scan=True, probe_online=True
            )
            assert r2["added_count"] == 0
            assert r2["nothing_found"] is False
            assert r2["skipped_duplicates"] == 2
            assert "already staged" in r2["message"].lower()

        # 2. Cloudflare 403 block page -> surfaces Protected Webpage captcha_required
        with patch.object(
            tor_service,
            "build_http_session",
            return_value=(cf_block_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
        ):
            r3 = linkgrabber_service.stage_links(
                user=admin, raw_text="https://rmz.cr/release/cf-blocked", deep_scan=True, probe_online=True
            )
            assert r3["added_count"] == 1
            assert r3["added"][0]["availability"] == "captcha_required"
            assert r3["added"][0]["plugin_id"] == "generic_page_scraper"

        # 3. Tor ReadTimeout -> reports real ReadTimeout cause instead of 'Nothing downloadable found'
        with patch.object(
            tor_service,
            "build_http_session",
            return_value=(timeout_sess, {"via_tor": True, "transport_label": "Traffic is routed through Tor"}),
        ):
            r4 = linkgrabber_service.stage_links(
                user=admin, raw_text="https://rmz.cr/release/slow-tor", deep_scan=True, probe_online=True
            )
            assert r4["added_count"] == 0
            assert "readtimeout" in r4["message"].lower()
            assert "nothing downloadable" not in r4["message"].lower()


def test_restart_package_and_item_resets_progress_and_deletes_part_file(app, admin_client, tmp_path):
    """Verifies action='restart' clears .part files, progress, cached resolved_url, and errors."""
    part_pkg = tmp_path / "pkg_reset.part"
    part_pkg.write_bytes(b"partial-bytes-pkg")
    part_item = tmp_path / "item_reset.part"
    part_item.write_bytes(b"partial-bytes-item")

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(
            user_id=admin.id,
            name="ResetPkg",
            target_subfolder="ResetPkg",
            status="error",
            error_message="boom",
        )
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=admin.id,
            url="https://example.org/file1.zip",
            resolved_url="https://cdn.example.org/stale-token/file1.zip",
            filename="file1.zip",
            plugin_id="direct_http",
            status="paused",
            total_bytes=1024,
            downloaded_bytes=512,
            temp_path=str(part_pkg),
            retries=3,
            error_message="timeout",
            extra_headers_json='{"Cookie":"stale=1"}',
        )
        db.session.add(item)
        db.session.commit()
        pkg_id = pkg.id
        item_id = item.id

    with patch.object(download_engine, "wake", return_value=None):
        resp = admin_client.post(f"/api/downloads/package/{pkg_id}/action", json={"action": "restart"})
    assert resp.status_code == 200
    assert not part_pkg.exists()
    with app.app_context():
        r_pkg = db.session.get(DownloadPackage, pkg_id)
        r_item = db.session.get(DownloadItem, item_id)
        assert r_pkg.status == "queued"
        assert r_pkg.error_message == ""
        assert r_item.status == "queued"
        assert r_item.downloaded_bytes == 0
        assert r_item.resolved_url == ""
        assert r_item.temp_path == ""
        assert r_item.retries == 0
        assert r_item.error_message == ""
        assert r_item.extra_headers_json == "{}"

        # Now test item-level restart
        r_item.downloaded_bytes = 256
        r_item.resolved_url = "https://cdn.example.org/stale-2/file1.zip"
        r_item.temp_path = str(part_item)
        r_item.status = "error"
        r_item.error_message = "http 500"
        db.session.commit()

    with patch.object(download_engine, "wake", return_value=None):
        resp2 = admin_client.post(f"/api/downloads/item/{item_id}/action", json={"action": "restart"})
    assert resp2.status_code == 200
    assert not part_item.exists()
    with app.app_context():
        r_item2 = db.session.get(DownloadItem, item_id)
        assert r_item2.status == "queued"
        assert r_item2.downloaded_bytes == 0
        assert r_item2.resolved_url == ""
        assert r_item2.error_message == ""

















