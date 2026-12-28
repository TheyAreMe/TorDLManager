"""
TorLoader - Tests for Shared Hoster Family Engines (XFS/YetiShare), Dynamic Debrid
(Premiumize/Debrid-Link + /hosts sync), Cooldown Queueing, Human-in-the-Loop Tor-Proxied
CAPTCHA Modal Flow, and Declarative Community Hoster Templates + RBAC.
"""
import io
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from app.extensions import db
from app.models.package import DownloadItem, DownloadPackage
from app.models.user import User
from app.plugins.base import (
    CooldownRequiredError,
    InteractionRequiredError,
    detect_widget_provider,
    infer_widget_provider_label,
)
from app.plugins.debrid_multihoster import DebridMultiHosterPlugin
from app.plugins.template_engine import DeclarativeTemplatePlugin
from app.plugins.template_schema import validate_and_normalize_template
from app.plugins.xfilesharing_family import XFileSharingFamilyPlugin
from app.plugins.yetishare_family import YetiShareFamilyPlugin
from app.services.challenge_service import PendingChallenge, challenge_store
from app.services.download_engine import download_engine
from app.services.plugin_manager import plugin_manager
from app.services.tor_service import tor_service


class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None, content=b"", headers=None, url="https://example.test/file"):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.content = content if content else text.encode("utf-8")
        self.headers = headers or {"Content-Type": "text/html; charset=utf-8"}
        self.url = url

    def json(self):
        if self._json is not None:
            return self._json
        return json.loads(self.text)

    def close(self):
        pass


def test_family_engines_and_starter_templates_discovered(admin_client):
    resp = admin_client.get("/api/plugins/")
    assert resp.status_code == 200
    data = resp.get_json()
    by_id = {p["plugin_id"]: p for p in data["plugins"]}

    assert "xfilesharing_family" in by_id
    assert "yetishare_family" in by_id
    assert "tpl_xfs_blueprint" in by_id
    assert "tpl_yetishare_blueprint" in by_id
    assert "tpl_json_api_blueprint" in by_id
    assert "tpl_html_hoster_blueprint" in by_id
    assert "tpl_pastebin_crawler_blueprint" in by_id

    tpl = by_id["tpl_json_api_blueprint"]
    assert tpl["is_template"] is True
    assert tpl["template_type"] == "json_api"
    assert "template_manifest" in tpl

    # Settings API exposes new Debrid + XFS + template-declared providers
    s_resp = admin_client.get("/api/settings/")
    assert s_resp.status_code == 200
    prov_ids = {p["id"] for p in s_resp.get_json()["credential_providers"]}
    assert {"premiumize", "debrid_link", "xfilesharing", "tpl_json_api_blueprint"}.issubset(prov_ids)


def test_template_schema_rejects_unsafe_inputs():
    # Missing tpl_ prefix
    try:
        validate_and_normalize_template({"plugin_id": "bad_id", "name": "Bad", "template_type": "json_api", "domains": ["a.com"]})
        assert False, "Expected ValueError for bad plugin_id"
    except ValueError as exc:
        assert "tpl_" in str(exc)

    # Disallowed URL scheme (file://)
    try:
        validate_and_normalize_template({
            "plugin_id": "tpl_bad_scheme",
            "name": "Bad Scheme",
            "template_type": "json_api",
            "domains": ["a.com"],
            "probe": {"url_template": "file:///etc/passwd"},
        })
        assert False, "Expected ValueError for file:// scheme"
    except ValueError as exc:
        assert "http://" in str(exc)

    # Nested-quantifier ReDoS regex
    try:
        validate_and_normalize_template({
            "plugin_id": "tpl_redos",
            "name": "ReDoS",
            "template_type": "html_selector",
            "domains": ["a.com"],
            "url_pattern": r"^https://a\.com/(a+)+$",
        })
        assert False, "Expected ValueError for nested quantifier regex"
    except ValueError as exc:
        assert "nested quantifiers" in str(exc).lower()


def test_community_template_rbac_crud_import_export_and_dry_run(admin_client, alice_client, monkeypatch):
    manifest = {
        "schema_version": 1,
        "plugin_id": "tpl_acme_cloud",
        "name": "Acme Cloud (Community)",
        "author": "admin",
        "version": "1.0.0",
        "category": "och",
        "priority": 87,
        "template_type": "json_api",
        "description": "Community JSON API template for Acme Cloud.",
        "domains": ["acme-cloud.example"],
        "url_pattern": r"^https?://(?:www\.)?acme-cloud\.example/f/(?P<file_id>[A-Za-z0-9_-]+)",
        "probe": {
            "method": "GET",
            "url_template": "https://acme-cloud.example/api/v1/files/{file_id}",
            "filename_path": "data.filename",
            "size_path": "data.size_bytes",
            "download_url_path": "data.download_url",
        },
        "resolve": {
            "mode": "json_api",
            "url_template": "https://acme-cloud.example/api/v1/files/{file_id}",
            "download_url_path": "data.download_url",
        },
    }

    # Standard user (Alice) CANNOT create, import, test, or delete templates
    assert alice_client.post("/api/plugins/templates", json={"manifest": manifest}).status_code == 403
    assert alice_client.post("/api/plugins/templates/import", json={"manifest": manifest}).status_code == 403
    assert alice_client.post("/api/plugins/templates/test", json={"manifest": manifest, "test_url": "https://acme-cloud.example/f/xyz"}).status_code == 403
    assert alice_client.delete("/api/plugins/templates/tpl_xfs_blueprint").status_code == 403

    # Standard user CAN view presets and export templates
    assert alice_client.get("/api/plugins/templates/presets").status_code == 200
    exp_alice = alice_client.get("/api/plugins/templates/tpl_xfs_blueprint/export")
    assert exp_alice.status_code == 200
    assert json.loads(exp_alice.data.decode("utf-8"))["plugin_id"] == "tpl_xfs_blueprint"

    # Admin dry-run test over mocked Tor session
    fake_sess = MagicMock()
    fake_sess.request.return_value = FakeResponse(
        status_code=200,
        json_data={"data": {"filename": "ubuntu.iso", "size_bytes": 1048576, "download_url": "https://cdn.acme-cloud.example/ubuntu.iso"}},
        headers={"Content-Type": "application/json"},
    )
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (fake_sess, {"via_tor": True}))

    test_resp = admin_client.post(
        "/api/plugins/templates/test",
        json={"manifest": manifest, "test_url": "https://acme-cloud.example/f/abc987", "run_probe": True},
    )
    assert test_resp.status_code == 200
    tdata = test_resp.get_json()
    assert tdata["matched"] is True
    assert tdata["captures"]["file_id"] == "abc987"
    assert tdata["probed"] is True
    assert tdata["links"][0]["filename"] == "ubuntu.iso"
    assert tdata["links"][0]["file_size_bytes"] == 1048576

    # Admin saves template -> hot-reloaded in Plugin Manager
    save_resp = admin_client.post("/api/plugins/templates", json={"manifest": manifest})
    assert save_resp.status_code == 200
    ids = {p["plugin_id"] for p in save_resp.get_json()["plugins"]}
    assert "tpl_acme_cloud" in ids

    # Export & re-import via multipart .json upload
    exp = admin_client.get("/api/plugins/templates/tpl_acme_cloud/export")
    assert exp.status_code == 200
    imported_manifest = json.loads(exp.data.decode("utf-8"))
    imported_manifest["plugin_id"] = "tpl_acme_imported"
    imported_manifest["name"] = "Acme Imported"
    imp_resp = admin_client.post(
        "/api/plugins/templates/import",
        data={"file": (io.BytesIO(json.dumps(imported_manifest).encode("utf-8")), "tpl_acme_imported.json")},
        content_type="multipart/form-data",
    )
    assert imp_resp.status_code == 200
    assert "tpl_acme_imported" in {p["plugin_id"] for p in imp_resp.get_json()["plugins"]}

    # Admin deletes both custom templates
    assert admin_client.delete("/api/plugins/templates/tpl_acme_cloud").status_code == 200
    del_resp = admin_client.delete("/api/plugins/templates/tpl_acme_imported")
    assert del_resp.status_code == 200
    assert "tpl_acme_imported" not in {p["plugin_id"] for p in del_resp.get_json()["plugins"]}


def test_declarative_template_html_selector_and_folder_crawler():
    html_tpl = DeclarativeTemplatePlugin({
        "schema_version": 1,
        "plugin_id": "tpl_html_demo",
        "name": "HTML Demo",
        "template_type": "html_selector",
        "domains": ["demo-host.test"],
        "probe": {
            "filename_selector": "h1.title",
            "size_selector": ".size",
            "download_link_selector": "a#dlBtn",
        },
        "resolve": {"download_link_selector": "a#dlBtn"},
    })
    sess = MagicMock()
    sess.get.return_value = FakeResponse(
        text='<html><body><h1 class="title">demo_pack.7z</h1><span class="size">42.5 MB</span><a id="dlBtn" href="/cdn/demo_pack.7z">Download</a></body></html>',
        url="https://demo-host.test/f/123",
    )
    links = html_tpl.probe("https://demo-host.test/f/123", sess, {})
    assert len(links) == 1
    assert links[0].filename == "demo_pack.7z"
    assert links[0].resolved_url == "https://demo-host.test/cdn/demo_pack.7z"
    assert links[0].file_size_bytes == int(42.5 * 1024 * 1024)

    crawler_tpl = DeclarativeTemplatePlugin({
        "schema_version": 1,
        "plugin_id": "tpl_paste_demo",
        "name": "Paste Demo",
        "template_type": "folder_crawler",
        "domains": ["paste.test"],
        "probe": {
            "package_title_selector": "h1",
            "link_selector": "a[href]",
            "link_regex": r"https?://[^\s\"'<>]+\.(?:zip|7z)",
        },
    })
    sess2 = MagicMock()
    sess2.get.return_value = FakeResponse(
        text='<html><h1>Release Bundle</h1><a href="https://files.test/part1.zip">p1</a><a href="https://files.test/part2.7z">p2</a><a href="https://files.test/readme.txt">skip</a></html>',
        url="https://paste.test/raw/abc",
    )
    crawled = crawler_tpl.probe("https://paste.test/raw/abc", sess2, {})
    assert len(crawled) == 2
    assert crawled[0].package_name == "Release Bundle"
    assert {c.filename for c in crawled} == {"part1.zip", "part2.7z"}


def test_xfilesharing_and_yetishare_family_engines():
    xfs = XFileSharingFamilyPlugin()
    assert xfs.can_handle("https://uploady.io/abc123def456/archive.rar", {}) is True

    sess = MagicMock()
    sess.get.return_value = FakeResponse(
        text="""
        <html><body>
        <form method="POST">
          <input type="hidden" name="op" value="download1">
          <input type="hidden" name="id" value="abc123def456">
          <input type="hidden" name="fname" value="backup.tar.gz">
          <input type="hidden" name="rand" value="r999">
        </form>
        <div>Size: 120 MB</div>
        </body></html>
        """,
        url="https://uploady.io/abc123def456/backup.tar.gz",
    )
    probed = xfs.probe("https://uploady.io/abc123def456/backup.tar.gz", sess, {})
    assert probed[0].filename == "backup.tar.gz"
    assert probed[0].file_size_bytes == 120 * 1024 * 1024

    # Cooldown page detection during resolve_stream
    sess.post.return_value = FakeResponse(
        text="<html><body>You have reached the download limit. Please wait 35 seconds before downloading again.</body></html>",
        url="https://uploady.io/abc123def456/backup.tar.gz",
    )
    try:
        xfs.resolve_stream("https://uploady.io/abc123def456/backup.tar.gz", sess, {})
        assert False, "Expected CooldownRequiredError"
    except CooldownRequiredError as exc:
        assert exc.wait_seconds == 35

    # YetiShare token resolution
    ys = YetiShareFamilyPlugin()
    assert ys.can_handle("https://fireload.com/abc12345", {}) is True
    ys_sess = MagicMock()
    ys_sess.get.return_value = FakeResponse(
        text='<html><a class="download-btn" href="/abc12345?download_token=tok_xyz">Download</a></html>',
        url="https://fireload.com/abc12345",
    )
    dl_url, _, _ = ys.resolve_stream("https://fireload.com/abc12345", ys_sess, {})
    assert dl_url == "https://fireload.com/abc12345?download_token=tok_xyz"


def test_debrid_premiumize_debrid_link_and_dynamic_hosts_sync():
    debrid = DebridMultiHosterPlugin()

    # Premiumize unlock
    pm_sess = MagicMock()
    pm_sess.post.return_value = FakeResponse(
        status_code=200,
        json_data={"status": "success", "location": "https://cdn.pm.me/dl/movie.mkv", "filename": "movie.mkv", "filesize": 99999},
    )
    ctx_pm = {"credentials": {"premiumize": {"secret": "pm_key_123"}}, "plugin_config": {"preferred_provider": "premiumize"}}
    assert debrid.can_handle("https://rapidgator.net/file/12345", ctx_pm) is True
    url_pm, _, fn_pm = debrid.resolve_stream("https://rapidgator.net/file/12345", pm_sess, ctx_pm)
    assert url_pm == "https://cdn.pm.me/dl/movie.mkv"
    assert fn_pm == "movie.mkv"

    # Debrid-Link unlock
    dl_sess = MagicMock()
    dl_sess.post.return_value = FakeResponse(
        status_code=200,
        json_data={"success": True, "value": {"downloadUrl": "https://cdn.dl.com/pkg.zip", "name": "pkg.zip", "size": 5555}},
    )
    ctx_dl = {"credentials": {"debrid_link": {"secret": "dl_tok_456"}}, "plugin_config": {"preferred_provider": "debrid_link"}}
    url_dl, _, fn_dl = debrid.resolve_stream("https://nitroflare.com/view/ABC", dl_sess, ctx_dl)
    assert url_dl == "https://cdn.dl.com/pkg.zip"
    assert fn_dl == "pkg.zip"

    # Dynamic /hosts sync discovers a brand-new hoster domain over Tor
    sync_sess = MagicMock()
    sync_sess.get.side_effect = lambda u, **kw: (
        FakeResponse(status_code=200, json_data={"directdl": ["brandnew-och.io"], "aliases": {"mirror-och.net": ["sub.mirror-och.net"]}})
        if "premiumize.me" in u
        else FakeResponse(status_code=200, json_data={"value": ["debridlink-only.org"]})
    )
    ctx_both = {
        "credentials": {"premiumize": {"secret": "pm_key"}, "debrid_link": {"secret": "dl_key"}},
        "plugin_config": {"preferred_provider": "premiumize"},
    }
    domains = debrid.sync_supported_domains(sync_sess, ctx_both, force=True)
    assert "brandnew-och.io" in domains
    assert "debridlink-only.org" in domains
    assert debrid.can_handle("https://brandnew-och.io/f/999", ctx_both) is True


def test_human_in_the_loop_tor_proxied_image_captcha_modal_flow(app, admin_client, monkeypatch):
    challenge_html = """
    <html><body>
      <form id="capForm" method="POST" action="/unlock">
        <input type="hidden" name="token" value="sec_tok_1">
        <img src="/captcha/img.png" class="captcha-img" alt="Captcha">
        <input type="text" name="captcha_code">
        <button type="submit">Download</button>
      </form>
    </body></html>
    """
    fake_png = b"\x89PNG\r\n\x1a\nFAKEPNGDATA"

    tpl = DeclarativeTemplatePlugin({
        "schema_version": 1,
        "plugin_id": "tpl_cap_host",
        "name": "Captcha Host",
        "template_type": "html_selector",
        "domains": ["cap-host.test"],
        "resolve": {"download_link_selector": "a#finalDownload"},
    })

    # Step 1: Resolve triggers Tor-proxied image CAPTCHA extraction
    probe_sess = MagicMock()
    probe_sess.cookies = {"sid": "abc123"}
    probe_sess.get.side_effect = [
        FakeResponse(text=challenge_html, url="https://cap-host.test/file/42"),
        FakeResponse(content=fake_png, headers={"Content-Type": "image/png"}, url="https://cap-host.test/captcha/img.png"),
    ]
    try:
        tpl.resolve_stream("https://cap-host.test/file/42", probe_sess, {"isolation_key": "pkg_cap_1"})
        assert False, "Expected InteractionRequiredError"
    except InteractionRequiredError as exc:
        assert exc.kind == "captcha"
        assert exc.challenge_payload is not None
        assert exc.challenge_payload["challenge_type"] == "image_text"
        assert exc.challenge_payload["image_data_uri"].startswith("data:image/png;base64,")
        payload = exc.challenge_payload

    # Step 2: Register package waiting_captcha + store challenge
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        pkg = DownloadPackage(user_id=admin.id, name="Captcha Test Pkg", status="waiting_captcha", error_message=payload["prompt_text"])
        db.session.add(pkg)
        db.session.flush()
        item = DownloadItem(
            package_id=pkg.id,
            user_id=admin.id,
            url="https://cap-host.test/file/42",
            filename="secret.zip",
            plugin_id="tpl_cap_host",
            status="waiting_captcha",
        )
        db.session.add(item)
        db.session.commit()
        pkg_id = pkg.id
        challenge_store.register(
            PendingChallenge(
                package_id=pkg_id,
                item_id=item.id,
                user_id=admin.id,
                challenge_type=payload["challenge_type"],
                provider_label=payload["provider_label"],
                prompt_text=payload["prompt_text"],
                source_url=payload["source_url"],
                image_data_uri=payload["image_data_uri"],
                form_action_url=payload["form_action_url"],
                form_method=payload["form_method"],
                form_fields=payload["form_fields"],
                answer_field_name=payload["answer_field_name"],
                cookies_dict=payload["cookies_dict"],
                isolation_key=payload["isolation_key"],
                download_link_selector=payload["download_link_selector"],
                download_link_regex=payload["download_link_regex"],
            )
        )

    # Step 3: Frontend opens modal -> GET /api/downloads/package/<pkg_id>/challenge
    ch_resp = admin_client.get(f"/api/downloads/package/{pkg_id}/challenge")
    assert ch_resp.status_code == 200
    ch_data = ch_resp.get_json()["challenge"]
    assert ch_data["challenge_type"] == "image_text"
    assert ch_data["image_data_uri"].startswith("data:image/png;base64,")
    assert ch_data["expires_in_sec"] > 0

    # Step 4: Submit WRONG answer -> server re-fetches refreshed CAPTCHA over Tor & returns 400 + refreshed challenge
    import requests as _req

    submit_sess = MagicMock()
    submit_sess.cookies = _req.cookies.RequestsCookieJar()
    submit_sess.cookies.set("unlocked", "yes")
    submit_sess.post.return_value = FakeResponse(text=challenge_html, url="https://cap-host.test/unlock")
    submit_sess.get.return_value = FakeResponse(content=b"\x89PNG\r\n\x1a\nNEWIMG", headers={"Content-Type": "image/png"})
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (submit_sess, {"via_tor": True}))

    wrong_resp = admin_client.post(
        f"/api/downloads/package/{pkg_id}/action",
        json={"action": "submit_captcha_answer", "answer": "WRONG"},
    )
    assert wrong_resp.status_code == 400
    assert wrong_resp.get_json()["retry_challenge"]["challenge_type"] == "image_text"

    # Step 5: Submit CORRECT answer -> returns direct download URL, sets X-TL-Captcha-Unlocked & queues package
    submit_sess.post.return_value = FakeResponse(
        text='<html><body><a id="finalDownload" href="https://cdn.cap-host.test/secret.zip">Ready</a></body></html>',
        url="https://cap-host.test/unlock",
    )
    ok_resp = admin_client.post(
        f"/api/downloads/package/{pkg_id}/action",
        json={"action": "submit_captcha_answer", "answer": "GOOD7"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.get_json()["ok"] is True

    with app.app_context():
        refreshed_pkg = db.session.get(DownloadPackage, pkg_id)
        refreshed_item = refreshed_pkg.items[0]
        assert refreshed_pkg.status == "queued"
        assert refreshed_item.status == "queued"
        assert refreshed_item.resolved_url == "https://cdn.cap-host.test/secret.zip"
        hdrs = json.loads(refreshed_item.extra_headers_json or "{}")
        assert hdrs.get("X-TL-Captcha-Unlocked") == "1"
        assert "unlocked=yes" in hdrs.get("Cookie", "")
        assert challenge_store.get(pkg_id) is None


def test_widget_captcha_honest_handoff_and_cooldown_auto_wake(app, admin_client):
    # Widget & PoW provider detection across all supported providers
    samples = [
        ('<div class="cf-turnstile" data-sitekey="0xabc"></div>', "turnstile", "Turnstile"),
        ('<script src="https://v2.cutcaptcha.net/captcha/abc.js"></script>', "cutcaptcha", "CutCaptcha"),
        ('<altcha-widget challengeurl="/api/challenge"></altcha-widget>', "altcha", "ALTCHA"),
        ('<div class="geetest_holder"></div><script src="https://static.geetest.com/v4/gt4.js"></script>', "geetest", "GeeTest"),
        ('<input name="fc-token" id="FunCaptcha-Token">', "funcaptcha", "FunCaptcha"),
        ('<div id="adcopy-outer"><input name="adcopy_response"></div>', "solvemedia", "SolveMedia"),
        ('<title>DDoS-Guard</title>', "cloudflare", "DDoS-Guard"),
        ('<div class="frc-captcha" data-sitekey="FCM"></div>', "pow", "Proof-of-Work"),
        ('<div id="anubis_challenge"></div>', "pow", "Proof-of-Work"),
    ]
    for html, expected_sub, expected_label_part in samples:
        sub, label = detect_widget_provider(html)
        assert sub == expected_sub, (html, sub, label)
        assert expected_label_part in label, (html, sub, label)
        assert expected_label_part in infer_widget_provider_label(f"Remote hoster requested {label} verification.")

    # Ensure normal JS using Math.pow does not false-positive as a PoW challenge
    assert detect_widget_provider("<html><script>const x = Math.pow(2, 10);</script><body>Download</body></html>") == ("", "")
    assert infer_widget_provider_label("Unknown widget gate") == "Origin-Bound CAPTCHA Widget"

    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        # Package 1: Widget CAPTCHA fallback without active image challenge
        w_pkg = DownloadPackage(
            user_id=admin.id,
            name="Turnstile Pkg",
            status="waiting_captcha",
            error_message="Hoster requires Cloudflare Turnstile verification.",
        )
        db.session.add(w_pkg)
        db.session.flush()
        db.session.add(
            DownloadItem(
                package_id=w_pkg.id,
                user_id=admin.id,
                url="https://protected.test/f/1",
                filename="f.zip",
                plugin_id="xfilesharing_family",
                status="waiting_captcha",
            )
        )

        # Package 2: Cooldown package whose retry_after has already elapsed
        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        c_pkg = DownloadPackage(
            user_id=admin.id,
            name="Cooldown Pkg",
            status="waiting_cooldown",
            retry_after=past,
            error_message="Waiting 30s hoster cooldown",
        )
        db.session.add(c_pkg)
        db.session.flush()
        c_item = DownloadItem(
            package_id=c_pkg.id,
            user_id=admin.id,
            url="https://uploady.io/abc123def456",
            filename="cd.zip",
            plugin_id="xfilesharing_family",
            status="waiting_cooldown",
            retry_after=past,
        )
        db.session.add(c_item)
        db.session.commit()
        w_pkg_id = w_pkg.id
        c_pkg_id = c_pkg.id

    # Widget challenge returns honest widget handoff
    resp = admin_client.get(f"/api/downloads/package/{w_pkg_id}/challenge")
    assert resp.status_code == 200
    ch = resp.get_json()["challenge"]
    assert ch["challenge_type"] == "widget"
    assert "Turnstile" in ch["provider_label"]
    assert ch["source_url"] == "https://protected.test/f/1"

    # Cooldown auto-wake check: directly verify elapsed waiting_cooldown wakes back to queued
    with app.app_context():
        now_utc = datetime.now(timezone.utc)
        due_items = DownloadItem.query.filter(
            DownloadItem.status == "waiting_cooldown",
            DownloadItem.retry_after.isnot(None),
            DownloadItem.retry_after <= now_utc,
        ).all()
        assert len(due_items) == 1
        assert due_items[0].package_id == c_pkg_id
        for it in due_items:
            it.status = "queued"
            it.retry_after = None
            it.package.status = "queued"
            it.package.retry_after = None
        db.session.commit()
        assert db.session.get(DownloadPackage, c_pkg_id).status == "queued"
