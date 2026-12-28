"""
TorLoader - Tests for Zero-Leak Tor Browser Tab, SSRF Guard, Kill-Switch,
HTML/CSS Rewriting, Clipboard Metadata Preservation, Binary Download Interception,
and Per-User Session Isolation.
"""
from unittest.mock import MagicMock
import requests

from app.services.tor_browser_service import (
    BrowserUrlError,
    normalize_user_input_to_url,
    rewrite_css_content,
    tor_browser_service,
    validate_target_url,
)
from app.services.tor_service import TorKillSwitchError, tor_service


class FakeStreamResponse:
    def __init__(self, status_code=200, body=b"", headers=None, cookies=None):
        self.status_code = status_code
        self._body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.headers = headers or {"Content-Type": "text/html; charset=utf-8"}
        self.cookies = requests.cookies.RequestsCookieJar()
        for k, v in (cookies or {}).items():
            self.cookies.set(k, v)

    def iter_content(self, chunk_size=32768):
        if self._body:
            yield self._body

    def close(self):
        pass


def test_browser_endpoints_require_authentication(client):
    assert client.get("/api/browser/render?url=https://example.org").status_code in (302, 401)
    assert client.get("/api/browser/asset?url=https://example.org/a.css").status_code in (302, 401)
    assert client.get("/api/browser/links").status_code in (302, 401)
    assert client.post("/api/browser/new-identity").status_code in (302, 401)


def test_browser_navbar_placement_and_route(admin_client):
    resp = admin_client.get("/browser")
    assert resp.status_code == 200
    html = resp.data.decode("utf-8")

    pos_lg = html.index('id="navBtnLinkgrabber"')
    pos_browser = html.index('id="navBtnBrowser"')
    pos_transfers = html.index('id="navBtnTransfers"')
    assert pos_lg < pos_browser < pos_transfers

    assert 'id="view-browser"' in html
    assert 'id="browserContextMenu"' in html
    assert 'id="btnBrowserCopyUrl"' in html
    assert 'id="btnBrowserCopySelection"' in html


def test_ssrf_and_url_normalization():
    # Blocked internal / dangerous targets
    for bad in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "http://127.0.0.1:5000/",
        "http://localhost:9050/",
        "http://192.168.1.1/admin",
        "http://10.0.0.5/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:5000/",
        "http://intranet/status",
    ):
        try:
            normalize_user_input_to_url(bad)
            assert False, f"Expected BrowserUrlError for {bad}"
        except BrowserUrlError:
            pass

    # Valid clearnet, .onion, and DuckDuckGo Lite search queries
    assert normalize_user_input_to_url("example.org/docs") == "https://example.org/docs"
    assert normalize_user_input_to_url("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/lite/") == (
        "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/lite/"
    )
    assert normalize_user_input_to_url("tor privacy search") == "https://lite.duckduckgo.com/lite/?q=tor+privacy+search"
    assert validate_target_url("https://check.torproject.org/") == "https://check.torproject.org/"


def test_killswitch_blocks_browser_render_and_assets(admin_client, monkeypatch):
    def _raise_ks(isolation_key=None):
        raise TorKillSwitchError("Tor network is RED — kill-switch active.")

    monkeypatch.setattr(tor_service, "build_http_session", _raise_ks)

    r = admin_client.get("/api/browser/render?url=https://check.torproject.org/")
    assert r.status_code == 200
    assert r.headers.get("X-TL-Browser-Status") == "503"
    assert "script-src 'none'" in r.headers.get("Content-Security-Policy", "")
    body = r.data.decode("utf-8")
    assert "Tor Kill-Switch Active" in body
    assert 'name="tl-via-tor" content="0"' in body

    a = admin_client.get("/api/browser/asset?url=https://check.torproject.org/style.css")
    assert a.status_code == 403


def test_html_css_rewriting_zero_leak_csp_and_clipboard_orig_attrs(admin_client, monkeypatch):
    sample_html = """<!DOCTYPE html>
    <html>
    <head>
      <title>Privacy Portal</title>
      <base href="https://portal.example/sub/">
      <link rel="preconnect" href="https://tracker.example">
      <link rel="stylesheet" href="/css/main.css">
      <script>alert('xss');</script>
      <style>.hero { background-image: url('/img/bg.png'); }</style>
    </head>
    <body onload="steal()">
      <a href="/files/archive.zip" onclick="track()" target="_blank">Download ZIP</a>
      <a href="javascript:alert(1)">Bad Link</a>
      <img data-src="/img/lazy.png" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=">
      <form method="GET" action="/search?lang=en">
        <input type="text" name="q">
      </form>
    </body>
    </html>"""

    fake_sess = MagicMock()
    fake_sess.headers = {}
    fake_sess.cookies = requests.cookies.RequestsCookieJar()
    fake_sess.get.return_value = FakeStreamResponse(
        status_code=200,
        body=sample_html,
        headers={"Content-Type": "text/html; charset=utf-8"},
    )
    monkeypatch.setattr(
        tor_service,
        "build_http_session",
        lambda isolation_key=None: (fake_sess, {"via_tor": True, "exit_ip": "185.220.101.5"}),
    )

    r = admin_client.get("/api/browser/render?url=https://portal.example/page")
    assert r.status_code == 200
    assert r.headers.get("X-TL-Browser-Status") == "200"
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    csp = r.headers.get("Content-Security-Policy", "")
    assert "script-src 'none'" in csp
    assert "connect-src 'none'" in csp
    assert "frame-ancestors 'self'" in csp

    html = r.data.decode("utf-8")
    assert "<script" not in html
    assert "onload=" not in html
    assert "onclick=" not in html
    assert "tracker.example" not in html

    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, "lxml")
    zip_a = soup.find("a", attrs={"data-tl-orig-href": "https://portal.example/files/archive.zip"})
    assert zip_a is not None
    assert zip_a["href"] == "/api/browser/render?url=https%3A%2F%2Fportal.example%2Ffiles%2Farchive.zip"

    lazy_img = soup.find("img", attrs={"data-tl-orig-src": "https://portal.example/img/lazy.png"})
    assert lazy_img is not None
    assert lazy_img["src"] == "/api/browser/asset?url=https%3A%2F%2Fportal.example%2Fimg%2Flazy.png"

    assert "/api/browser/asset?url=https%3A%2F%2Fportal.example%2Fcss%2Fmain.css" in html
    assert "/api/browser/asset?url=https%3A%2F%2Fportal.example%2Fimg%2Fbg.png" in html

    target_inp = soup.find("input", attrs={"name": "__tl_target"})
    assert target_inp is not None and target_inp["value"] == "https://portal.example/search"
    lang_inp = soup.find("input", attrs={"name": "lang"})
    assert lang_inp is not None and lang_inp["value"] == "en"

    exit_meta = soup.find("meta", attrs={"name": "tl-exit-ip"})
    assert exit_meta is not None and exit_meta["content"] == "185.220.101.5"

    # Extracted links endpoint reports the download link cleanly
    l_resp = admin_client.get("/api/browser/links")
    assert l_resp.status_code == 200
    ldata = l_resp.get_json()
    assert ldata["page_title"] == "Privacy Portal"
    assert any(l["url"] == "https://portal.example/files/archive.zip" and l["is_download_hint"] is True for l in ldata["links"])

    # CSS asset rewriting & JS asset blocking
    css_rewritten = rewrite_css_content("body{background:url('../a.png')} @import '/b.css';", "https://portal.example/css/main.css")
    assert "/api/browser/asset?url=https%3A%2F%2Fportal.example%2Fa.png" in css_rewritten
    assert "/api/browser/asset?url=https%3A%2F%2Fportal.example%2Fb.css" in css_rewritten

    fake_sess.get.return_value = FakeStreamResponse(
        status_code=200,
        body=b"console.log('blocked');",
        headers={"Content-Type": "application/javascript"},
    )
    js_asset = admin_client.get("/api/browser/asset?url=https://portal.example/app.js")
    assert js_asset.status_code == 403


def test_redirect_ssrf_blocked_and_binary_download_intercepted(admin_client, monkeypatch):
    fake_sess = MagicMock()
    fake_sess.headers = {}
    fake_sess.cookies = requests.cookies.RequestsCookieJar()
    fake_sess.get.return_value = FakeStreamResponse(
        status_code=302,
        body=b"",
        headers={"Location": "http://127.0.0.1:5000/api/settings/"},
    )
    monkeypatch.setattr(
        tor_service,
        "build_http_session",
        lambda isolation_key=None: (fake_sess, {"via_tor": True}),
    )

    r_ssrf = admin_client.get("/api/browser/render?url=https://evil-redirect.example/go")
    assert r_ssrf.headers.get("X-TL-Browser-Status") == "400"
    assert "Redirect Blocked by SSRF Guard" in r_ssrf.data.decode("utf-8")

    # Binary download interception renders Copy / LinkGrabber / Download card
    fake_sess.get.return_value = FakeStreamResponse(
        status_code=200,
        body=b"PK\x03\x04ZIPDATA",
        headers={
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="bundle.zip"',
            "Content-Length": "1048576",
        },
    )
    r_bin = admin_client.get("/api/browser/render?url=https://files.example/bundle.zip")
    body = r_bin.data.decode("utf-8")
    assert "Downloadable File Detected: bundle.zip" in body
    assert 'data-tl-send-lg="https://files.example/bundle.zip"' in body
    assert 'data-tl-copy-url="https://files.example/bundle.zip"' in body
    assert 'data-tl-quick-dl="https://files.example/bundle.zip"' in body


def test_per_user_cookie_isolation_and_new_identity(alice_client, bob_client, monkeypatch):
    captured_iso_keys = []

    def _build(isolation_key=None):
        captured_iso_keys.append(isolation_key)
        sess = MagicMock()
        sess.headers = {}
        sess.cookies = requests.cookies.RequestsCookieJar()
        sess.get.return_value = FakeStreamResponse(
            status_code=200,
            body="<html><title>Test</title><body>OK</body></html>",
            cookies={"sid": f"cookie_{isolation_key}"},
        )
        return sess, {"via_tor": True, "exit_ip": "185.220.101.9"}

    monkeypatch.setattr(tor_service, "build_http_session", _build)

    assert alice_client.get("/api/browser/render?url=https://site.example/").status_code == 200
    assert bob_client.get("/api/browser/render?url=https://site.example/").status_code == 200
    assert len(captured_iso_keys) == 2
    assert captured_iso_keys[0] != captured_iso_keys[1]

    # Alice requests New Identity -> salt increments & cookies clear
    ni = alice_client.post("/api/browser/new-identity")
    assert ni.status_code == 200
    assert ni.get_json()["isolation_salt"] >= 2

    assert alice_client.get("/api/browser/render?url=https://site.example/").status_code == 200
    assert captured_iso_keys[2] != captured_iso_keys[0]


def test_native_new_tab_is_redirected_into_tor_browser_tab(admin_client):
    # A native "Open link in new tab" is a top-level document navigation (Sec-Fetch-Dest: document).
    r = admin_client.get(
        "/api/browser/render?url=https%3A%2F%2Fsite.example%2Fpage2",
        headers={"Sec-Fetch-Dest": "document"},
    )
    assert r.status_code == 302
    assert r.headers["Location"] == "/browser?open_url=https%3A%2F%2Fsite.example%2Fpage2"


def test_images_are_lazy_so_slow_tor_assets_do_not_block_page_load():
    from app.services.tor_browser_service import rewrite_html_document

    html, _, _ = rewrite_html_document(
        '<html><body><img src="/a.png"></body></html>', "https://site.example/", {"via_tor": True}
    )
    assert 'loading="lazy"' in html


def test_page_scraper_finds_all_download_shapes(app, alice_client):
    from app.models.user import User
    from app.plugins.generic_page_scraper import GenericPageScraperPlugin

    page = """<html><head><title>Release</title></head><body>
      <a href="/files/setup.zip">zip</a>
      <a href="/get.php?file=bundle.7z&t=1">query param</a>
      <a href="/dl/123" download="named.iso">attr</a>
      <a href="https://mega.nz/file/abc#key">mega</a>
      <a href="https://github.com/o/r/releases/download/v1/tool.exe">gh</a>
      <a href="/about">about page</a>
      <pre>https://files.example/dump/archive.rar
      https://gofile.io/d/AbC123.</pre></body></html>"""
    with app.app_context():
        uid = User.query.filter_by(username="alice").first().id
        found = GenericPageScraperPlugin().extract_from_html(
            page, "https://site.example/release", session=None, context={"user_id": uid}
        )
    names = {l.filename for l in found}
    urls = {l.url for l in found}
    assert {"setup.zip", "bundle.7z", "named.iso", "archive.rar", "tool.exe"} <= names
    assert "https://mega.nz/file/abc#key" in urls
    assert "https://gofile.io/d/AbC123" in urls
    assert not any(u.endswith("/about") for u in urls)


def test_linkgrabber_auto_crawls_pasted_html_page(alice_client, monkeypatch):
    page = '<html><title>Rel</title><body><a href="/a.zip">a</a><a href="/b.iso">b</a></body></html>'
    fake = MagicMock()
    fake.headers = {}
    fake.cookies = requests.cookies.RequestsCookieJar()

    def _get(url, **kw):
        r = MagicMock()
        r.url = url
        r.status_code = 200
        r.headers = {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(page))}
        r.text = page
        r.close = lambda: None
        return r

    fake.get.side_effect = _get
    fake.head.side_effect = _get
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (fake, {"via_tor": True}))

    resp = alice_client.post("/api/linkgrabber/add", json={"urls": "https://site.example/release"})
    assert resp.status_code == 200
    names = {i["filename"] for i in resp.get_json()["added"]}
    assert names == {"a.zip", "b.iso"}


def test_tor_status_2x2_grid_and_browser_copy_analyze_context_action(admin_client):
    css = admin_client.get("/static/css/style.css").data.decode("utf-8")
    assert ".tor-unified-grid" in css
    assert "repeat(2, minmax(0, 1fr))" in css

    js = admin_client.get("/static/js/app.js").data.decode("utf-8")
    assert "copy-analyze-lg" in js
    assert "Copy Link & Analyze in LinkGrabber" in js
    assert "browserCopyAndAnalyzeLink" in js


def test_linkgrabber_reports_nothing_found_for_empty_html_page(alice_client, monkeypatch):
    empty_page = "<html><title>Blog Post</title><body><p>Just text, no downloads.</p><a href='/about'>About</a></body></html>"
    fake = MagicMock()
    fake.headers = {}
    fake.cookies = requests.cookies.RequestsCookieJar()

    def _get(url, **kw):
        r = MagicMock()
        r.url = url
        r.status_code = 200
        r.headers = {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(empty_page))}
        r.text = empty_page
        r.raise_for_status = lambda: None
        r.close = lambda: None
        return r

    fake.get.side_effect = _get
    fake.head.side_effect = _get
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (fake, {"via_tor": True}))

    # 1. Auto-HTML crawl path (deep_scan=False)
    r1 = alice_client.post("/api/linkgrabber/add", json={"urls": "https://site.example/blog-post"})
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["ok"] is True
    assert d1["added_count"] == 0
    assert d1["nothing_found"] is True
    assert "nothing downloadable" in d1["message"].lower()

    # 2. Explicit deep_scan=True path
    r2 = alice_client.post("/api/linkgrabber/add", json={"urls": "https://site.example/blog-post-2", "deep_scan": True})
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert d2["ok"] is True
    assert d2["added_count"] == 0
    assert d2["nothing_found"] is True


def test_tor_browser_unwraps_duckduckgo_uddg_links_for_context_menu_and_linkgrabber(app, admin_client, monkeypatch):
    """
    Verifies DuckDuckGo Lite redirect links (?uddg=...) are unwrapped to their real target URL
    inside data-tl-orig-href (used by right-click Copy / Send to LinkGrabber) and inside
    LinkGrabberService._probe_single_url_with_session().
    """
    from bs4 import BeautifulSoup
    from app.services.linkgrabber_service import linkgrabber_service

    ddg_html = (
        '<html><head><title>DDG Lite</title></head><body>'
        '<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Ffiles.example.org%2Frelease.zip&amp;rut=abc123">Release ZIP</a>'
        '</body></html>'
    )
    fake_sess = MagicMock()
    fake_sess.headers = {}
    fake_sess.cookies = requests.cookies.RequestsCookieJar()
    fake_sess.get.return_value = FakeStreamResponse(
        status_code=200,
        body=ddg_html,
        headers={"Content-Type": "text/html; charset=utf-8"},
    )
    monkeypatch.setattr(
        tor_service,
        "build_http_session",
        lambda isolation_key=None: (fake_sess, {"via_tor": True, "exit_ip": "185.220.101.8"}),
    )

    r = admin_client.get("/api/browser/render?url=https://lite.duckduckgo.com/lite/?q=release")
    assert r.status_code == 200
    soup = BeautifulSoup(r.data.decode("utf-8"), "lxml")
    a = soup.find("a", attrs={"data-tl-orig-href": "https://files.example.org/release.zip"})
    assert a is not None

    links_json = admin_client.get("/api/browser/links").get_json()
    assert any(l["url"] == "https://files.example.org/release.zip" for l in links_json["links"])

    # Also verify LinkGrabber unwraps raw ?uddg= links sent directly
    probed_urls: list[str] = []
    def _fake_head(url, **kw):
        probed_urls.append(url)
        resp = MagicMock()
        resp.url = url
        resp.status_code = 200
        resp.headers = {"Content-Type": "application/zip", "Content-Length": "1024"}
        resp.close = lambda: None
        return resp

    fake_lg_sess = MagicMock()
    fake_lg_sess.head.side_effect = _fake_head
    with app.app_context():
        res = linkgrabber_service._probe_single_url_with_session(
            user_id=1,
            url="https://duckduckgo.com/l/?uddg=https%3A%2F%2Ffiles.example.org%2Frelease.zip&rut=xyz",
            sess=fake_lg_sess,
            extra_ctx={},
        )
    assert probed_urls == ["https://files.example.org/release.zip"]
    assert res and res[0].filename == "release.zip"


def test_security_mode_dropdown_safest_and_medium_only(admin_client):
    html = admin_client.get("/browser").data.decode("utf-8")
    assert 'id="browserSecurityMode"' in html
    assert 'value="safest"' in html
    assert 'value="medium"' in html
    assert 'value="lite"' not in html
    assert 'value="standard"' not in html
    assert 'id="browserTransportBadge"' not in html


def test_medium_mode_rewrites_scripts_injects_shim_and_blocks_ssrf(admin_client, monkeypatch):
    raw_html = (
        "<html><head><title>App</title>"
        '<script src="/js/app.js" integrity="sha256-abc"></script>'
        "</head><body>"
        '<button onclick="doThing()">Go</button>'
        '<a href="/next">Next</a>'
        '<object data="/evil.swf"></object>'
        "</body></html>"
    )
    fake_sess = MagicMock()
    fake_sess.headers = {}
    fake_sess.cookies = requests.cookies.RequestsCookieJar()

    def _get(url, **kw):
        r = MagicMock()
        r.url = url
        r.status_code = 200
        r.cookies = requests.cookies.RequestsCookieJar()
        r.headers = {"Content-Type": "text/html; charset=utf-8"}
        r.iter_content = lambda chunk_size=32768: [raw_html.encode("utf-8")]
        r.close = lambda: None
        return r

    fake_sess.get.side_effect = _get
    fake_sess.post.side_effect = _get
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (fake_sess, {"via_tor": True}))

    # Safest (default) strips scripts & inline on* handlers
    r_safe = admin_client.get("/api/browser/render?url=https://site.example/")
    assert r_safe.status_code == 200
    assert r_safe.headers["X-TL-Browser-Mode"] == "safest"
    assert "script-src 'none'" in r_safe.headers["Content-Security-Policy"]
    safe_body = r_safe.data.decode("utf-8")
    assert "<script" not in safe_body.lower()
    assert "onclick=" not in safe_body.lower()

    # Medium keeps scripts rewritten via /api/browser/script, injects shim, strips <object>
    r_med = admin_client.get("/api/browser/render?mode=medium&url=https://site.example/")
    assert r_med.status_code == 200
    assert r_med.headers["X-TL-Browser-Mode"] == "medium"
    assert "script-src http://" in r_med.headers["Content-Security-Policy"]
    assert "object-src 'none'" in r_med.headers["Content-Security-Policy"]
    med_body = r_med.data.decode("utf-8")
    assert "/api/browser/script?url=https%3A%2F%2Fsite.example%2Fjs%2Fapp.js" in med_body
    assert "integrity=" not in med_body
    assert "RTCPeerConnection" in med_body
    assert "/api/browser/proxy?url=" in med_body
    assert "<object" not in med_body.lower()
    assert 'mode=medium&amp;url=https%3A%2F%2Fsite.example%2Fnext' in med_body

    # SSRF guard on new /api/browser/script and /api/browser/proxy endpoints
    assert admin_client.get("/api/browser/script?url=http://127.0.0.1:5000/secret.js").status_code == 403
    assert admin_client.get("/api/browser/proxy?url=http://192.168.1.1/admin").status_code == 403
    assert admin_client.get("/api/browser/proxy?url=file:///etc/passwd").status_code == 403


def test_medium_mode_signed_token_loads_assets_without_session_cookie(app, admin_client, monkeypatch):
    from urllib.parse import parse_qs, urlparse
    from bs4 import BeautifulSoup
    from app.services.tor_browser_service import tor_browser_service

    # Ensure previous test's mocked keep-alive session isn't reused from the pool
    tor_browser_service.reset_identity(1)

    raw_html = (
        '<html><head><link rel="stylesheet" href="/css/main.css">'
        '<script src="/js/main.js"></script></head>'
        '<body><img src="/img/logo.png"></body></html>'
    )
    fake_sess = MagicMock()
    fake_sess.headers = {}
    fake_sess.cookies = requests.cookies.RequestsCookieJar()

    def _get(url, **kw):
        r = MagicMock()
        r.url = url
        r.status_code = 200
        r.cookies = requests.cookies.RequestsCookieJar()
        if url.endswith(".css"):
            r.headers = {"Content-Type": "text/css"}
            r.iter_content = lambda chunk_size=32768: [b"body{background:url(/img/bg.png)}"]
        elif url.endswith(".js"):
            r.headers = {"Content-Type": "application/javascript"}
            r.iter_content = lambda chunk_size=32768: [b"console.log(1);"]
        elif url.endswith(".png"):
            r.headers = {"Content-Type": "image/png"}
            r.iter_content = lambda chunk_size=32768: [b"\x89PNG"]
        else:
            r.headers = {"Content-Type": "text/html; charset=utf-8"}
            r.iter_content = lambda chunk_size=32768: [raw_html.encode("utf-8")]
        r.close = lambda: None
        return r

    fake_sess.get.side_effect = _get
    fake_sess.post.side_effect = _get
    monkeypatch.setattr(tor_service, "build_http_session", lambda isolation_key=None: (fake_sess, {"via_tor": True}))

    r_med = admin_client.get("/api/browser/render?mode=medium&url=https://site.example/")
    assert r_med.status_code == 200
    soup = BeautifulSoup(r_med.data.decode("utf-8"), "lxml")
    css_href = soup.find("link", rel="stylesheet")["href"]
    js_src = soup.find("script", attrs={"data-tl-orig-src": "https://site.example/js/main.js"})["src"]
    img_src = soup.find("img")["src"]

    assert "__tl_tok=" in css_href
    assert "__tl_tok=" in js_src
    assert "__tl_tok=" in img_src

    # Fresh unauthenticated client simulates an opaque-origin (null) sandboxed iframe that drops cookies
    anon = app.test_client()
    assert anon.get("/api/browser/asset?url=https://site.example/css/main.css").status_code == 401
    assert anon.get("/api/browser/asset?url=https://site.example/css/main.css&__tl_tok=invalid").status_code == 401

    css_resp = anon.get(css_href)
    assert css_resp.status_code == 200
    assert "__tl_tok=" in css_resp.data.decode("utf-8")
    assert css_resp.headers["Access-Control-Allow-Origin"] == "null"

    assert anon.get(js_src).status_code == 200
    assert anon.get(img_src).status_code == 200

    # Verify the scoped token cannot access non-browser API routes
    tok = parse_qs(urlparse(css_href).query)["__tl_tok"][0]
    assert anon.get(f"/api/downloads/?__tl_tok={tok}").status_code in (302, 401)

    # Verify cookie-less link navigation & GET/POST search form submission in Medium mode
    r_nav = anon.get(f"/api/browser/render?mode=medium&url=https://lite.duckduckgo.com/lite/&__tl_tok={tok}")
    assert r_nav.status_code == 200
    r_post = anon.post(
        f"/api/browser/render?mode=medium&url=https://lite.duckduckgo.com/lite/&__tl_tok={tok}",
        data={"q": "tor", "__tl_tok": tok},
    )
    assert r_post.status_code == 200
    r_get_form = anon.get(
        f"/api/browser/render?__tl_target=https://lite.duckduckgo.com/lite/&__tl_mode=medium&__tl_tok={tok}&q=tor"
    )
    assert r_get_form.status_code == 200
    assert anon.get("/api/browser/render?mode=medium&url=https://lite.duckduckgo.com/lite/").status_code == 401


def test_browser_tracker_blocker_session_pool_and_asset_cache(monkeypatch):
    from app.services.tor_browser_service import (
        TorBrowserService,
        is_blocked_tracker_url,
        rewrite_html_document,
    )

    assert is_blocked_tracker_url("https://www.google-analytics.com/analytics.js") is True
    assert is_blocked_tracker_url("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js") is True
    assert is_blocked_tracker_url("https://cdn.example.org/app.css") is False

    # Rewriting strips tracker scripts/images/stylesheets before hitting Tor
    html_out, _, _ = rewrite_html_document(
        '<html><head>'
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
        '<link rel="stylesheet" href="https://cdn.example.org/main.css">'
        '</head><body>'
        '<img src="https://pixel.facebook.com/tr?id=1">'
        '<img src="https://cdn.example.org/logo.png">'
        '</body></html>',
        "https://example.org/",
        {"via_tor": True},
        security_mode="medium",
    )
    assert "googletagmanager.com" not in html_out
    assert "pixel.facebook.com" not in html_out
    assert "cdn.example.org" in html_out

    svc = TorBrowserService()
    created_sessions = []
    fetch_calls = []

    def _build(isolation_key=None):
        s = MagicMock()
        s.headers = {}
        s.cookies = requests.cookies.RequestsCookieJar()
        s.isolation_key = isolation_key

        def _get(url, **kw):
            fetch_calls.append((isolation_key, url))
            r = MagicMock()
            r.url = url
            r.status_code = 200
            r.cookies = requests.cookies.RequestsCookieJar()
            r.headers = {"Content-Type": "image/png"}
            r.iter_content = lambda chunk_size=32768: [b"\x89PNGDATA"]
            r.close = lambda: None
            return r

        s.get.side_effect = _get
        created_sessions.append(s)
        return s, {"via_tor": True}

    monkeypatch.setattr(tor_service, "build_http_session", _build)

    # Blocked tracker returns 204 without opening a Tor session
    body, _, code = svc.fetch_asset(101, "https://doubleclick.net/pixel.gif")
    assert code == 204 and body == b"" and len(created_sessions) == 0

    # First fetch hits Tor and populates cache + keep-alive pool
    b1, _, c1 = svc.fetch_asset(101, "https://cdn.example.org/logo.png")
    assert c1 == 200 and b1 == b"\x89PNGDATA"
    assert len(fetch_calls) == 1 and len(created_sessions) == 1

    # Second fetch for same user hits per-user in-memory cache (0 new Tor calls)
    b2, _, c2 = svc.fetch_asset(101, "https://cdn.example.org/logo.png")
    assert c2 == 200 and b2 == b"\x89PNGDATA"
    assert len(fetch_calls) == 1

    # Different asset on same origin reuses warm keep-alive session (still only 1 session created)
    _, _, c3 = svc.fetch_asset(101, "https://cdn.example.org/icon.png")
    assert c3 == 200 and len(fetch_calls) == 2 and len(created_sessions) == 1

    # Different user gets isolated session & cache
    _, _, c4 = svc.fetch_asset(202, "https://cdn.example.org/logo.png")
    assert c4 == 200 and len(created_sessions) == 2 and len(fetch_calls) == 3

    # New Identity closes pooled sessions and clears asset cache for user 101
    svc.reset_identity(101)
    assert created_sessions[0].close.called
    _, _, c5 = svc.fetch_asset(101, "https://cdn.example.org/logo.png")
    assert c5 == 200 and len(fetch_calls) == 4 and len(created_sessions) == 3




