"""
TorLoader - LinkGrabber Parity Tests
Covers: LinknameCleaner multi-part archive grouping, auto-disabling .rev/.par2 recovery files,
deep <script> JSON & redirector & hxxp:// extraction, .metalink/.rss containers, cross-queue
duplicate detection, package rename/merge/split/delete, custom Filter & Packagizer rules,
and crawl status / UI rendering.
"""
import base64
import io

from app.plugins.container_links import extract_urls_from_text
from app.plugins.generic_page_scraper import GenericPageScraperPlugin, unwrap_redirector_url
from app.services.link_rules_service import classify_file_category, clean_package_name, extract_archive_group


def test_linkname_cleaner_multipart_grouping_and_default_recovery_rules(alice_client):
    assert clean_package_name("Ubuntu_24.04.part01.rar") == "Ubuntu 24.04"
    assert clean_package_name("Ubuntu_24.04.part02.rar") == "Ubuntu 24.04"
    assert clean_package_name("Ubuntu_24.04.vol00+01.par2") == "Ubuntu 24.04"
    assert clean_package_name("Backup.7z.001") == "Backup"
    assert extract_archive_group("Backup.7z.001") == "Backup"
    assert classify_file_category("Backup.7z.001") == "archive"
    assert classify_file_category("movie.mkv") == "video"

    stage = alice_client.post(
        "/api/linkgrabber/add",
        json={
            "urls": "\n".join([
                "https://files.example.org/Ubuntu_24.04.part01.rar",
                "https://files.example.org/Ubuntu_24.04.part02.rar",
                "https://files.example.org/Ubuntu_24.04.rev",
                "https://files.example.org/Ubuntu_24.04.vol00+01.par2",
            ]),
            "probe_online": False,
        },
    ).get_json()
    assert stage["ok"] is True
    assert stage["added_count"] == 4
    by_name = {i["filename"]: i for i in stage["added"]}

    # All 4 archive parts auto-grouped under the exact same cleaned package name
    pkg_names = {i["package_name"] for i in stage["added"]}
    assert pkg_names == {"Ubuntu 24.04"}

    # Main archive parts selected; .rev and .par2 recovery files auto-unchecked by default rules
    assert by_name["Ubuntu_24.04.part01.rar"]["selected"] is True
    assert by_name["Ubuntu_24.04.part02.rar"]["selected"] is True
    assert by_name["Ubuntu_24.04.rev"]["selected"] is False
    assert by_name["Ubuntu_24.04.vol00+01.par2"]["selected"] is False


def test_deep_script_json_hxxp_redirector_and_metalink_rss_containers(app, alice_client):
    # 1. hxxp:// & [.] de-obfuscation
    extracted = extract_urls_from_text("Mirror: hxxps://mega[.]nz/file/abc#key and h**p://files.example/a.zip")
    assert extracted == ["https://mega.nz/file/abc#key", "http://files.example/a.zip"]

    # 2. Redirector query & base64 unwrapping
    assert unwrap_redirector_url("https://out.example/go?url=https%3A%2F%2Fcdn.example.org%2Fpack.7z") == "https://cdn.example.org/pack.7z"
    b64_target = base64.urlsafe_b64encode(b"https://cdn.example.org/hidden.zip").decode("ascii")
    assert unwrap_redirector_url(f"https://out.example/go?to={b64_target}") == "https://cdn.example.org/hidden.zip"

    # 3. <script> JSON payload extraction ignores JS/analytics noise and extracts download URL
    html = """<html><head><title>App Release</title></head><body>
      <script id="__NEXT_DATA__" type="application/json">
        {"analytics":"https://www.googletagmanager.com/gtm.js","downloadUrl":"https:\\/\\/cdn.example.org\\/releases\\/app_v2.7z"}
      </script>
    </body></html>"""
    with app.app_context():
        from app.models.user import User
        uid = User.query.filter_by(username="alice").first().id
        found = GenericPageScraperPlugin().extract_from_html(html, "https://site.example/app", session=None, context={"user_id": uid})
    assert [f.filename for f in found] == ["app_v2.7z"]

    # 4. .metalink XML container upload
    metalink_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <metalink xmlns="urn:ietf:params:xml:ns:metalink">
      <file name="distro.iso">
        <size>2048000</size>
        <hash type="sha256">abcdef123456</hash>
        <url>https://mirror.example.org/distro.iso</url>
      </file>
    </metalink>"""
    up_ml = alice_client.post(
        "/api/linkgrabber/upload",
        data={"file": (io.BytesIO(metalink_xml.encode("utf-8")), "distro.meta4")},
        content_type="multipart/form-data",
    ).get_json()
    assert up_ml["ok"] is True
    assert up_ml["added_count"] == 1
    assert up_ml["added"][0]["filename"] == "distro.iso"
    assert up_ml["added"][0]["file_size_bytes"] == 2048000
    assert up_ml["added"][0]["checksum_expected"] == "sha256:abcdef123456"

    # 5. .rss enclosure feed upload
    rss_xml = """<?xml version="1.0"?>
    <rss version="2.0"><channel><title>Podcast Feed</title>
      <item><title>Ep 1</title><enclosure url="https://cdn.example.org/ep1.mp3" length="5000000" type="audio/mpeg"/></item>
    </channel></rss>"""
    up_rss = alice_client.post(
        "/api/linkgrabber/upload",
        data={"file": (io.BytesIO(rss_xml.encode("utf-8")), "feed.rss")},
        content_type="multipart/form-data",
    ).get_json()
    assert up_rss["ok"] is True
    assert up_rss["added"][0]["filename"] == "ep1.mp3"
    assert up_rss["added"][0]["file_category"] == "audio"


def test_cross_queue_duplicates_and_package_operations(alice_client):
    # Stage 2 items from different hosters in the same package
    stage = alice_client.post(
        "/api/linkgrabber/add",
        json={
            "urls": "https://hostA.example/file1.zip\nhttps://hostB.example/file2.zip",
            "package_name": "MixedPkg",
            "probe_online": False,
        },
    ).get_json()
    id1, id2 = [i["id"] for i in stage["added"]]

    # Rename package
    ren = alice_client.post(
        "/api/linkgrabber/packages/rename",
        json={"old_package_name": "MixedPkg", "new_package_name": "RenamedPkg"},
    ).get_json()
    assert ren["ok"] is True and ren["updated_count"] == 2

    # Split by hoster -> 2 hoster packages
    sp = alice_client.post("/api/linkgrabber/packages/split-hoster", json={"package_name": "RenamedPkg"}).get_json()
    assert sp["ok"] is True and sp["split_count"] == 2

    # Merge back into 1 package
    mg = alice_client.post(
        "/api/linkgrabber/packages/merge",
        json={"item_ids": [id1, id2], "target_package_name": "MergedFinal"},
    ).get_json()
    assert mg["ok"] is True and mg["merged_count"] == 2

    # Promote package by package_name -> moves to Active Downloads
    prom = alice_client.post("/api/linkgrabber/promote", json={"package_name": "MergedFinal"}).get_json()
    assert prom["ok"] is True and prom["package_count"] == 1

    # Re-staging file1.zip flags is_duplicate_in_downloads=True!
    dupe_stage = alice_client.post(
        "/api/linkgrabber/add",
        json={"urls": "https://hostA.example/file1.zip", "probe_online": False},
    ).get_json()
    assert dupe_stage["added"][0]["is_duplicate_in_downloads"] is True

    # Clear duplicates removes it cleanly
    clr = alice_client.post("/api/linkgrabber/clear-duplicates").get_json()
    assert clr["ok"] is True and clr["deleted_count"] == 1


def test_custom_filter_and_packagizer_rules_and_crawl_status_ui(alice_client):
    # Add Filter rule: drop .nfo files
    r_filt = alice_client.post(
        "/api/linkgrabber/rules",
        json={"name": "Drop NFO", "rule_type": "filter", "filename_pattern": r"\.nfo$", "filter_action": "ignore"},
    )
    assert r_filt.status_code == 201

    # Add Packagizer rule: group .mkv into Movies_<jd:hoster> with priority 50
    r_pkg = alice_client.post(
        "/api/linkgrabber/rules",
        json={
            "name": "Organize MKV",
            "rule_type": "packagizer",
            "filename_pattern": r"\.mkv$",
            "set_package_name": "Movies_<jd:hoster>",
            "set_priority": 50,
        },
    )
    assert r_pkg.status_code == 201

    # Stage both -> .nfo dropped, .mkv organized with priority 50!
    res = alice_client.post(
        "/api/linkgrabber/add",
        json={"urls": "https://media.example/info.nfo\nhttps://media.example/film.mkv", "probe_online": False},
    ).get_json()
    assert res["ok"] is True
    assert res["filtered_count"] == 1
    assert res["added_count"] == 1
    assert res["added"][0]["filename"] == "film.mkv"
    assert res["added"][0]["package_name"] == "Movies_media.example"
    assert res["added"][0]["priority"] == 50

    # Verify crawl-status, stop, /api/poll crawl_status, and /linkgrabber UI elements
    assert alice_client.get("/api/linkgrabber/crawl-status").status_code == 200
    assert alice_client.post("/api/linkgrabber/crawl/stop").status_code == 200
    poll_data = alice_client.get("/api/poll").get_json()
    assert "crawl_status" in poll_data

    page_html = alice_client.get("/linkgrabber").data.decode("utf-8")
    assert 'id="lgQuickFilterSidebar"' in page_html
    assert 'id="lgRulesModal"' in page_html
    assert 'id="lgSearchInput"' in page_html
    assert 'id="lgCrawlBanner"' in page_html


def test_downloads_packages_reorder_and_merge(app, alice_client):
    from app.extensions import db
    from app.models.package import DownloadItem, DownloadPackage
    from app.models.user import User

    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        alice_id = alice.id
        p1 = DownloadPackage(user_id=alice_id, name="Pkg A", status="paused", priority=0)
        p2 = DownloadPackage(user_id=alice_id, name="Pkg B", status="paused", priority=0)
        db.session.add_all([p1, p2])
        db.session.flush()
        db.session.add_all([
            DownloadItem(package_id=p1.id, user_id=alice_id, url="https://example.com/a.bin", filename="a.bin", status="paused"),
            DownloadItem(package_id=p2.id, user_id=alice_id, url="https://example.com/b.bin", filename="b.bin", status="paused"),
        ])
        db.session.commit()
        id1, id2 = p1.id, p2.id

    # Reorder: move Pkg B above Pkg A
    r = alice_client.post("/api/downloads/packages/reorder", json={"package_ids": [id2, id1]})
    assert r.status_code == 200 and r.get_json()["ok"] is True
    with app.app_context():
        assert db.session.get(DownloadPackage, id2).priority > db.session.get(DownloadPackage, id1).priority

    # Merge Pkg A into Pkg B
    rm = alice_client.post("/api/downloads/packages/merge", json={"package_ids": [id1, id2], "target_package_id": id2})
    assert rm.status_code == 200 and rm.get_json()["ok"] is True
    assert rm.get_json()["moved_items"] == 1
    with app.app_context():
        assert db.session.get(DownloadPackage, id1) is None
        items = DownloadItem.query.filter_by(package_id=id2).all()
        assert len(items) == 2
        move_item_id = items[0].id
        p3 = DownloadPackage(user_id=alice_id, name="Pkg C", status="paused", priority=0)
        db.session.add(p3)
        db.session.commit()
        id3 = p3.id

    # Move a single download item from Pkg B into Pkg C
    mv = alice_client.post(f"/api/downloads/item/{move_item_id}/move", json={"target_package_id": id3})
    assert mv.status_code == 200 and mv.get_json()["ok"] is True and mv.get_json()["moved"] is True
    with app.app_context():
        assert DownloadItem.query.filter_by(package_id=id2).count() == 1
        assert DownloadItem.query.filter_by(package_id=id3).count() == 1

        # Add a second item to Pkg C and reorder within the same package
        it_extra = DownloadItem(package_id=id3, user_id=alice_id, url="https://example.com/c2.bin", filename="c2.bin", status="paused")
        db.session.add(it_extra)
        db.session.commit()
        c_items = DownloadItem.query.filter_by(package_id=id3).order_by(DownloadItem.id.asc()).all()
        cid1, cid2 = c_items[0].id, c_items[1].id

    ro = alice_client.post(f"/api/downloads/package/{id3}/items/reorder", json={"item_ids": [cid2, cid1]})
    assert ro.status_code == 200 and ro.get_json()["ok"] is True
    with app.app_context():
        pkg_c = db.session.get(DownloadPackage, id3)
        assert [i.id for i in pkg_c.items] == [cid2, cid1]


def test_multifile_package_captcha_binds_to_exact_item(app, alice_client):
    from app.extensions import db
    from app.models.package import DownloadItem, DownloadPackage
    from app.models.user import User
    from app.services.challenge_service import challenge_store

    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        pkg = DownloadPackage(user_id=alice.id, name="MultiPkg", status="waiting_captcha")
        db.session.add(pkg)
        db.session.flush()
        it1 = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://host.example/file1",
            resolved_url="https://cdn.example/unlocked1.mkv",
            filename="file1.mkv",
            status="queued",
        )
        it2 = DownloadItem(
            package_id=pkg.id,
            user_id=alice.id,
            url="https://host.example/file2",
            filename="file2.mkv",
            status="waiting_captcha",
            error_message="Cloudflare Turnstile required",
        )
        db.session.add_all([it1, it2])
        db.session.commit()
        pkg_id, id1, id2 = pkg.id, it1.id, it2.id
        challenge_store.clear(pkg_id)

    # Challenge must target item 2 (waiting_captcha), NOT item 1 (queued)!
    ch_resp = alice_client.get(f"/api/downloads/package/{pkg_id}/challenge")
    assert ch_resp.status_code == 200
    ch = ch_resp.get_json()["challenge"]
    assert ch["item_id"] == id2
    assert ch["source_url"] == "https://host.example/file2"

    # Completing the challenge must ONLY update item 2's resolved_url!
    done_resp = alice_client.post(
        f"/api/downloads/package/{pkg_id}/extension-complete",
        json={
            "token": ch["extension_token"],
            "unlocked_url": "https://cdn.example/unlocked2.mkv",
        },
    )
    assert done_resp.status_code == 200 and done_resp.get_json()["item_id"] == id2

    with app.app_context():
        r1 = db.session.get(DownloadItem, id1)
        r2 = db.session.get(DownloadItem, id2)
        assert r1.resolved_url == "https://cdn.example/unlocked1.mkv"
        assert r2.resolved_url == "https://cdn.example/unlocked2.mkv"
        assert r2.status == "queued"
