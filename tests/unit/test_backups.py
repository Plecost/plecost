from __future__ import annotations

import gzip

import httpx
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules.backups import BackupsModule, archive_names, dump_names, vhost

BASE = "https://wp.test"
CONFIG = "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 'hunter2');\n"


async def _run(**kw):
    opts = ScanOptions(url=BASE, **kw)
    ctx = ScanContext(opts)
    ctx.is_wordpress = True
    async with PlecostHTTPClient(opts) as http:
        await BackupsModule().run(ctx, http)
    return ctx


def _catch_all(m, **kw):
    m.route(url__regex=r".*").mock(return_value=httpx.Response(404, **kw))


async def test_swp_with_db_password_is_critical_and_leaks_nothing():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/.wp-config.php.swp").mock(
            return_value=httpx.Response(200, text=CONFIG, headers={"content-type": "application/octet-stream"}))
        _catch_all(m)
        ctx = await _run()
    (f,) = ctx.findings
    assert (f.id, f.severity.value) == ("PC-BKP-001", "CRITICAL")
    assert "hunter2" not in str(f.evidence)


async def test_sample_config_and_soft_404_html_are_ignored():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-config.txt").mock(return_value=httpx.Response(
            200, text="define('DB_NAME', 'database_name_here');", headers={"content-type": "text/plain"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(
            200, text="<html>DB_NAME DB_PASSWORD INSERT INTO</html>", headers={"content-type": "text/html"}))
        ctx = await _run(deep=True)
    assert ctx.findings == []


async def test_sql_gzip_and_zip_markers_and_range_header():
    gz = gzip.compress(b"-- MySQL dump\nCREATE TABLE x (id int);")
    with respx.mock(assert_all_called=False) as m:
        sql = m.get(f"{BASE}/dump.sql").mock(return_value=httpx.Response(
            206, text="-- MySQL dump 10.13\nDROP TABLE IF EXISTS `wp_users`;", headers={"content-type": "application/sql"}))
        m.get(f"{BASE}/wp-content/db.sql.gz").mock(return_value=httpx.Response(
            200, content=gz, headers={"content-type": "application/gzip"}))
        m.get(f"{BASE}/wp-content/uploads/wp.sql.zip").mock(return_value=httpx.Response(
            200, content=b"PK\x03\x04rest"))
        m.get(f"{BASE}/data.sql.gz").mock(return_value=httpx.Response(
            200, content=gz, headers={"content-type": "text/html"}))
        _catch_all(m)
        fast = await _run()
        deep = await _run(deep=True)
    assert sql.calls[0].request.headers["range"] == "bytes=0-4095"
    assert sorted(f.evidence["url"] for f in fast.findings) == [f"{BASE}/dump.sql", f"{BASE}/wp-content/db.sql.gz"]
    assert len(deep.findings) == 3 and {f.id for f in deep.findings} == {"PC-BKP-002"}


async def test_vhost_names_use_host_header():
    ctx = ScanContext(ScanOptions(url="https://203.0.113.9", headers={"host": "shop.example.com:8443"}))
    assert vhost(ctx) == "shop.example.com"
    assert dump_names("shop.example.com")[:2] == ["shop.example.com", "shop.example"]
    with respx.mock(assert_all_called=False) as m:
        hit = m.get("https://203.0.113.9/shop.example.com.sql").mock(
            return_value=httpx.Response(200, text="INSERT INTO t VALUES (1);"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        opts = ScanOptions(url="https://203.0.113.9", headers={"Host": "shop.example.com"})
        c = ScanContext(opts)
        c.is_wordpress = True
        async with PlecostHTTPClient(opts) as http:
            await BackupsModule().run(c, http)
    assert hit.called and [f.id for f in c.findings] == ["PC-BKP-002"]


async def test_listing_high_with_archive_names_but_plain_403_and_empty_200_are_silent():
    names = [f"backup_{i}.zip" for i in range(25)]
    index = "<title>Index of /wp-content/updraft</title>" + "".join(f'<a href="{n}">{n}</a>' for n in names)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-content/updraft/").mock(return_value=httpx.Response(
            200, text=index, headers={"content-type": "text/html"}))
        m.get(f"{BASE}/wp-content/ai1wm-backups/").mock(return_value=httpx.Response(403))
        m.get(f"{BASE}/wp-content/backups/").mock(return_value=httpx.Response(
            200, text="<html>home</html>", headers={"content-type": "text/html"}))
        _catch_all(m)
        ctx = await _run()
    (f,) = ctx.findings
    assert (f.id, f.severity.value) == ("PC-BKP-003", "HIGH")
    assert f.evidence["archives"].count("\n") == 19 and isinstance(f.evidence["archives"], str)


async def test_progress_reported_and_no_redirect_followed():
    seen: list[tuple[str, int, int]] = []
    opts = ScanOptions(url=BASE)
    ctx = ScanContext(opts, on_progress=lambda *a: seen.append(a))
    ctx.is_wordpress = True
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-config.txt").mock(return_value=httpx.Response(302, headers={"location": f"{BASE}/x"}))
        landing = m.get(f"{BASE}/x").mock(return_value=httpx.Response(200, text=CONFIG))
        _catch_all(m)
        async with PlecostHTTPClient(opts) as http:
            await BackupsModule().run(ctx, http)
    assert not landing.called and ctx.findings == []
    assert seen and seen[-1][0] == "backups" and seen[-1][1] == seen[-1][2]


def test_archive_names_filters_and_caps():
    assert archive_names('<a href="../">up</a><a href="a%20b.zip">x</a><a href="note.txt">n</a>') == ["a b.zip"]
