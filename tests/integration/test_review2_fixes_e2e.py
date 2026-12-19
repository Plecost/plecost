"""Security review 2 fixes through a real Scanner.run(): users cap, checksums on static files, themes cap."""
from __future__ import annotations

import hashlib
import time

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'
CHECKSUMS = "https://api.wordpress.org/core/checksums/1.0/?version=6.4.2&locale=en_US"


async def test_rest_user_list_is_capped_and_fast():
    users = [{"id": i, "slug": f"a{i}", "name": "x", "link": ""} for i in range(20000)]
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-json/wp/v2/users?per_page=100&page=1").mock(
            return_value=httpx.Response(200, json=users, headers={"X-WP-TotalPages": "1"}))
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        start = time.monotonic()
        result = await Scanner(ScanOptions(url=BASE, modules=["fingerprint", "users"])).run()
    assert time.monotonic() - start < 5
    assert len(result.users) == 1000
    assert any("capped at 1000" in e.error for e in result.errors)


async def _checksum_scan(files: dict[str, bytes], served: dict[str, bytes]):
    sums = {p: hashlib.md5(c).hexdigest() for p, c in files.items()}
    with respx.mock(assert_all_called=False) as m:
        m.get(CHECKSUMS).mock(return_value=httpx.Response(200, json={"checksums": sums}))
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        for path, body in served.items():
            m.get(f"{BASE}/{path}").mock(return_value=httpx.Response(200, content=body))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        opts = ScanOptions(url=BASE, modules=["fingerprint", "webshells"], credentials=("a", "b"))
        result = await Scanner(opts).run()
        urls = [str(c.request.url) for c in m.calls]
    return result, urls


async def test_served_php_core_file_is_not_flagged_and_cron_is_not_hit():
    php = {p: b"<?php // source" for p in ("index.php", "wp-cron.php", "wp-admin/admin-ajax.php", "wp-admin/admin-post.php")}
    result, urls = await _checksum_scan(php, {p: b"" for p in php})
    assert not any(f.id == "PC-WSH-250" for f in result.findings)
    assert not any(u.endswith(("wp-cron.php", "admin-ajax.php", "admin-post.php")) for u in urls)


async def test_modified_static_core_file_is_flagged_high():
    path = "wp-includes/js/jquery/jquery.js"
    result, _ = await _checksum_scan({path: b"original"}, {path: b"original;evil()"})
    hits = [f for f in result.findings if f.id == "PC-WSH-250"]
    assert [f.evidence["file"] for f in hits] == [path]
    assert hits[0].severity.name == "HIGH"


async def test_theme_paths_from_homepage_are_capped():
    home = HOME + "".join(f'<link href="/wp-content/themes/t{i}/s.css">' for i in range(500))
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=home))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(ScanOptions(url=BASE, modules=["fingerprint", "themes"])).run()
        style_calls = [c for c in m.calls if str(c.request.url).endswith("/style.css")]
    assert len(result.themes) == 50
    assert len(style_calls) <= 50 + 60  # capped passive fetches plus the fast-mode wordlist, never 500
    assert any("beyond the cap of 50" in e.error for e in result.errors)
