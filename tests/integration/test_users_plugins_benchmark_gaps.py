"""Benchmark gaps through a real Scanner.run(): plain-permalink user enumeration and changelog heading parsing."""
from __future__ import annotations

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" /><link href="/wp-content/plugins/quiet-seo/a.css">'


def _scan(modules):
    opts = ScanOptions(url=BASE, modules=modules, plugin_wordlist_size=0,
                       module_options={"plugins": {"wporg_check": "false"}})
    return Scanner(opts).run()


async def test_plain_permalinks_user_found_via_rest_route():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/?rest_route=/wp/v2/users&per_page=100&page=1").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "slug": "admin", "name": "admin", "link": f"{BASE}/?author=1"}]))
        # routes match in order: the bare-URL home route would also match ?rest_route=
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "users"])
    assert [(u.username, u.source) for u in result.users] == [("admin", "rest_api")]
    assert any(f.id == "PC-USR-001" for f in result.findings)


async def test_prose_in_changelog_is_not_taken_as_version():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{BASE}/wp-content/plugins/quiet-seo/changelog.txt").mock(
            return_value=httpx.Response(200, text="5.4 million downloads\n= 3.2.1 =\n- fix\n"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "plugins"])
    assert [(p.slug, p.version) for p in result.plugins] == [("quiet-seo", "3.2.1")]
