"""Readme probes do not follow redirects blindly: plain-permalink WordPress costs <= 3 requests per absent slug."""
from __future__ import annotations

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist
from plecost.models import ScanOptions
from plecost.modules.plugins import _same_site_redirect
from plecost.scanner import Scanner

HOME = '<meta name="generator" content="WordPress 6.4.2" />'
SLUG = "yith-woocommerce-wishlist"
README = "=== YITH ===\nStable tag: 2.2.9\n"


async def _seed(url: str, extra: int) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add(PluginsWordlist(slug=SLUG, active_installs=10))
            s.add_all(PluginsWordlist(slug=f"absent-{i}", active_installs=5) for i in range(extra))
            await s.commit()
    finally:
        await engine.dispose()


def _scan(base: str, url: str):
    return Scanner(ScanOptions(url=base, modules=["fingerprint", "plugins"], db_url=url,
                               module_options={"plugins": {"wporg_check": "false"}})).run()


async def test_plain_permalink_wordpress_costs_at_most_three_requests_per_absent_slug(tmp_path):
    base = "https://wp.test"
    url = f"sqlite+aiosqlite:///{tmp_path / 'p.db'}"
    await _seed(url, extra=20)
    with respx.mock(assert_all_called=False) as m:
        m.get(url__regex=r".*/(readme|README|Readme)\.txt$").mock(side_effect=lambda req: httpx.Response(
            301, headers={"location": str(req.url) + "/"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=HOME))
        result = await _scan(base, url)
        paths = [c.request.url.path for c in m.calls]
    assert result.plugins == []
    for i in range(20):
        assert len([p for p in paths if f"/absent-{i}/" in p]) <= 3


async def test_site_level_redirect_still_detects_plugin(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 's.db'}"
    await _seed(url, extra=0)
    with respx.mock(assert_all_called=False) as m:
        m.get("http://wp.test/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(url__regex=r"http://wp\.test/wp-content/plugins/.*").mock(side_effect=lambda req: httpx.Response(
            301, headers={"location": str(req.url).replace("http://", "https://", 1)}))
        m.get(f"https://wp.test/wp-content/plugins/{SLUG}/").mock(return_value=httpx.Response(403))
        m.get(f"https://wp.test/wp-content/plugins/{SLUG}/readme.txt").mock(
            return_value=httpx.Response(200, text=README))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan("http://wp.test", url)
    assert [(p.slug, p.version) for p in result.plugins] == [(SLUG, "2.2.9")]


@pytest.mark.parametrize("location,expected", [
    ("https://a.test/wp-content/plugins/x/readme.txt/", None),
    ("/wp-content/plugins/x/readme.txt/", None),
    ("/", None),
    ("https://a.test", None),
    (None, None),
    ("https://evil.test/wp-content/plugins/x/readme.txt", None),
    ("https://a.test/wp-content/plugins/x/readme.txt", "https://a.test/wp-content/plugins/x/readme.txt"),
    ("https://www.a.test/wp-content/plugins/x/readme.txt", "https://www.a.test/wp-content/plugins/x/readme.txt"),
])
def test_same_site_redirect(location, expected):
    assert _same_site_redirect("http://a.test/wp-content/plugins/x/readme.txt", location) == expected
