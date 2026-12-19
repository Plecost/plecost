"""Plugins that ship README.txt (uppercase) are found through a real Scanner.run() on case-sensitive servers."""
from __future__ import annotations

import httpx
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist
from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'
SLUG = "yith-woocommerce-wishlist"


async def _seed(url: str) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add(PluginsWordlist(slug=SLUG, active_installs=10))
            await s.commit()
    finally:
        await engine.dispose()


def _scan(url: str, **kw):
    return Scanner(ScanOptions(url=BASE, modules=["fingerprint", "plugins"], db_url=url,
                               module_options={"plugins": {"wporg_check": "false"}}, **kw)).run()


async def test_uppercase_readme_detected_with_version_fast_and_deep(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'r.db'}"
    await _seed(url)
    for deep in (False, True):
        with respx.mock(assert_all_called=False) as m:
            m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
            m.get(f"{BASE}/wp-content/plugins/{SLUG}/README.txt").mock(
                return_value=httpx.Response(200, text="=== YITH ===\nStable tag: 2.2.9\n"))
            m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
            result = await _scan(url, deep=deep)
        assert [(p.slug, p.version) for p in result.plugins] == [(SLUG, "2.2.9")]


async def test_catch_all_site_reports_nothing(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'c.db'}"
    await _seed(url)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text="<html>home</html>"))
        result = await _scan(url)
    assert result.plugins == []
