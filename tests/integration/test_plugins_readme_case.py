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


async def _seed(url: str, extra: int = 0) -> None:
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


def _scan(url: str, **kw):
    return Scanner(ScanOptions(url=BASE, modules=["fingerprint", "plugins"], db_url=url,
                               module_options={"plugins": {"wporg_check": "false"}}, **kw)).run()


async def test_uppercase_readme_detected_with_version_fast_and_deep(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'r.db'}"
    await _seed(url)
    for deep in (False, True):
        with respx.mock(assert_all_called=False) as m:
            m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
            m.get(f"{BASE}/wp-content/plugins/{SLUG}/").mock(return_value=httpx.Response(403))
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


async def test_directory_first_costs_one_request_per_absent_slug(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'd.db'}"
    await _seed(url, extra=30)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{BASE}/wp-content/plugins/{SLUG}/").mock(return_value=httpx.Response(200, text=""))
        m.get(f"{BASE}/wp-content/plugins/{SLUG}/Readme.txt").mock(
            return_value=httpx.Response(200, text="=== YITH ===\nStable tag: 2.2.9\n"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(url, deep=True)
        paths = [c.request.url.path for c in m.calls]
    assert [(p.slug, p.version) for p in result.plugins] == [(SLUG, "2.2.9")]
    assert sorted(p for p in paths if "/absent-" in p) == sorted(f"/wp-content/plugins/absent-{i}/" for i in range(30))
    assert [p for p in paths if p.startswith(f"/wp-content/plugins/{SLUG}/")] == [
        f"/wp-content/plugins/{SLUG}/", *(f"/wp-content/plugins/{SLUG}/{n}" for n in ("readme.txt", "README.txt", "Readme.txt"))]


async def test_server_that_404s_every_directory_falls_back_to_readme_probes(tmp_path):
    """The HTML shows an installed plugin whose directory answers 404: directories are not a usable signal."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'f.db'}"
    await _seed(url)
    home = HOME + '<script src="/wp-content/plugins/akismet/a.js?ver=5.0"></script>'
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=home))
        m.get(f"{BASE}/wp-content/plugins/{SLUG}/README.txt").mock(
            return_value=httpx.Response(200, text="=== YITH ===\nStable tag: 2.2.9\n"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(url)
    assert {p.slug: p.version for p in result.plugins} == {SLUG: "2.2.9", "akismet": "5.0"}


async def test_catch_all_directories_report_nothing(tmp_path):
    """Every directory answers 403 (WAF): baseline is not 404, so no plugin is invented from directories."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'w.db'}"
    await _seed(url)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*/wp-content/plugins/.*/$").mock(return_value=httpx.Response(403))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(url)
    assert result.plugins == []
