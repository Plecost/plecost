"""Worker pool, error accounting, passive_only and latest_version metadata for plugins/themes."""
from __future__ import annotations

import asyncio
from datetime import date, timedelta

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist
from plecost.database.store import CVEStore
from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules._wordlist import MAX_ERRORS_PER_MODULE, is_abandoned, is_outdated
from plecost.modules.plugins import PluginsModule
from plecost.modules.themes import ThemesModule


def _ctx(**kw) -> ScanContext:
    c = ScanContext(ScanOptions(url="https://example.com", **kw))
    c.is_wordpress = True
    return c


async def test_worker_pool_bounds_live_tasks():
    ctx = _ctx(concurrency=10)
    peak = 0

    def sample(_req):
        nonlocal peak
        peak = max(peak, len(asyncio.all_tasks()))
        return httpx.Response(404)

    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=sample)
        async with PlecostHTTPClient(ctx.opts) as http:
            await PluginsModule(wordlist=[f"p{i}" for i in range(2000)]).run(ctx, http)
    assert peak < 10 + 15
    assert ctx.coverage["plugins"].checked == 2000


@pytest.mark.parametrize("mod_cls,path", [(PluginsModule, "plugins/{}/readme.txt"), (ThemesModule, "themes/{}/style.css")])
async def test_network_error_is_failure_not_install(mod_cls, path):
    ctx = _ctx()
    name = mod_cls.name
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=""))
        respx.get(f"https://example.com/wp-content/{path.format('__plecost_probe__')}").mock(return_value=httpx.Response(404))
        respx.get(f"https://example.com/wp-content/{path.format('boom')}").mock(side_effect=httpx.ConnectError("x"))
        respx.get(f"https://example.com/wp-content/{path.format('timeout')}").mock(side_effect=httpx.ReadTimeout("t"))
        respx.get(f"https://example.com/wp-content/{path.format('gone')}").mock(return_value=httpx.Response(404))
        async with PlecostHTTPClient(ctx.opts) as http:
            await mod_cls(wordlist=["boom", "timeout", "gone"]).run(ctx, http)
    assert (ctx.plugins or ctx.themes) == []
    assert (ctx.coverage[name].checked, ctx.coverage[name].failed) == (3, 2)
    assert sorted(e.kind for e in ctx.errors) == ["network", "timeout"]


async def test_errors_capped_but_counted():
    ctx = _ctx()
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=""))
        respx.route(url__regex=r".*readme\.txt").mock(side_effect=httpx.ConnectError("x"))
        async with PlecostHTTPClient(ctx.opts) as http:
            await PluginsModule(wordlist=[f"p{i}" for i in range(80)]).run(ctx, http)
    assert len(ctx.errors) == MAX_ERRORS_PER_MODULE
    assert ctx.coverage["plugins"].failed >= 80


@pytest.mark.parametrize("mod_cls", [PluginsModule, ThemesModule])
async def test_passive_only_uses_homepage_and_no_probes(mod_cls):
    ctx = _ctx(passive_only=True)
    html = ('<script src="/wp-content/plugins/akismet/a.js?ver=5.0"></script>'
            '<link href="/wp-content/themes/twenty/style.css?ver=2.1">')
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=html))
        other = respx.route(url__regex=r".*/(readme\.txt|style\.css)$").mock(return_value=httpx.Response(200, text="Stable tag: 9"))
        async with PlecostHTTPClient(ctx.opts) as http:
            await mod_cls(wordlist=["akismet", "twenty"]).run(ctx, http)
    assert not other.called
    assert [p.version for p in ctx.plugins + ctx.themes] == (["5.0"] if mod_cls is PluginsModule else ["2.1"])


def test_outdated_abandoned_helpers():
    assert is_outdated("1.9", "1.10") and not is_outdated("2.0", "1.0") and not is_outdated("x", "1") and not is_outdated(None, "1")
    old = (date.today() - timedelta(days=800)).isoformat() + " 3:00pm GMT"
    assert is_abandoned(old) and not is_abandoned(date.today().isoformat()) and not is_abandoned("") and not is_abandoned("junk")


async def test_store_wordlist_order_and_meta():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    async with sf() as s:
        s.add_all([PluginsWordlist(slug="a", active_installs=1), PluginsWordlist(slug="b", active_installs=9, latest_version="2.0", last_updated="2020-01-01")])
        await s.commit()
    store = CVEStore(sf, engine)
    try:
        assert await store.get_plugins_wordlist() == ["b", "a"]
        assert await store.get_plugins_wordlist(top_n=1) == ["b"]
        assert await store.get_wordlist_meta("plugins", ["b", "zz"]) == {"b": ("2.0", "2020-01-01")}
    finally:
        await store.dispose()


async def test_sqlite_migration_adds_latest_version(tmp_path):
    from sqlalchemy import text

    from plecost.database.update import _apply_sqlite_migrations
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'old.db'}")
    try:
        async with engine.begin() as conn:
            for t in ("plugins_wordlist", "themes_wordlist"):
                await conn.execute(text(f"CREATE TABLE {t} (slug TEXT PRIMARY KEY, last_updated TEXT, active_installs INTEGER)"))
            await _apply_sqlite_migrations(conn)
            await _apply_sqlite_migrations(conn)  # idempotent
            cols = {r[1] for r in (await conn.execute(text("PRAGMA table_info(plugins_wordlist)"))).fetchall()}
        assert "latest_version" in cols
    finally:
        await engine.dispose()
