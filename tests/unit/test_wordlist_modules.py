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
from plecost.modules.supply_chain import compromised_slugs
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
        if mod_cls is PluginsModule:  # directory-first probes: the directory request itself fails
            respx.get("https://example.com/wp-content/plugins/__plecost_probe__/").mock(return_value=httpx.Response(404))
            respx.get("https://example.com/wp-content/plugins/gone/").mock(return_value=httpx.Response(404))
            respx.get("https://example.com/wp-content/plugins/boom/").mock(side_effect=httpx.ConnectError("x"))
            respx.get("https://example.com/wp-content/plugins/timeout/").mock(side_effect=httpx.ReadTimeout("t"))
        for slug in compromised_slugs():  # premium oracle probes (plugins only) are not under test here
            respx.route(url__regex=rf".*/plugins/{slug}/.*").mock(return_value=httpx.Response(404))
        respx.route(url__regex=r"https://example\.com/(wp-json|\?rest_route).*").mock(return_value=httpx.Response(404))  # REST namespace discovery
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


async def _passive_versions(mod_cls, html: str, wp_version: str | None = None) -> dict[str, str | None]:
    ctx = _ctx(passive_only=True, **{"module_options": {"plugins": {"wporg_check": "false"}}})
    ctx.wordpress_version = wp_version
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=html))
        async with PlecostHTTPClient(ctx.opts) as http:
            await mod_cls().run(ctx, http)
    return {x.slug: x.version for x in ctx.plugins + ctx.themes}


def _tag(kind: str, slug: str, query: str = "") -> str:
    return f'<link href="/wp-content/{kind}/{slug}/a.css{query}">'


@pytest.mark.parametrize("mod_cls,kind", [(PluginsModule, "plugins"), (ThemesModule, "themes")])
@pytest.mark.parametrize(("html_ver", "wp", "expected"), [
    ("?ver=1a2b3c", None, None),        # hash cache-buster: no leading digits
    ("?ver=123456789", None, None),     # long numeric hash
    ("?ver=6.6", "6.6", None),          # WordPress default for unversioned assets
    ("?ver=5.3.1", "6.6", "5.3.1"),     # real version
    ("?ver=5.3.1.7", None, "5.3.1.7"),
])
async def test_passive_qver_rules(mod_cls, kind, html_ver, wp, expected):
    got = await _passive_versions(mod_cls, _tag(kind, "foo", html_ver), wp)
    assert got == {"foo": expected}


@pytest.mark.parametrize("mod_cls,kind", [(PluginsModule, "plugins"), (ThemesModule, "themes")])
async def test_passive_qver_equal_to_wp_includes_asset_version_dropped(mod_cls, kind):
    html = '<script src="/wp-includes/js/jquery.js?ver=6.4.2"></script>' + _tag(kind, "foo", "?ver=6.4.2")
    assert await _passive_versions(mod_cls, html, None) == {"foo": None}


@pytest.mark.parametrize("mod_cls,kind", [(PluginsModule, "plugins"), (ThemesModule, "themes")])
async def test_qver_taken_only_from_the_same_url(mod_cls, kind):
    html = _tag(kind, "first") + _tag(kind, "second", "?ver=9.9")
    assert await _passive_versions(mod_cls, html) == {"first": None, "second": "9.9"}


async def test_premium_slug_never_versioned_from_qver():
    slug = compromised_slugs()[0]
    assert await _passive_versions(PluginsModule, _tag("plugins", slug, "?ver=3.5.1.35")) == {slug: None}


async def test_html_slugs_capped_at_200_readme_probes():
    ctx = _ctx(**{"module_options": {"plugins": {"wporg_check": "false"}}})
    html = "".join(_tag("plugins", f"s{i}") for i in range(10_000))
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=html))
        route = respx.route(url__regex=r".*/s\d+/readme\.txt").mock(return_value=httpx.Response(404))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        async with PlecostHTTPClient(ctx.opts) as http:
            await PluginsModule().run(ctx, http)
    assert route.call_count <= 200 and len(ctx.plugins) == 200
    assert any("beyond the cap" in e.error for e in ctx.errors)


async def test_wporg_calls_capped_and_errors_bounded():
    ctx = _ctx(passive_only=True)
    html = "".join(_tag("plugins", f"s{i}") for i in range(300))
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=html))
        api = respx.get("https://api.wordpress.org/plugins/info/1.2/").mock(side_effect=httpx.ConnectError("x"))
        async with PlecostHTTPClient(ctx.opts) as http:
            await PluginsModule().run(ctx, http)
    assert api.call_count <= 100
    assert sum(1 for e in ctx.errors if e.target.startswith("wordpress.org")) <= 11  # 10 + the cap notice
