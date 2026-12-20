"""Request volume tuning through the library API (no CLI): wordlist size, explicit slugs, per-module counts."""
from __future__ import annotations

from typing import Any

import httpx
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist
from plecost.models import ScanOptions, ScanResult
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'


async def _seed(url: str, n: int = 10) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add_all(PluginsWordlist(slug=f"plug-{i}", active_installs=100 - i) for i in range(n))
            await s.commit()
    finally:
        await engine.dispose()


async def _run(db: str, **kw: Any) -> tuple[ScanResult, list[str]]:
    opts = ScanOptions(url=BASE, db_url=db, module_options={"plugins": {"wporg_check": "false"}}, **kw)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(opts).run()
        slugs = []
        for c in m.calls:
            parts = c.request.url.path.split("/")
            if len(parts) > 3 and parts[1:3] == ["wp-content", "plugins"] and parts[3] not in slugs:
                slugs.append(parts[3])
    return result, slugs


async def test_plugins_n_in_deep_checks_exactly_n(tmp_path):
    db = f"sqlite+aiosqlite:///{tmp_path / 'a.db'}"
    await _seed(db)
    _, slugs = await _run(db, modules=["fingerprint", "plugins"], deep=True, plugin_wordlist_size=3)
    assert [x for x in slugs if x.startswith("plug-")] == ["plug-0", "plug-1", "plug-2"]  # control/oracle probes aside


async def test_plugin_slugs_replace_the_wordlist_in_order(tmp_path):
    db = f"sqlite+aiosqlite:///{tmp_path / 'b.db'}"
    await _seed(db)
    _, slugs = await _run(db, modules=["fingerprint", "plugins"], deep=True, plugin_slugs=["zeta", "alpha"])
    assert [x for x in slugs if x in ("zeta", "alpha") or x.startswith("plug-")] == ["zeta", "alpha"]


async def test_plugin_slugs_work_without_a_database(tmp_path):
    _, slugs = await _run(f"sqlite+aiosqlite:///{tmp_path / 'missing.db'}", modules=["fingerprint", "plugins"],
                          plugin_slugs=["only-one"])
    assert "only-one" in slugs


async def test_requests_by_module_sums_to_total_and_attributes_concurrent_modules(tmp_path):
    db = f"sqlite+aiosqlite:///{tmp_path / 'c.db'}"
    await _seed(db)
    opts = ScanOptions(url=BASE, db_url=db, modules=["fingerprint", "plugins", "themes", "xmlrpc"],
                       plugin_slugs=["a", "b", "c", "d", "e"], theme_slugs=["t1"],
                       module_options={"plugins": {"wporg_check": "false"}})
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(opts).run()
        total = len(m.calls)
        plugin_calls = sum(1 for c in m.calls if "/wp-content/plugins/" in c.request.url.path)
        theme_calls = sum(1 for c in m.calls if "/wp-content/themes/" in c.request.url.path)
    by = result.requests_by_module
    assert sum(by.values()) == total
    assert by["plugins"] >= plugin_calls >= 5 and by["themes"] >= theme_calls >= 1
    assert by["plugins"] > by["themes"]  # plugins ran concurrently with themes but is not billed for them
    assert by.get("xmlrpc", 0) >= 1 and by.get("core", 0) + by.get("pre-flight", 0) >= 1
    assert result.to_dict()["requests_by_module"] == by


async def test_library_tuning_fields_together(tmp_path):
    """Deep scan of 3 plugins at 5 req/s, only plugin modules, with a timeout: all from ScanOptions."""
    db = f"sqlite+aiosqlite:///{tmp_path / 'd.db'}"
    await _seed(db)
    result, slugs = await _run(db, deep=True, plugin_wordlist_size=3, rate_limit=500.0, concurrency=2,
                               modules=["fingerprint", "plugins", "xmlrpc"], skip_modules=["xmlrpc"], total_timeout=60.0)
    assert [x for x in slugs if x.startswith("plug-")] == ["plug-0", "plug-1", "plug-2"]
    assert not result.timed_out and "xmlrpc" not in result.requests_by_module
