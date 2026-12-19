"""Scan result completeness: CVE DB status, timeouts, coverage, passive mode, external loops."""
from __future__ import annotations

import asyncio
import json
import warnings

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, DbMetadata, PluginsWordlist
from plecost.exceptions import DatabaseNotFoundError
from plecost.models import ScanOptions
from plecost.modules.users import UsersModule
from plecost.modules.waf import WAFModule
from plecost.scanner import Scanner

WP = '<meta name="generator" content="WordPress 6.4.2"/>'


def _missing_db(tmp_path) -> str:
    return f"sqlite+aiosqlite:///{tmp_path / 'missing.db'}"


async def _make_db(tmp_path, with_plugin: bool) -> str:
    path = tmp_path / "cve.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    async with sf() as s:
        if with_plugin:
            s.add(PluginsWordlist(slug="akismet", active_installs=1))
            s.add(DbMetadata(key="last_patch_date", value="2026-01-02"))
        await s.commit()
    await engine.dispose()
    return f"sqlite+aiosqlite:///{path}"


async def test_db_missing_reports_unavailable(tmp_path):
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"], db_url=_missing_db(tmp_path))
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.cve_status == "unavailable"
    assert result.cve_error and "not found" in result.cve_error
    assert result.cve_db_date is None


async def test_require_cve_db_raises_before_scanning(tmp_path):
    opts = ScanOptions(url="https://example.com", db_url=_missing_db(tmp_path), require_cve_db=True)
    async with respx.mock:
        route = respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        with pytest.raises(DatabaseNotFoundError):
            await Scanner(opts).run()
    assert not route.called


async def test_db_ok_and_empty(tmp_path):
    db = await _make_db(tmp_path, with_plugin=True)
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"], db_url=db, require_cve_db=True)
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert (result.cve_status, result.cve_db_date) == ("ok", "2026-01-02")


async def test_db_empty_status(tmp_path):
    db = await _make_db(tmp_path, with_plugin=False)
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"], db_url=db)
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.cve_status == "empty"
    with pytest.raises(DatabaseNotFoundError):
        await Scanner(ScanOptions(url="https://example.com", db_url=db, require_cve_db=True)).run()


async def test_db_url_env_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("PLECOST_DB_URL", await _make_db(tmp_path, with_plugin=True))
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"])
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.cve_status == "ok"


async def test_module_timeout_marks_timed_out_and_keeps_other_findings(tmp_path, monkeypatch):
    async def hang(self, ctx, http):
        await asyncio.sleep(10)

    monkeypatch.setattr(UsersModule, "run", hang)
    opts = ScanOptions(
        url="https://example.com", modules=["fingerprint", "users"],
        db_url=_missing_db(tmp_path), module_timeout=0.2,
    )
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.coverage["users"].status == "timed_out"
    assert result.coverage["fingerprint"].status == "completed"
    assert any(f.id == "PC-WP-001" for f in result.findings)
    assert [e.kind for e in result.errors] == ["timeout"]
    assert not result.timed_out


async def test_failing_module_is_recorded_and_does_not_hang(tmp_path, monkeypatch):
    async def boom(self, ctx, http):
        raise ValueError("boom")

    monkeypatch.setattr(WAFModule, "run", boom)
    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "waf"], db_url=_missing_db(tmp_path))
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await asyncio.wait_for(Scanner(opts).run(), 10)
    assert result.coverage["waf"].status == "failed"
    assert result.errors[0].module == "waf" and "boom" in result.errors[0].error
    assert result.coverage["users"].status == "skipped"


async def test_total_timeout_returns_partial_result(tmp_path, monkeypatch):
    async def hang(self, ctx, http):
        await asyncio.sleep(10)

    monkeypatch.setattr(UsersModule, "run", hang)
    opts = ScanOptions(
        url="https://example.com", modules=["fingerprint", "users"],
        db_url=_missing_db(tmp_path), total_timeout=0.5,
    )
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.timed_out is True
    assert result.coverage["users"].status == "timed_out"
    assert any(f.id == "PC-WP-001" for f in result.findings)


def test_external_loop_twice_without_warnings(tmp_path):
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"], db_url=_missing_db(tmp_path))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for _ in range(2):
            loop = asyncio.new_event_loop()
            with respx.mock:
                respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
                result = loop.run_until_complete(Scanner(opts).run())
            loop.close()
            assert result.is_wordpress


def test_run_sync_and_to_dict_roundtrip(tmp_path):
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"], db_url=_missing_db(tmp_path))
    with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = Scanner(opts).run_sync()
    data = json.loads(json.dumps(result.to_dict()))
    assert data["cve_status"] == "unavailable"
    assert data["coverage"]["fingerprint"]["status"] == "completed"
    assert isinstance(data["timestamp"], str)


async def test_run_sync_inside_loop_raises(tmp_path):
    with pytest.raises(RuntimeError, match="running event loop"):
        Scanner(ScanOptions(url="https://example.com")).run_sync()


async def test_passive_only_skips_active_modules(tmp_path):
    opts = ScanOptions(url="https://example.com", passive_only=True, db_url=_missing_db(tmp_path))
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=WP))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(opts).run()
        requested = {c.request.url.path for c in respx.calls}
    for name in ("users", "xmlrpc", "rest_api", "misconfigs", "webshells", "brute_force", "magecart"):
        assert result.coverage[name].status == "skipped"
    assert "/" in requested
    assert not requested & {"/xmlrpc.php", "/wp-config.php", "/wp-json/wp/v2/users"}


async def test_outdated_and_abandoned_from_local_db(tmp_path):
    """Real Scanner(opts).run(): latest_version/last_updated in the SQLite DB drive the Plugin flags."""
    path = tmp_path / "meta.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    async with sf() as s:
        s.add(PluginsWordlist(slug="akismet", active_installs=5, latest_version="5.3", last_updated="2019-01-01 1:00pm GMT"))
        s.add(PluginsWordlist(slug="fresh", active_installs=4, latest_version="1.0", last_updated="2999-01-01"))
        await s.commit()
    await engine.dispose()
    html = (WP + '<script src="/wp-content/plugins/akismet/a.js?ver=5.0.0"></script>'
            '<script src="/wp-content/plugins/fresh/a.js?ver=1.0"></script>')
    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "plugins"],
                       db_url=f"sqlite+aiosqlite:///{path}")
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=html))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(opts).run()
    by = {p.slug: p for p in result.plugins}
    assert (by["akismet"].outdated, by["akismet"].abandoned, by["akismet"].latest_version) == (True, True, "5.3")
    assert (by["fresh"].outdated, by["fresh"].abandoned) == (False, False)
    assert result.coverage["plugins"].checked == 2
