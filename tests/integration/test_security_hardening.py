"""Integration: failing flush aborts update_db, old-schema scans never write, timeouts, huge versions."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os

import httpx
import pytest
import respx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from plecost.database import downloader as dl
from plecost.database import patch_applier
from plecost.database.engine import make_engine
from plecost.database.models import Base, PluginsWordlist
from plecost.database.update import _apply_pg_migrations, db_status, update_db
from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.exceptions import DatabaseUpdateError
from plecost.models import ScanOptions
from plecost.modules.plugins import PluginsModule
from plecost.scanner import Scanner

PG_URL = os.environ.get("PLECOST_TEST_PG_URL")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
WP = '<meta name="generator" content="WordPress 6.4.2"/>'


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _mock_github(router, full: bytes, index: bytes) -> None:
    router.get(dl.INDEX_CHECKSUM_URL).mock(return_value=httpx.Response(200, text=_sha(index)))
    router.get(dl.INDEX_URL).mock(return_value=httpx.Response(200, content=index))
    router.get(dl.FULL_CHECKSUM_URL).mock(return_value=httpx.Response(200, text=_sha(full)))
    router.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=full))
    router.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))


async def test_failing_flush_aborts_update_then_rerun_succeeds(tmp_path, monkeypatch):
    rec = {"cve_id": "CVE-2026-0001", "software_type": "plugin", "slug": "akismet", "severity": "HIGH", "title": "t"}
    full = json.dumps({"date": "2026-01-01", "upsert": [rec], "delete": []}).encode()
    index = json.dumps({"patches": []}).encode()
    url = f"sqlite+aiosqlite:///{tmp_path / 'f.db'}"
    monkeypatch.setattr(patch_applier, "UPSERT_BATCH_SIZE", 1)
    real_flush = AsyncSession.flush
    state = {"fail": True}

    async def flaky(self, objects=None):
        if state["fail"]:
            raise RuntimeError("simulated flush failure")
        await real_flush(self, objects)

    monkeypatch.setattr(AsyncSession, "flush", flaky)
    async with respx.mock(assert_all_called=False) as router:
        _mock_github(router, full, index)
        with pytest.raises(DatabaseUpdateError):
            await update_db(url)
        status = await db_status(url)
        assert status.last_patch_date is None and status.index_checksum is None and status.vuln_count == 0
        state["fail"] = False
        res = await update_db(url)  # lease was released; retry applies everything
    assert res.updated and res.upserted == 1 and res.last_patch_date == "2026-01-01"


async def test_scan_on_old_schema_does_not_write_and_reports_hint(tmp_path):
    path = tmp_path / "old.db"
    engine = make_engine(f"sqlite+aiosqlite:///{path}")  # same WAL setup real DBs get
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as s:
        s.add(PluginsWordlist(slug="akismet", active_installs=1))
        await s.commit()
    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE normalized_vulns DROP COLUMN kev"))
        await conn.execute(text("ALTER TABLE plugins_wordlist DROP COLUMN latest_version"))
    await engine.dispose()
    before = (path.read_bytes(), path.stat().st_mtime_ns)

    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "plugins"], db_url=f"sqlite+aiosqlite:///{path}")
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.cve_error and "update-db" in result.cve_error
    assert result.is_wordpress
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


async def test_scan_redacts_db_url_credentials(monkeypatch):
    opts = ScanOptions(url="https://example.com", modules=["fingerprint"],
                       db_url="postgresql+asyncpg://scanner:topsecret@127.0.0.1:1/none")
    async with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert result.cve_status == "unavailable"
    assert "topsecret" not in (result.cve_error or "")


async def test_internal_timeout_is_not_a_total_timeout(tmp_path, monkeypatch):
    async def boom(self, ctx, scheduler):
        raise TimeoutError("internal")

    monkeypatch.setattr(Scanner, "_scan", boom)
    opts = ScanOptions(url="https://example.com", db_url=f"sqlite+aiosqlite:///{tmp_path / 'm.db'}", total_timeout=30)
    with pytest.raises(TimeoutError):
        await Scanner(opts).run()


async def test_total_timeout_still_marks_timed_out(tmp_path, monkeypatch):
    async def hang(self, ctx, scheduler):
        await asyncio.sleep(10)

    monkeypatch.setattr(Scanner, "_scan", hang)
    opts = ScanOptions(url="https://example.com", db_url=f"sqlite+aiosqlite:///{tmp_path / 'm.db'}", total_timeout=0.2)
    assert (await Scanner(opts).run()).timed_out is True


async def test_plugins_module_completes_with_huge_version_in_target():
    ctx = ScanContext(ScanOptions(url="https://example.com"))
    ctx.is_wordpress = True
    readme = "=== Hello ===\nStable tag: 1." + "1" * 5000 + "\n"
    async with respx.mock(assert_all_called=False) as router:
        router.get("https://example.com/").mock(return_value=httpx.Response(200, text=""))
        router.get("https://example.com/wp-content/plugins/hello/readme.txt").mock(return_value=httpx.Response(200, text=readme))
        router.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        async with PlecostHTTPClient(ctx.opts) as http:
            await PluginsModule(wordlist=["hello"]).run(ctx, http)
    assert ctx.coverage["plugins"].checked == 1 and ctx.coverage["plugins"].failed == 0


@pytest.mark.skipif(not PG_URL, reason="PLECOST_TEST_PG_URL not set")
async def test_pg_migrations_only_alter_when_column_missing():
    assert PG_URL is not None
    engine = make_engine(PG_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    statements: list[str] = []
    from sqlalchemy import event

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _rec(conn, cursor, statement, *a):
        statements.append(statement)

    try:
        async with engine.begin() as conn:
            await _apply_pg_migrations(conn)
        assert not any("ALTER TABLE" in s for s in statements)  # nothing missing -> no DDL, no lock
        async with engine.begin() as conn:
            await conn.execute(text("ALTER TABLE normalized_vulns DROP COLUMN kev"))
        statements.clear()
        async with engine.begin() as conn:
            await _apply_pg_migrations(conn)
        assert any("lock_timeout" in s for s in statements)
        assert any("ALTER TABLE normalized_vulns ADD COLUMN IF NOT EXISTS kev" in s for s in statements)
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()
