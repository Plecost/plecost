"""EPSS table, parser, store lookup, migrations and exploit_refs round trip."""
from __future__ import annotations

import gzip
import json

import httpx
import pytest
import respx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database import update as upd
from plecost.database.models import Base, DbMetadata, EpssScore, NormalizedVuln
from plecost.database.patch_applier import apply_patch
from plecost.database.store import CVEStore
from plecost.database.update import _apply_sqlite_migrations, _parse_epss, _sync_epss

CSV = (
    "#model_version:v2025.03.14,score_date:2025-03-14T12:55:00Z\n"
    "cve,epss,percentile\nCVE-2024-1,0.5,0.9\nCVE-2024-2,0.01,0.1\nCVE-9999-9,0.7,0.99\nbad,x,y\n"
).encode()


@pytest.fixture
async def sf(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'e.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


def test_parse_keeps_only_wanted_and_reads_header():
    scores, date, model = _parse_epss(gzip.compress(CSV), {"CVE-2024-1", "CVE-2024-2"})
    assert scores == {"CVE-2024-1": 0.5, "CVE-2024-2": 0.01}
    assert (date, model) == ("2025-03-14T12:55:00Z", "v2025.03.14")


def test_parse_line_cap(monkeypatch):
    monkeypatch.setattr(upd, "_EPSS_MAX_LINES", 3)
    scores, _, _ = _parse_epss(gzip.compress(CSV), {"CVE-2024-1", "CVE-2024-2"})
    assert scores == {"CVE-2024-1": 0.5}  # lines: header comment, column header, first row


async def _seed(sf):
    async with sf() as s:
        s.add_all(NormalizedVuln(cve_id=c, software_type="plugin", slug="x") for c in ("CVE-2024-1", "CVE-2024-2"))
        await s.commit()


@respx.mock
async def test_sync_epss_replaces_table_and_stores_metadata(sf):
    await _seed(sf)
    async with sf() as s:
        s.add(EpssScore(cve_id="CVE-OLD", epss=0.1))
        await s.commit()
    respx.get(upd.EPSS_URL).mock(return_value=httpx.Response(200, content=gzip.compress(CSV)))
    await _sync_epss(sf)
    store = CVEStore(sf)
    assert await store.get_epss(["CVE-2024-1", "CVE-2024-2", "CVE-OLD", "CVE-9999-9"]) == {
        "CVE-2024-1": 0.5, "CVE-2024-2": 0.01}
    async with sf() as s:
        assert (await s.get(DbMetadata, "epss_score_date")).value == "2025-03-14T12:55:00Z"
        assert (await s.get(DbMetadata, "epss_model_version")).value == "v2025.03.14"


@respx.mock
async def test_sync_epss_failures_never_raise_and_keep_table(sf, monkeypatch):
    await _seed(sf)
    async with sf() as s:
        s.add(EpssScore(cve_id="CVE-2024-1", epss=0.3))
        await s.commit()
    respx.get(upd.EPSS_URL).mock(return_value=httpx.Response(500))
    await _sync_epss(sf)
    respx.get(upd.EPSS_URL).mock(return_value=httpx.Response(200, content=b"x" * 2000))
    monkeypatch.setattr(upd, "_EPSS_MAX_BYTES", 1000)  # over the cap
    await _sync_epss(sf)
    respx.get(upd.EPSS_URL).mock(return_value=httpx.Response(200, content=b"not gzip"))
    monkeypatch.setattr(upd, "_EPSS_MAX_BYTES", 10 * 1024 * 1024)
    await _sync_epss(sf)
    assert await CVEStore(sf).get_epss(["CVE-2024-1"]) == {"CVE-2024-1": 0.3}


async def test_get_epss_without_table_and_batches(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'n.db'}")
    store = CVEStore(async_sessionmaker(engine, expire_on_commit=False), engine=engine)
    try:
        assert await store.get_epss(["CVE-1"]) == {}  # table absent, schema not checked
        assert "epss_scores.epss" in await store.check_schema()
        assert await store.get_epss(["CVE-1"]) == {}
    finally:
        await engine.dispose()


async def test_get_epss_over_500_ids(sf):
    async with sf() as s:
        s.add_all(EpssScore(cve_id=f"CVE-2024-{i}", epss=i / 2000) for i in range(1200))
        await s.commit()
    got = await CVEStore(sf).get_epss([f"CVE-2024-{i}" for i in range(1300)])
    assert len(got) == 1200 and got["CVE-2024-7"] == 7 / 2000


async def test_exploit_refs_round_trip_and_filter(sf):
    rec = {"cve_id": "CVE-2024-1", "software_type": "plugin", "slug": "x", "version_end_excl": "2.0",
           "exploit_refs": ["https://e.test/1", "javascript:alert(1)", "http://e.test/2"] + ["https://e.test/x"] * 6}
    await apply_patch({"date": "2026-01-01", "upsert": [rec], "delete": []}, sf)
    found = await CVEStore(sf).find("plugin", "x", "1.0")
    assert found[0].exploit_refs == ["https://e.test/1", "http://e.test/2"] + ["https://e.test/x"] * 3


async def test_migration_adds_exploit_refs_and_reports_it(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'old.db'}")
    try:
        async with engine.begin() as conn:
            await conn.execute(text("CREATE TABLE normalized_vulns (id INTEGER PRIMARY KEY, kev BOOLEAN)"))
            assert "normalized_vulns.exploit_refs_json" in await _apply_sqlite_migrations(conn)
            assert await _apply_sqlite_migrations(conn) == []  # idempotent
        store = CVEStore(async_sessionmaker(engine), engine=engine)
        assert "epss_scores.epss" in await store.check_schema()
    finally:
        await engine.dispose()


def test_json_unused():
    assert json.loads("[]") == []
