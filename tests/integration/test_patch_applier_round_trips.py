"""apply_patch must cost O(records / batch) statements, not O(records) round trips (PgBouncer latency)."""
from __future__ import annotations

import os
from collections.abc import AsyncGenerator

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from plecost.database.engine import make_engine
from plecost.database.models import Base, MagecartDomain, NormalizedVuln, RejectedCve
from plecost.database.patch_applier import apply_magecart_patch, apply_patch
from plecost.database.patch_types import MagecartPatch, Patch

PG_URL = os.environ.get("PLECOST_TEST_PG_URL")
N = 3000
# 2 batches x (delete + select + flush) + deletes + metadata, with generous headroom
MAX_STATEMENTS = 40


@pytest.fixture(params=["sqlite", "postgresql"])
async def sf(request: pytest.FixtureRequest, tmp_path: object) -> AsyncGenerator[async_sessionmaker[AsyncSession], None]:
    if request.param == "sqlite":
        engine = make_engine(f"sqlite+aiosqlite:///{tmp_path}/rt.db")
    else:
        if not PG_URL:
            pytest.skip("PLECOST_TEST_PG_URL not set")
        engine = make_engine(PG_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


def _patch(n: int, title: str, delete: list[str]) -> Patch:
    return {"date": "2026-01-01", "delete": delete, "upsert": [
        {"cve_id": f"CVE-2026-{i:05d}", "software_type": "plugin", "slug": "p", "severity": "HIGH", "title": title}
        for i in range(n)]}


async def _count(sf: async_sessionmaker[AsyncSession], model: type[Base]) -> int:
    async with sf() as s:
        return int((await s.execute(select(func.count()).select_from(model))).scalar_one())


async def test_statement_count_is_per_batch_not_per_record(sf: async_sessionmaker[AsyncSession]) -> None:
    engine = sf.kw["bind"].sync_engine
    stmts: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _count_stmt(conn, cursor, statement, parameters, context, executemany):
        # sqlite emits one local INSERT..RETURNING per row (no network); PG batches them
        if not (engine.dialect.name == "sqlite" and statement.startswith("INSERT")):
            stmts.append(statement)

    # first apply (inserts) with 2 rejected ids pre-seeded
    async with sf() as s:
        s.add_all([RejectedCve(cve_id="CVE-2026-00001", reason="x", rejected_at="2025-01-01")])
        await s.commit()
    stmts.clear()
    assert await apply_patch(_patch(N, "v1", []), sf) == (N, 0)
    assert len(stmts) <= MAX_STATEMENTS, len(stmts)
    assert await _count(sf, NormalizedVuln) == N
    assert await _count(sf, RejectedCve) == 0

    # second apply (updates) + deletes of existing ids not upserted
    stmts.clear()
    extra = [f"CVE-2026-{i:05d}" for i in range(N, N + 5)]
    first = _patch(N + 5, "v1", [])
    await apply_patch(first, sf)
    p = _patch(N, "v2", extra + extra[:1])  # duplicate delete counted once
    stmts.clear()
    assert await apply_patch(p, sf) == (N, 5)
    assert len(stmts) <= MAX_STATEMENTS, len(stmts)
    async with sf() as s:
        titles = set((await s.execute(select(NormalizedVuln.title).where(NormalizedVuln.slug == "p"))).scalars())
    assert titles == {"v2"}
    assert await _count(sf, RejectedCve) == 5


async def test_magecart_statement_count(sf: async_sessionmaker[AsyncSession]) -> None:
    engine = sf.kw["bind"].sync_engine
    stmts: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _count_stmt(conn, cursor, statement, parameters, context, executemany):
        # sqlite emits one local INSERT..RETURNING per row (no network); PG batches them
        if not (engine.dialect.name == "sqlite" and statement.startswith("INSERT")):
            stmts.append(statement)

    patch: MagecartPatch = {"upserts": [{"domain": f"d{i}.test", "category": "magecart"} for i in range(N)],
                            "deletes": ["d1.test", "d2.test", "missing.test"]}
    assert await apply_magecart_patch(patch, sf) == (N, 2)
    assert len(stmts) <= MAX_STATEMENTS, len(stmts)
    async with sf() as s:
        row = await s.get(MagecartDomain, "d1.test")
        assert row is not None and row.is_active is False
