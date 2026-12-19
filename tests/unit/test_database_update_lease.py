"""Unit tests for the update_db lease lock and db_status."""
from __future__ import annotations

import pytest
from sqlalchemy import select, update

from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base, DbMetadata
from plecost.database.update import LOCK_KEY, _acquire_lease, _release_lease, db_status
from plecost.exceptions import DatabaseLockedError


@pytest.fixture
async def sf(tmp_path):
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'lease.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield make_session_factory(engine)
    await engine.dispose()


async def _lock_row(sf):
    async with sf() as session:
        return (await session.execute(select(DbMetadata).where(DbMetadata.key == LOCK_KEY))).scalar_one_or_none()


async def test_acquire_and_release(sf):
    token = await _acquire_lease(sf)
    assert (await _lock_row(sf)).value == token
    await _release_lease(sf, token)
    assert await _lock_row(sf) is None


async def test_held_lease_raises(sf):
    await _acquire_lease(sf)
    with pytest.raises(DatabaseLockedError):
        await _acquire_lease(sf)


async def test_expired_lease_is_reacquired(sf):
    await _acquire_lease(sf)
    async with sf() as session:
        await session.execute(
            update(DbMetadata).where(DbMetadata.key == LOCK_KEY).values(value="2000-01-01T00:00:00.000000Z")
        )
        await session.commit()
    token = await _acquire_lease(sf)
    assert (await _lock_row(sf)).value == token


async def test_release_does_not_delete_foreign_lease(sf):
    old = await _acquire_lease(sf)
    async with sf() as session:
        await session.execute(
            update(DbMetadata).where(DbMetadata.key == LOCK_KEY).values(value="2999-01-01T00:00:00.000000Z")
        )
        await session.commit()
    await _release_lease(sf, old)
    assert await _lock_row(sf) is not None


async def test_db_status_missing_db(tmp_path):
    path = tmp_path / "nope.db"
    status = await db_status(f"sqlite+aiosqlite:///{path}")
    assert status.available is False
    assert status.vuln_count == 0
    assert status.error
    assert not path.exists()


async def test_db_status_empty_schema_without_tables(tmp_path):
    path = tmp_path / "empty.db"
    path.write_bytes(b"")
    status = await db_status(f"sqlite+aiosqlite:///{path}")
    assert status.available is False
    assert status.error
