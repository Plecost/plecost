"""CISA KEV download: cisa.gov first, GitHub mirror when it fails, WARNING (no crash) when both fail."""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from plecost.database import update
from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base

PRIMARY, MIRROR = update.KEV_URLS
BODY = {"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}


@pytest.fixture
async def sf(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'k.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield make_session_factory(engine)
    await engine.dispose()


@respx.mock
async def test_primary_403_uses_mirror(sf: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture) -> None:
    respx.get(PRIMARY).mock(return_value=httpx.Response(403))
    mirror = respx.get(MIRROR).mock(return_value=httpx.Response(200, json=BODY))
    with caplog.at_level(logging.WARNING):
        await update._sync_cisa_kev(sf)
    assert mirror.call_count == 1
    assert mirror.calls[0].request.headers["user-agent"].startswith("plecost/")
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


@respx.mock
async def test_both_fail_warns_and_continues(sf: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture) -> None:
    respx.get(PRIMARY).mock(return_value=httpx.Response(403))
    respx.get(MIRROR).mock(return_value=httpx.Response(500))
    with caplog.at_level(logging.WARNING):
        await update._sync_cisa_kev(sf)
    assert any("CISA KEV sync failed" in r.getMessage() for r in caplog.records)


@respx.mock
async def test_primary_ok_skips_mirror(sf: async_sessionmaker[AsyncSession]) -> None:
    respx.get(PRIMARY).mock(return_value=httpx.Response(200, json=BODY))
    mirror = respx.get(MIRROR).mock(return_value=httpx.Response(200, json=BODY))
    await update._sync_cisa_kev(sf)
    assert mirror.call_count == 0
