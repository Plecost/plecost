"""Hardening of the shared CVE DB paths: huge versions, downloader pinning, lease, redaction, chunking."""
from __future__ import annotations

import hashlib

import httpx
import pytest
import respx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database import downloader as dl
from plecost.database import update as upd
from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base, DbMetadata, PluginsWordlist
from plecost.database.store import CVEStore
from plecost.engine.context import ScanContext
from plecost.exceptions import DatabaseLockedError
from plecost.models import ScanOptions
from plecost.modules._wordlist import is_outdated, load_meta
from plecost.scanner import _redact

HUGE = "1." + "1" * 5000


def test_is_outdated_survives_huge_version():
    assert is_outdated(HUGE, "2.0") is False
    assert is_outdated("1.0", HUGE) is False


async def test_store_find_survives_huge_version():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    store = CVEStore(async_sessionmaker(engine, expire_on_commit=False), engine=engine)
    assert await store.find("plugin", "x", HUGE) == []
    await engine.dispose()


# --- downloader -------------------------------------------------------------

GOOD_URL = "https://github.com/Plecost/plecost-db/releases/download/db-patches/patch-1.json"


@pytest.mark.parametrize("url", [
    "http://github.com/Plecost/plecost-db/releases/download/db-patches/p.json",
    "https://evil.example.com/p.json",
    "https://github.com.evil.example.com/p.json",
])
async def test_download_patch_refuses_foreign_urls_and_never_sends_token(url):
    async with respx.mock(assert_all_called=False) as router:
        route = router.route(url__regex=r".*").mock(return_value=httpx.Response(200, content=b"{}"))
        with pytest.raises(ValueError, match="Refusing"):
            await dl.download_patch(url, "x", token="ghp_secret")
    assert not route.called


async def test_redirect_to_foreign_host_is_refused_and_token_not_forwarded():
    async with respx.mock(assert_all_called=False) as router:
        router.get(GOOD_URL).mock(return_value=httpx.Response(302, headers={"location": "https://evil.example.com/x"}))
        evil = router.get("https://evil.example.com/x").mock(return_value=httpx.Response(200, content=b"{}"))
        with pytest.raises(ValueError, match="Refusing"):
            await dl.download_patch(GOOD_URL, "x", token="ghp_secret")
    assert not evil.called


async def test_redirect_to_github_asset_host_is_allowed_without_token():
    body = b'{"date": "2026-01-01", "upsert": [], "delete": []}'
    asset = "https://release-assets.githubusercontent.com/a/b"
    async with respx.mock(assert_all_called=False) as router:
        router.get(GOOD_URL).mock(return_value=httpx.Response(302, headers={"location": asset}))
        hop = router.get(asset).mock(return_value=httpx.Response(200, content=body))
        patch = await dl.download_patch(GOOD_URL, hashlib.sha256(body).hexdigest(), token="ghp_secret")
    assert patch["date"] == "2026-01-01"
    assert "authorization" not in hop.calls[0].request.headers  # httpx drops it cross-origin


async def test_token_sent_to_github_host():
    body = b"{}"
    async with respx.mock(assert_all_called=False) as router:
        route = router.get(GOOD_URL).mock(return_value=httpx.Response(200, content=body))
        await dl.download_patch(GOOD_URL, hashlib.sha256(body).hexdigest(), token="ghp_secret")
    assert route.calls[0].request.headers["authorization"] == "Bearer ghp_secret"


async def test_oversize_by_content_length_and_by_stream_refused(monkeypatch):
    monkeypatch.setattr(dl, "MAX_PATCH_BYTES", 100)
    async with respx.mock(assert_all_called=False) as router:
        router.get(GOOD_URL).mock(return_value=httpx.Response(200, content=b"x" * 500))
        with pytest.raises(ValueError, match="too large|size limit"):
            await dl.download_patch(GOOD_URL, "x")
    # no declared length: chunked body over the limit is cut off while streaming
    async def gen():
        for _ in range(10):
            yield b"x" * 50

    async with respx.mock(assert_all_called=False) as router:
        router.get(GOOD_URL).mock(return_value=httpx.Response(200, content=gen()))
        with pytest.raises(ValueError, match="size limit"):
            await dl.download_patch(GOOD_URL, "x")


async def test_full_json_oversize_refused_and_file_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(dl, "MAX_FULL_BYTES", 100)
    dest = tmp_path / "full.json"
    async with respx.mock(assert_all_called=False) as router:
        router.get(dl.FULL_CHECKSUM_URL).mock(return_value=httpx.Response(200, text="abc"))
        router.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=b"x" * 500))
        with pytest.raises(ValueError):
            await dl.download_full_json(dest)
    assert not dest.exists()


# --- lease ------------------------------------------------------------------

@pytest.fixture
async def sf(tmp_path):
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'l.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield make_session_factory(engine)
    await engine.dispose()


async def _lock_value(sf):
    async with sf() as s:
        row = (await s.execute(select(DbMetadata).where(DbMetadata.key == upd.LOCK_KEY))).scalar_one_or_none()
        return row.value if row else None


async def test_refresh_extends_own_lease_and_lost_lease_raises(sf):
    lease = upd._Lease(sf, await upd._acquire_lease(sf))
    async with sf() as s:  # age it so a refresh is observable
        await s.execute(update(DbMetadata).where(DbMetadata.key == upd.LOCK_KEY).values(value="2999-01-01T00:00:00.000000Z"))
        await s.commit()
    lease.expiry = "2999-01-01T00:00:00.000000Z"
    old = lease.expiry
    await lease.refresh()
    assert lease.expiry != old and await _lock_value(sf) == lease.expiry
    lease.expiry = "stale"
    with pytest.raises(DatabaseLockedError):
        await lease.refresh()


async def test_safe_release_never_raises(sf, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("db gone")

    monkeypatch.setattr(upd, "_release_lease", boom)
    await upd._safe_release(sf, "x")  # must not raise


async def test_sqlite_locked_maps_to_database_locked(sf):
    from sqlalchemy.exc import OperationalError

    class Boom:
        def __call__(self):
            return self

        async def __aenter__(self):
            raise OperationalError("stmt", {}, Exception("database is locked"))

        async def __aexit__(self, *a):
            return False

    with pytest.raises(DatabaseLockedError):
        await upd._acquire_lease(Boom())  # type: ignore[arg-type]


# --- redaction --------------------------------------------------------------

def test_redact_masks_url_password():
    out = _redact("could not connect to postgresql+asyncpg://user:s3cret@db:5432/x")
    assert "s3cret" not in out and "user:***@db" in out
    assert _redact("no creds here") == "no creds here"


# --- load_meta --------------------------------------------------------------

async def test_get_wordlist_meta_chunks_2000_slugs():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    slugs = [f"p{i}" for i in range(2000)]
    async with maker() as s:
        s.add_all([PluginsWordlist(slug=x, active_installs=1, latest_version="2.0", last_updated="2026-01-01") for x in slugs])
        await s.commit()
    store = CVEStore(maker, engine=engine)
    meta = await load_meta(ScanContext(ScanOptions(url="https://e.com")), store, "plugins", slugs)
    assert len(meta) == 2000 and meta["p1999"] == ("2.0", "2026-01-01")
    await engine.dispose()


async def test_load_meta_failure_is_recorded_not_silent():
    class Broken:
        async def get_wordlist_meta(self, kind, slugs):
            raise RuntimeError("db down")

    ctx = ScanContext(ScanOptions(url="https://e.com"))
    assert await load_meta(ctx, Broken(), "plugins", ["a"]) == {}  # type: ignore[arg-type]
    assert ctx.errors and "db down" in ctx.errors[0].error
