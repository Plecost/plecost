"""The plugin/theme wordlists are filled by the real update_db() from the wordpress.org popular lists.

The published CVE patches carry no wordlist, so without this sync a fast/deep scan has nothing to walk.
PostgreSQL variant runs only when PLECOST_TEST_PG_URL is set (throwaway DB behind PgBouncer, tables dropped).
"""
from __future__ import annotations

import json
import logging
import os

import httpx
import pytest
import respx
from sqlalchemy import func, select

from plecost.database import downloader as dl
from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import Base, NormalizedVuln, PluginsWordlist, ThemesWordlist
from plecost.database.store import CVEStore
from plecost.database.update import update_db
from tests.signing_support import make_index, mock_index_routes, use_test_key

PG_URL = os.environ.get("PLECOST_TEST_PG_URL")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _record(cve: str, slug: str, confidence: float) -> dict:
    return {"cve_id": cve, "software_type": "plugin", "slug": slug, "severity": "HIGH", "title": cve,
            "match_confidence": confidence}


FULL = json.dumps({"date": "2026-01-01", "delete": [], "upsert": [
    _record("CVE-2026-0001", "plugin-001", 0.5),  # in the wordlist: must survive the cleanup
    _record("CVE-2026-0002", "ghost-plugin", 0.5),  # in no wordlist: the cleanup removes it
    _record("CVE-2026-0003", "ghost-plugin", 0.95),  # high confidence: never removed
]}).encode()
INDEX = make_index(FULL, [])


@pytest.fixture(autouse=True)
def _trusted_test_key(monkeypatch):
    use_test_key(monkeypatch)


@pytest.fixture(params=["sqlite", "postgresql"])
async def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite+aiosqlite:///{tmp_path / 'wl.db'}"
        return
    if not PG_URL:
        pytest.skip("PLECOST_TEST_PG_URL not set (PostgreSQL e2e needs a reachable test database)")
    engine = make_engine(PG_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    yield PG_URL
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


def _pages(prefix: str, key: str, total: int, installs_of=lambda n: n * 10):
    """Serve `total` items in pages of 100; item n has installs_of(n) active installs; asserts browse=popular."""
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["request[browse]"] == "popular"
        assert request.headers["accept-encoding"] == "identity"  # real wordpress.org gzips otherwise and aiter_raw() keeps it gzipped
        per_page, page = int(request.url.params["request[per_page]"]), int(request.url.params["request[page]"])
        items = [{"slug": f"{prefix}-{n:03d}", "active_installs": installs_of(n), "version": f"{n}.0",
                  "last_updated": "2026-01-01 1:00pm GMT"} for n in range(1, total + 1)]
        return httpx.Response(200, json={key: items[(page - 1) * per_page: page * per_page]})
    return handler


def _mock(router: respx.MockRouter, plugins=_pages("plugin", "plugins", 105), themes=_pages("theme", "themes", 3)) -> None:
    mock_index_routes(router, INDEX)
    router.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=FULL))
    router.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    router.get(dl.WP_VERSION_CHECK_URL).mock(return_value=httpx.Response(200, json={"offers": [{"version": "7.2"}]}))
    router.route(host="api.wordpress.org", path="/plugins/info/1.2/").mock(side_effect=plugins)
    router.route(host="api.wordpress.org", path="/themes/info/1.1/").mock(side_effect=themes)
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))


async def _counts(db_url: str) -> tuple[int, int, list[str]]:
    engine = make_engine(db_url)
    try:
        async with make_session_factory(engine)() as session:
            plugins = (await session.execute(select(func.count()).select_from(PluginsWordlist))).scalar_one()
            themes = (await session.execute(select(func.count()).select_from(ThemesWordlist))).scalar_one()
            # local corrections add their own rows: look only at this test's CVEs
            cves = sorted((await session.execute(
                select(NormalizedVuln.cve_id).where(NormalizedVuln.cve_id.like("CVE-2026-000%")))).scalars())
        return plugins, themes, cves
    finally:
        await engine.dispose()


async def _top(db_url: str, n: int) -> list[str]:
    engine = make_engine(db_url)
    try:
        return await CVEStore(make_session_factory(engine)).get_plugins_wordlist(n)
    finally:
        await engine.dispose()


@respx.mock(assert_all_called=False)
async def test_update_db_fills_wordlists_and_fast_scan_gets_top_n(db_url, respx_mock):
    _mock(respx_mock)
    await update_db(db_url)

    plugins, themes, cves = await _counts(db_url)
    assert (plugins, themes) == (105, 3)  # two pages of plugins, one of themes
    assert await _top(db_url, 5) == [f"plugin-{n:03d}" for n in (105, 104, 103, 102, 101)]  # most installed first
    # cleanup ran AFTER the wordlists: the 0.5 record of a listed slug survives, the orphan one is gone
    assert cves == ["CVE-2026-0001", "CVE-2026-0003"]


@respx.mock(assert_all_called=False)
async def test_wporg_down_does_not_crash_nor_wipe_cves(db_url, respx_mock, caplog):
    down = lambda request: httpx.Response(503)  # noqa: E731
    _mock(respx_mock, plugins=down, themes=down)
    caplog.set_level(logging.WARNING, logger="plecost.database.update")

    res = await update_db(db_url)

    assert res.updated
    assert await _counts(db_url) == (0, 0, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])  # empty wordlists: cleanup is a no-op
    assert "wordpress.org plugins page 1 failed" in caplog.text


@respx.mock(assert_all_called=False)
async def test_second_sync_upserts_instead_of_duplicating(db_url, respx_mock):
    _mock(respx_mock)
    await update_db(db_url)
    # popularity changes upstream: the least installed plugin becomes the most installed
    respx_mock.route(host="api.wordpress.org", path="/plugins/info/1.2/").mock(
        side_effect=_pages("plugin", "plugins", 105, installs_of=lambda n: (106 - n) * 10))
    await update_db(db_url, force_full=True)

    plugins, themes, _ = await _counts(db_url)
    assert (plugins, themes) == (105, 3)
    assert (await _top(db_url, 2)) == ["plugin-001", "plugin-002"]


@respx.mock(assert_all_called=False)
async def test_up_to_date_db_with_empty_wordlists_gets_them_filled(db_url, respx_mock):
    """A DB loaded before the wordlist sync existed is repaired by a plain update-db, no full reload."""
    down = lambda request: httpx.Response(503)  # noqa: E731
    _mock(respx_mock, plugins=down, themes=down)
    await update_db(db_url)
    assert (await _counts(db_url))[:2] == (0, 0)

    _mock(respx_mock)  # wordpress.org is back; the index checksum is unchanged
    res = await update_db(db_url)

    assert res.updated is False
    assert (await _counts(db_url))[:2] == (105, 3)


@respx.mock(assert_all_called=False)
async def test_themes_are_capped_at_ten_pages(db_url, respx_mock):
    _mock(respx_mock, themes=_pages("theme", "themes", 1500))
    await update_db(db_url)
    assert (await _counts(db_url))[:2] == (105, 1000)
