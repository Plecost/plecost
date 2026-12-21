# ruff: noqa: F811

"""update_db() rebuilds a DB that is not from the current full baseline (legacy pipeline) instead of merging into it."""
from __future__ import annotations

import httpx
import pytest
import respx
from sqlalchemy import select

from plecost.database import downloader as dl
from plecost.database.engine import make_engine, make_session_factory
from plecost.database.models import NormalizedVuln
from plecost.database.update import db_status, update_db
from plecost.exceptions import DatabaseUpdateError
from tests.integration.test_update_db import FULL, _mock_github, _trusted_test_key, db_url  # noqa: F401


async def _seed_legacy(url: str) -> set[tuple[str, str]]:
    """A DB as the legacy pipeline left it: junk row under the wrong slug, an old patch date, no baseline marker."""
    await update_db(url)  # creates the schema and a current DB...
    fresh = await _slugs(url)
    engine = make_engine(url)
    sf = make_session_factory(engine)
    async with sf() as s:
        await s.execute(NormalizedVuln.__table__.delete())
        s.add(NormalizedVuln(cve_id="CVE-2020-9999", software_type="plugin", slug="elementor",
                             cpe_vendor="elementor", cpe_product="elementor_pro", severity="HIGH", title="junk"))
        await s.commit()
    from plecost.database.models import DbMetadata
    async with sf() as s:  # ...then strip the marker and the stored checksum like a legacy DB
        for key in ("full_baseline", "index_checksum"):
            row = await s.get(DbMetadata, key)
            if row:
                await s.delete(row)
        await s.commit()
    await engine.dispose()
    return fresh


async def _slugs(url: str) -> set[tuple[str, str]]:
    engine = make_engine(url)
    try:
        async with make_session_factory(engine)() as s:
            return {(r.cve_id, r.slug) for r in (await s.execute(select(NormalizedVuln))).scalars()}
    finally:
        await engine.dispose()


@respx.mock(assert_all_called=False)
async def test_legacy_db_is_rebuilt_from_full(db_url, respx_mock):
    _mock_github(respx_mock)
    fresh = await _seed_legacy(db_url)
    res = await update_db(db_url)
    assert res.full_loaded
    rows = await _slugs(db_url)
    assert ("CVE-2020-9999", "elementor") not in rows
    assert rows == fresh and ("CVE-2026-0001", "akismet") in rows


@respx.mock(assert_all_called=False)
async def test_current_db_does_not_download_full_again(db_url, respx_mock):
    _mock_github(respx_mock)
    await update_db(db_url)
    full_route = respx_mock.get(dl.FULL_JSON_URL)
    before = full_route.call_count
    again = await update_db(db_url)
    assert not again.full_loaded and full_route.call_count == before
    # a new daily index (different checksum, same schema) must not trigger a rebuild either
    from tests.integration.test_update_db import PATCH, PATCH_URL, _sha
    from tests.signing_support import make_index, mock_index_routes
    mock_index_routes(respx_mock, make_index(FULL, [{"date": "2026-01-02", "url": PATCH_URL, "sha256": _sha(PATCH)}],
                                             generated_at="2026-12-21T03:00:00Z"))
    nxt = await update_db(db_url)
    assert nxt.updated and not nxt.full_loaded and full_route.call_count == before


@respx.mock(assert_all_called=False)
async def test_failed_full_download_keeps_old_data(db_url, respx_mock):
    _mock_github(respx_mock)
    await _seed_legacy(db_url)
    respx_mock.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=FULL + b" "))
    with pytest.raises(DatabaseUpdateError):
        await update_db(db_url)
    assert await _slugs(db_url) == {("CVE-2020-9999", "elementor")}
    assert (await db_status(db_url)).vuln_count == 1
