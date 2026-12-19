"""EPSS + exploit_refs through the real update_db() and a real Scanner.run() (SQLite; PG via PLECOST_TEST_PG_URL)."""
from __future__ import annotations

import gzip
import json
import os

import httpx
import pytest
import respx
from sqlalchemy import text

from plecost.database import downloader as dl
from plecost.database import update as upd
from plecost.database.engine import make_engine
from plecost.database.models import Base
from plecost.database.update import update_db
from plecost.models import ScanOptions
from plecost.scanner import Scanner
from tests.signing_support import make_index, mock_index_routes, use_test_key

PG_URL = os.environ.get("PLECOST_TEST_PG_URL")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PAGE = ('<html><head><meta name="generator" content="WordPress 6.4.2" />'
        '<link rel="stylesheet" href="/wp-content/plugins/akismet/a.css?ver=1.0" /></head></html>')


def _rec(cve: str, refs: list[str]) -> dict[str, object]:
    return {"cve_id": cve, "software_type": "plugin", "slug": "akismet", "severity": "HIGH", "title": cve,
            "version_end_excl": "2.0", "exploit_refs": refs}


FULL = json.dumps({"date": "2026-01-01", "delete": [], "upsert": [
    _rec("CVE-2026-0001", ["https://poc.test/1"]), _rec("WPV-abc", [])]}).encode()
INDEX = make_index(FULL, [])
EPSS = gzip.compress(b"#model_version:v1,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\n"
                     b"CVE-2026-0001,0.42,0.9\nWPV-abc,0.9,0.9\nCVE-1999-1,0.1,0.1\n")


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    use_test_key(monkeypatch)


@pytest.fixture(params=["sqlite", "postgresql"])
async def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite+aiosqlite:///{tmp_path / 'epss.db'}"
        return
    if not PG_URL:
        pytest.skip("PLECOST_TEST_PG_URL not set")
    engine = make_engine(PG_URL)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    yield PG_URL
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


def _mock(router: respx.MockRouter, epss_status: int = 200) -> None:
    mock_index_routes(router, INDEX)
    router.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=FULL))
    router.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    router.get(dl.WP_VERSION_CHECK_URL).mock(return_value=httpx.Response(200, json={"offers": [{"version": "7.2"}]}))
    router.get(upd.EPSS_URL).mock(return_value=httpx.Response(epss_status, content=EPSS))
    router.get("https://wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
    router.get("https://wp.test/wp-content/plugins/akismet/readme.txt").mock(
        return_value=httpx.Response(200, text="=== Akismet ===\nStable tag: 1.0\n"))
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))


async def _scan(db_url: str):
    return await Scanner(ScanOptions(
        url="https://wp.test", modules=["fingerprint", "plugins", "cves"], db_url=db_url)).run()


@respx.mock(assert_all_called=False)
async def test_update_then_scan_carries_epss_exploit_refs_and_wpv_has_no_cve_id(db_url, respx_mock):
    _mock(respx_mock)
    await update_db(db_url)
    by_id = {f.id: f for f in (await _scan(db_url)).findings}
    cve = by_id["PC-CVE-CVE-2026-0001"]
    assert (cve.cve_id, cve.epss, cve.exploit_refs, cve.has_exploit) == (
        "CVE-2026-0001", 0.42, ["https://poc.test/1"], False)
    wpv = by_id["PC-CVE-WPV-abc"]
    assert wpv.cve_id is None and wpv.epss is None  # WPV ids never get EPSS


@respx.mock(assert_all_called=False)
async def test_epss_unreachable_does_not_fail_update(db_url, respx_mock):
    _mock(respx_mock, epss_status=503)
    res = await update_db(db_url)
    assert res.updated
    f = next(x for x in (await _scan(db_url)).findings if x.id == "PC-CVE-CVE-2026-0001")
    assert f.epss is None and f.exploit_refs == ["https://poc.test/1"]


@respx.mock(assert_all_called=False)
async def test_column_added_on_existing_db_forces_one_full_reload(tmp_path, respx_mock):
    _mock(respx_mock)
    url = f"sqlite+aiosqlite:///{tmp_path / 'old.db'}"
    await update_db(url)
    engine = make_engine(url)
    async with engine.begin() as conn:  # simulate a 4.9 database: no exploit_refs_json column
        await conn.execute(text("ALTER TABLE normalized_vulns DROP COLUMN exploit_refs_json"))
    await engine.dispose()
    again = await update_db(url)  # same index checksum, but the column is new -> reload
    assert again.full_loaded and again.updated
    f = next(x for x in (await _scan(url)).findings if x.id == "PC-CVE-CVE-2026-0001")
    assert f.exploit_refs == ["https://poc.test/1"]
    assert not (await update_db(url)).updated  # only once


