"""End-to-end update_db() / CLI tests with GitHub, WP.org and CISA mocked via respx.

PostgreSQL variant runs only when PLECOST_TEST_PG_URL is set (postgresql+asyncpg://...);
it drops the plecost tables before and after, so point it at a dedicated test database.
"""
from __future__ import annotations

import hashlib
import json
import os

import httpx
import pytest
import respx
from typer.testing import CliRunner

from plecost.cli import app
from plecost.database import downloader as dl
from tests.signing_support import make_index, mock_index_routes, sign_index, use_test_key
from plecost.database.engine import make_engine
from plecost.database.models import Base
from plecost.database.update import db_status, update_db
from plecost.exceptions import DatabaseUpdateError

PG_URL = os.environ.get("PLECOST_TEST_PG_URL")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PATCH_URL = "https://github.com/Plecost/plecost-db/releases/download/db-patches/patch-2026-01-02.json"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(cve: str) -> dict:
    return {"cve_id": cve, "software_type": "plugin", "slug": "akismet", "severity": "HIGH", "title": cve}


FULL = json.dumps({"date": "2026-01-01", "upsert": [_record("CVE-2026-0001")], "delete": []}).encode()
PATCH = json.dumps({"date": "2026-01-02", "upsert": [_record("CVE-2026-0002")], "delete": []}).encode()
INDEX = make_index(FULL, [{"date": "2026-01-02", "url": PATCH_URL, "sha256": _sha(PATCH)}])


def _mock_github(router: respx.MockRouter) -> None:
    mock_index_routes(router, INDEX)
    router.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=FULL))
    router.get(PATCH_URL).mock(return_value=httpx.Response(200, content=PATCH))
    router.get(KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-0002"}]}))
    router.get(dl.WP_VERSION_CHECK_URL).mock(
        return_value=httpx.Response(200, json={"offers": [{"version": "7.2"}, {"version": "7.1.5"}]}))
    router.route(url__regex=r".*").mock(return_value=httpx.Response(404))


@pytest.fixture(autouse=True)
def _trusted_test_key(monkeypatch):
    use_test_key(monkeypatch)


@pytest.fixture(params=["sqlite", "postgresql"])
async def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite+aiosqlite:///{tmp_path / 'e2e.db'}"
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


@respx.mock(assert_all_called=False)
async def test_update_db_end_to_end(db_url, respx_mock):
    _mock_github(respx_mock)
    res = await update_db(db_url)
    assert res.updated and res.full_loaded
    assert res.patches_applied == 1
    assert res.upserted == 2
    assert res.last_patch_date == "2026-01-02"
    assert res.index_checksum == _sha(INDEX)
    assert res.db_url_kind == ("postgresql" if db_url.startswith("postgresql") else "sqlite")

    status = await db_status(db_url)
    assert status.available and status.vuln_count >= 2
    assert status.index_checksum == _sha(INDEX)
    assert status.wp_latest_version == "7.2"

    # Second run: checksum unchanged -> short-circuit; lease must have been released
    again = await update_db(db_url)
    assert again.updated is False
    assert again.index_checksum == _sha(INDEX)


@respx.mock(assert_all_called=False)
async def test_update_db_github_404_raises(tmp_path, respx_mock):
    respx_mock.route(url__regex=r".*").mock(return_value=httpx.Response(404))
    with pytest.raises(DatabaseUpdateError):
        await update_db(f"sqlite+aiosqlite:///{tmp_path / 'x.db'}")


@respx.mock(assert_all_called=False)
def test_cli_update_db_and_db_status(tmp_path, respx_mock):
    _mock_github(respx_mock)
    url = f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}"
    runner = CliRunner()
    res = runner.invoke(app, ["update-db", "--db-url", url])
    assert res.exit_code == 0, res.output
    assert "updated" in res.output
    res = runner.invoke(app, ["db-status", "--db-url", url, "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["available"] is True and data["vuln_count"] >= 2


def test_cli_db_status_missing(tmp_path):
    res = CliRunner().invoke(app, ["db-status", "--db-url", f"sqlite+aiosqlite:///{tmp_path / 'no.db'}"])
    assert res.exit_code == 0
    assert "not available" in res.output


@respx.mock(assert_all_called=False)
async def test_concurrent_update_db_only_one_wins_and_store_reads(db_url, respx_mock):
    """Two updaters at once: one loads, the other is refused by the lease; no duplicate rows."""
    import asyncio

    from plecost.database.store import CVEStore
    from plecost.exceptions import DatabaseLockedError

    _mock_github(respx_mock)
    # Create the schema first so both runs race on the lease, not on create_all.
    await db_status(db_url)
    engine = make_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await engine.dispose()

    results = await asyncio.gather(update_db(db_url), update_db(db_url), return_exceptions=True)
    locked = [r for r in results if isinstance(r, DatabaseLockedError)]
    ok = [r for r in results if not isinstance(r, BaseException)]
    assert len(ok) >= 1 and len(ok) + len(locked) == 2, results

    store = CVEStore.from_url(db_url)
    try:
        vulns = await store.find_all_by_slug("plugin", "akismet")
        assert sorted(v.cve_id for v in vulns) == ["CVE-2026-0001", "CVE-2026-0002"]
    finally:
        await store.dispose()


async def test_wp_latest_version_failure_is_not_fatal(tmp_path, respx_mock):
    url = f"sqlite+aiosqlite:///{tmp_path / 'wp.db'}"
    _mock_github(respx_mock)
    respx_mock.get(dl.WP_VERSION_CHECK_URL).mock(return_value=httpx.Response(200, json={"offers": [{"version": "<script>"}]}))
    res = await update_db(url)
    assert res.updated
    assert (await db_status(url)).wp_latest_version is None


async def test_scan_uses_stored_wp_latest_version(tmp_path):
    from plecost.models import ScanOptions
    from plecost.scanner import Scanner

    url = f"sqlite+aiosqlite:///{tmp_path / 'scan.db'}"
    with respx.mock(assert_all_called=False) as gh:
        _mock_github(gh)
        gh.get(dl.WP_VERSION_CHECK_URL).mock(return_value=httpx.Response(200, json={"offers": [{"version": "88.0"}]}))
        await update_db(url)
    with respx.mock(assert_all_called=False) as target:
        target.get("https://wp.test/").mock(return_value=httpx.Response(
            200, text='<meta name="generator" content="WordPress 87.0" />'))
        target.route(url__regex=r"https://wp\.test/.*").mock(return_value=httpx.Response(404))
        result = await Scanner(ScanOptions(
            url="https://wp.test", modules=["fingerprint", "wp_hardening"], db_url=url, passive_only=True)).run()
    f = next(f for f in result.findings if f.id == "PC-WPH-001")
    assert f.evidence["latest_known_version"] == "88.0"


# --- signed index: tamper, missing signature, rollback, full sha source -------------------

async def _row_count(url: str) -> int:
    return (await db_status(url)).vuln_count


@respx.mock(assert_all_called=False)
async def test_update_db_tampered_full_json_loads_nothing(db_url, respx_mock):
    _mock_github(respx_mock)
    respx_mock.get(dl.FULL_JSON_URL).mock(return_value=httpx.Response(200, content=FULL + b" "))
    with pytest.raises(DatabaseUpdateError, match="SHA256 mismatch"):
        await update_db(db_url)
    assert await _row_count(db_url) == 0


@respx.mock(assert_all_called=False)
async def test_update_db_refetches_index_once_when_full_changed_under_us(db_url, respx_mock):
    """Upload race: first index announces a stale full sha; the re-fetched index matches."""
    _mock_github(respx_mock)
    stale = make_index(b"previous full", [])
    fresh_route = respx_mock.get(dl.INDEX_URL).mock(side_effect=[
        httpx.Response(200, content=stale), httpx.Response(200, content=INDEX)])
    respx_mock.get(dl.INDEX_CHECKSUM_URL).mock(side_effect=[  # 1st: the cheap change check
        httpx.Response(200, text=_sha(INDEX)), httpx.Response(200, text=_sha(stale)),
        httpx.Response(200, text=_sha(INDEX))])
    respx_mock.get(dl.INDEX_SIG_URL).mock(side_effect=[
        httpx.Response(200, content=sign_index(stale)), httpx.Response(200, content=sign_index(INDEX))])
    res = await update_db(db_url)
    assert res.full_loaded and fresh_route.call_count == 2


@respx.mock(assert_all_called=False)
async def test_update_db_full_sha_comes_from_index_not_full_checksum(db_url, respx_mock):
    _mock_github(respx_mock)
    respx_mock.get(dl.FULL_JSON_URL.replace("full.json", "full.checksum")).mock(
        return_value=httpx.Response(200, text="f" * 64))
    assert (await update_db(db_url)).full_loaded


@respx.mock(assert_all_called=False)
async def test_update_db_index_without_full_sha_rejected(db_url, respx_mock):
    _mock_github(respx_mock)
    bad = json.dumps({"schema": 2, "generated_at": "2026-12-20T03:17:41Z", "full": {"sha256": "zz"}, "patches": []}).encode()
    mock_index_routes(respx_mock, bad)
    with pytest.raises(DatabaseUpdateError, match="full.sha256"):
        await update_db(db_url)


@respx.mock(assert_all_called=False)
async def test_update_db_invalid_signature_fails_and_unsigned_flag_does_not_help(db_url, respx_mock):
    _mock_github(respx_mock)
    mock_index_routes(respx_mock, INDEX, sig=sign_index(b"other bytes"))
    for allow in (False, True):
        with pytest.raises(DatabaseUpdateError, match="does not verify"):
            await update_db(db_url, allow_unsigned=allow)
    assert await _row_count(db_url) == 0


@respx.mock(assert_all_called=False)
async def test_update_db_missing_signature_fails_closed_then_flag_allows(db_url, respx_mock, caplog):
    _mock_github(respx_mock)
    respx_mock.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(404))
    with pytest.raises(DatabaseUpdateError, match="index.json.sig missing"):
        await update_db(db_url)
    assert await _row_count(db_url) == 0
    with caplog.at_level("WARNING"):
        assert (await update_db(db_url, allow_unsigned=True)).updated
    assert "UNSIGNED" in caplog.text


@respx.mock(assert_all_called=False)
def test_cli_allow_unsigned_flag_and_env_var(tmp_path, respx_mock):
    _mock_github(respx_mock)
    respx_mock.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(404))
    runner = CliRunner()
    url = f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}"
    res = runner.invoke(app, ["update-db", "--db-url", url])
    assert res.exit_code == 1 and "index.json.sig missing" in res.output
    assert runner.invoke(app, ["update-db", "--db-url", url, "--allow-unsigned"]).exit_code == 0
    url2 = f"sqlite+aiosqlite:///{tmp_path / 'cli2.db'}"
    res = runner.invoke(app, ["update-db", "--db-url", url2], env={"PLECOST_DB_ALLOW_UNSIGNED": "1"})
    assert res.exit_code == 0, res.output


@respx.mock(assert_all_called=False)
async def test_update_db_rollback_rejected_and_db_unchanged(db_url, respx_mock):
    _mock_github(respx_mock)
    await update_db(db_url)
    before = await _row_count(db_url)
    older = make_index(FULL, [], generated_at="2026-12-19T03:17:41+00:00")  # legacy offset format
    mock_index_routes(respx_mock, older)
    with pytest.raises(DatabaseUpdateError, match="older than the one already applied"):
        await update_db(db_url, force_full=True)
    assert await _row_count(db_url) == before


@respx.mock(assert_all_called=False)
async def test_update_db_rollback_guard_compares_datetimes_not_strings(db_url, respx_mock):
    """'...T03:17:41+00:00' vs '...T03:17:41Z' are the same instant: a re-run must not be rejected."""
    _mock_github(respx_mock)
    respx_mock.route(url__regex=r".*").mock(return_value=httpx.Response(404))
    first = make_index(FULL, [{"date": "2026-01-02", "url": PATCH_URL, "sha256": _sha(PATCH)}],
                       generated_at="2026-12-20T03:17:41+00:00")
    mock_index_routes(respx_mock, first)
    await update_db(db_url)
    same_instant = make_index(FULL, [{"date": "2026-01-02", "url": PATCH_URL, "sha256": _sha(PATCH)}],
                              generated_at="2026-12-20T03:17:41Z")
    mock_index_routes(respx_mock, same_instant)
    await update_db(db_url, force_full=True)


@respx.mock(assert_all_called=False)
async def test_up_to_date_path_still_warns_when_stored_index_is_stale(db_url, respx_mock, caplog):
    """index.checksum is unsigned: an attacker keeping it unchanged must not silence the staleness warning."""
    _mock_github(respx_mock)
    old = make_index(FULL, [{"date": "2026-01-02", "url": PATCH_URL, "sha256": _sha(PATCH)}],
                     generated_at="2020-01-01T00:00:00Z")
    mock_index_routes(respx_mock, old)
    await update_db(db_url)
    caplog.clear()
    with caplog.at_level("WARNING"):
        again = await update_db(db_url)
    assert again.updated is False
    assert "may be stale" in caplog.text and "2020-01-01" in caplog.text


@respx.mock(assert_all_called=False)
async def test_kev_response_over_the_cap_is_refused(db_url, respx_mock, monkeypatch, caplog):
    from plecost.database import update as upd

    monkeypatch.setattr(upd, "_JSON_MAX_BYTES", 10)
    _mock_github(respx_mock)
    respx_mock.get(upd.KEV_URLS[1]).mock(return_value=httpx.Response(200, json={"vulnerabilities": []}))
    with caplog.at_level("WARNING"):
        await update_db(db_url)
    assert "CISA KEV sync failed" in caplog.text and "download exceeds" in caplog.text
