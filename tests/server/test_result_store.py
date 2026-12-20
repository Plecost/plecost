"""Result storage: zlib-compressed results, purge endpoint, configurable TTL. Real Redis and real workers."""
from __future__ import annotations

import hmac
import json
import pickle
import zlib
from pathlib import Path

import coredis
import httpx
import pytest

from plecost.server import progress
from plecost.server.settings import ApiSettings, WorkerSettings
from plecost.server.tasks import (
    ScanOutput,
    build_worker,
    compress_result,
    decompress_result,
    purge_result,
)
from tests.server.test_api import AUTH, SCAN, TOKEN, _async_worker, _poll, _settings, api
from tests.server.test_worker import SECRET

TERMINAL = {"done", "failed", "cancelled", "lost"}
TTL = 300


def _keys(redis_url: str) -> tuple[str, str]:
    """streaq's own names for the result key prefix and the results index."""
    worker, _ = build_worker(WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/x")))
    return worker._results_key, worker._results_set


async def _finished_scan(client: httpx.AsyncClient, url: str) -> str:
    r = await client.post("/v1/scans", headers=AUTH, json={"url": url, **SCAN})
    scan_id = str(r.json()["id"])
    state = await _poll(client, scan_id, lambda s: s in TERMINAL)
    assert state["status"] == "done", state
    return scan_id


# --- unit ---------------------------------------------------------------------------------------


def test_compression_round_trip_and_plain_pickle_is_still_read() -> None:
    data = {"a": [1, 2, 3], "b": "x" * 1000}
    assert decompress_result(compress_result(data)) == data
    assert decompress_result(pickle.dumps(data)) == data  # a 4.11 result, written uncompressed
    for proto in range(2, pickle.HIGHEST_PROTOCOL + 1):
        assert decompress_result(pickle.dumps(data, protocol=proto)) == data


def test_compression_shrinks_a_realistic_report_a_lot() -> None:
    finding = {
        "id": "PC-CVE-CVE-2023-28121", "module": "cves", "severity": "high", "title": "WooCommerce Payments auth bypass",
        "description": "An authentication bypass in the plugin allows an attacker to impersonate administrators.",
        "remediation": "Update to the latest version.", "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-28121"],
        "evidence": {"url": "https://example.com/wp-content/plugins/woocommerce-payments/readme.txt"},
    }
    report = json.dumps({"findings": [{**finding, "n": i} for i in range(304)], "sarif": [dict(finding, n=i) for i in range(304)]})
    plain, packed = pickle.dumps(report), compress_result(report)
    assert len(packed) < len(plain) / 5, (len(plain), len(packed))


def test_settings_validate_result_ttl() -> None:
    for bad in (59, 7 * 86400 + 1):
        with pytest.raises(ValueError, match="--result-ttl"):
            ApiSettings(redis_url="redis://x", api_token=TOKEN, signing_secret=SECRET, result_ttl=bad)
        with pytest.raises(ValueError, match="--result-ttl"):
            WorkerSettings(redis_url="redis://x", signing_secret=SECRET, state_dir=Path("/x"), result_ttl=bad)
    ApiSettings(redis_url="redis://x", api_token=TOKEN, signing_secret=SECRET, result_ttl=60)
    WorkerSettings(redis_url="redis://x", signing_secret=SECRET, state_dir=Path("/x"), result_ttl=7 * 86400)


# --- integration --------------------------------------------------------------------------------


async def test_purge_errors_401_404_409(redis_url: str) -> None:
    unknown = "6f4f7a3e-8f4e-4b0e-9a55-0c1c1f3b2a11"
    async with api(redis_url) as client:
        for headers in ({}, {"Authorization": "Bearer nope"}):
            assert (await client.delete(f"/v1/scans/{unknown}/result", headers=headers)).status_code == 401
        assert (await client.delete(f"/v1/scans/{unknown}/result", headers=AUTH)).status_code == 404
        queued = (await client.post("/v1/scans", headers=AUTH, json={"url": "http://127.0.0.1:9/", **SCAN})).json()["id"]
        assert (await client.delete(f"/v1/scans/{queued}/result", headers=AUTH)).status_code == 409
        await client.delete(f"/v1/scans/{queued}", headers=AUTH)  # cancel before the worker never exists


async def test_purge_running_scan_is_409(redis_url: str, slow_fake_wordpress: str, tmp_path: Path) -> None:
    async with api(redis_url) as client, _async_worker(redis_url, tmp_path, "--allow-private-networks"):
        r = await client.post("/v1/scans", headers=AUTH, json={"url": slow_fake_wordpress, "force": True})
        scan_id = r.json()["id"]
        await _poll(client, scan_id, lambda s: s == "running", timeout=60)
        assert (await client.delete(f"/v1/scans/{scan_id}/result", headers=AUTH)).status_code == 409
        await client.delete(f"/v1/scans/{scan_id}", headers=AUTH)
        await _poll(client, scan_id, lambda s: s != "running", timeout=30)


async def test_result_is_compressed_ttl_applied_old_format_readable_and_purge_removes_everything(
    redis_url: str, fake_wordpress: str, tmp_path: Path
) -> None:
    results_key, results_set = _keys(redis_url)
    settings = _settings(redis_url)
    assert settings.result_ttl == 86400
    async with (  # the raw client returns bytes: the stored result is binary
        coredis.Redis.from_url(redis_url) as raw_redis,
        api(redis_url) as client,
        _async_worker(redis_url, tmp_path, "--allow-private-networks", "--result-ttl", str(TTL)),
    ):
        scan_id = await _finished_scan(client, fake_wordpress)
        key = results_key + _hex(scan_id)
        stored = await raw_redis.get(key)
        assert stored is not None
        body, signature = stored[:-32], stored[-32:]
        assert hmac.compare_digest(signature, hmac.digest(SECRET.encode(), body, "sha256"))  # signing still works
        assert body[:1] == b"x"  # zlib header
        assert len(body) < len(zlib.decompress(body)) / 2
        # the worker's --result-ttl reached the result key, the index and the progress key
        assert 0 < await raw_redis.ttl(key) <= TTL
        assert 0 < await raw_redis.ttl(progress.progress_key(_hex(scan_id))) <= TTL

        # a 4.11 result (plain pickle, same signature) is still understood
        plain = zlib.decompress(body)
        await raw_redis.set(key, plain + hmac.digest(SECRET.encode(), plain, "sha256"), keepttl=True)
        again = await client.get(f"/v1/scans/{scan_id}", headers=AUTH)
        assert again.json()["status"] == "done"
        assert (await client.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)).status_code == 200

        # purge: 204, and no key of the scan is left
        assert (await client.delete(f"/v1/scans/{scan_id}/result", headers=AUTH)).status_code == 204
        assert (await client.get(f"/v1/scans/{scan_id}", headers=AUTH)).status_code == 404
        assert (await client.delete(f"/v1/scans/{scan_id}/result", headers=AUTH)).status_code == 404
        sid = _hex(scan_id)
        assert await raw_redis.exists([key, progress.progress_key(sid), progress.cancel_key(sid)]) == 0
        assert await raw_redis.zscore(results_set, sid) is None


async def test_api_writes_progress_and_cancel_with_the_configured_ttl(redis_url: str) -> None:
    async with coredis.Redis.from_url(redis_url) as raw_redis, api(redis_url) as client:
        scan_id = (await client.post("/v1/scans", headers=AUTH, json={"url": "http://127.0.0.1:9/", **SCAN})).json()["id"]
        sid = _hex(scan_id)
        assert 80000 < await raw_redis.ttl(progress.progress_key(sid)) <= 86400  # the default
        await client.delete(f"/v1/scans/{scan_id}", headers=AUTH)
        assert 80000 < await raw_redis.ttl(progress.cancel_key(sid)) <= 86400


async def test_purge_result_helper_is_idempotent(redis_url: str) -> None:
    worker, _ = build_worker(WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/x")))
    async with worker:
        await purge_result(worker, "0" * 32)  # nothing stored: no error


def test_scanoutput_is_what_the_result_carries() -> None:
    assert ScanOutput.model_fields.keys() == {"report", "sarif"}


def _hex(value: str) -> str:
    return value.replace("-", "")

