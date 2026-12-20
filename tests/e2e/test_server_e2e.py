"""E2E over HTTP only: the real image, redis AUTH, api, two workers and the DVWP lab (docker compose, context lighter).

Gated like tests/functional: selected only with PLECOST_FUNCTIONAL_TESTS=1.
Tests share one stack and run in file order; the worker-kill test is last because it removes a worker.
"""
from __future__ import annotations

import os
import time
from collections.abc import Collection

import httpx
import pytest
from pydantic import BaseModel, JsonValue

from plecost.server.models import ScanAccepted, ScanState, ScanStatus, Stats
from tests.e2e.conftest import LAB_URL, Stack

pytestmark = pytest.mark.skipif(
    os.getenv("PLECOST_FUNCTIONAL_TESTS") != "1",
    reason="Set PLECOST_FUNCTIONAL_TESTS=1 to run the E2E suite",
)

FINISHED = {ScanStatus.done, ScanStatus.failed, ScanStatus.cancelled, ScanStatus.lost}
SLOW: dict[str, JsonValue] = {"url": LAB_URL, "deep": True, "rate_limit": 2}  # ~2 req/s: runs for minutes unless cancelled


class Sarif(BaseModel):
    version: str
    runs: list[JsonValue]


def submit(client: httpx.Client, body: dict[str, JsonValue]) -> str:
    r = client.post("/v1/scans", json=body)
    assert r.status_code == 202, r.text
    return str(ScanAccepted.model_validate_json(r.text).id)


def state(client: httpx.Client, scan_id: str) -> ScanState:
    r = client.get(f"/v1/scans/{scan_id}")
    assert r.status_code == 200, r.text
    return ScanState.model_validate_json(r.text)


def wait_for(client: httpx.Client, scan_id: str, statuses: Collection[ScanStatus], timeout: float) -> ScanState:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = state(client, scan_id)
        if s.status in statuses:
            return s
        time.sleep(2)
    raise AssertionError(f"scan {scan_id} stuck in {s.status} (waiting for {sorted(statuses)})")


@pytest.fixture(scope="module")
def api(stack: Stack) -> httpx.Client:
    return stack.client(stack.token)


def test_requires_token(stack: Stack) -> None:
    assert stack.client().get("/v1/stats").status_code == 401
    assert stack.client("wrong-token").get("/v1/stats").status_code == 401
    assert stack.client().get("/healthz").status_code == 200


def test_stats_show_both_workers(api: httpx.Client) -> None:
    deadline = time.monotonic() + 60
    stats = Stats.model_validate_json(api.get("/v1/stats").text)
    while stats.workers < 2 and time.monotonic() < deadline:
        time.sleep(2)
        stats = Stats.model_validate_json(api.get("/v1/stats").text)
    assert (stats.workers, stats.capacity) == (2, 2)


def test_three_parallel_scans_find_dvwp_issues(api: httpx.Client) -> None:
    ids = [submit(api, {"url": LAB_URL}) for _ in range(3)]
    done = [wait_for(api, i, FINISHED, 600) for i in ids]
    assert [d.status for d in done] == [ScanStatus.done] * 3, [d.error for d in done]
    for d in done:
        assert d.result is not None
        assert d.result.is_wordpress
        found = {f.id for f in d.result.findings}
        # PC-WSH-100: dated uploads PHP fixture of tests/dvwp/setup.sh; no CVE database in the image, so no PC-CVE-*
        assert {"PC-WSH-100", "PC-XMLRPC-001", "PC-REST-001"} <= found, sorted(found)
        assert {"woocommerce", "contact-form-7"} <= {p.slug for p in d.result.plugins}
        assert any(u.username == "admin" for u in d.result.users)


def test_sarif(api: httpx.Client) -> None:
    scan_id = submit(api, {"url": LAB_URL})
    wait_for(api, scan_id, {ScanStatus.done}, 600)
    r = api.get(f"/v1/scans/{scan_id}/sarif")
    assert r.status_code == 200
    sarif = Sarif.model_validate_json(r.text)
    assert sarif.version == "2.1.0"
    assert len(sarif.runs) == 1


def test_purge_result_of_a_finished_scan(api: httpx.Client) -> None:
    scan_id = submit(api, {"url": LAB_URL})
    wait_for(api, scan_id, {ScanStatus.done}, 600)
    assert api.delete(f"/v1/scans/{scan_id}/result").status_code == 204
    assert api.get(f"/v1/scans/{scan_id}").status_code == 404
    assert api.delete(f"/v1/scans/{scan_id}/result").status_code == 404


def test_sarif_of_unfinished_scan_is_409(api: httpx.Client) -> None:
    scan_id = submit(api, SLOW)
    assert api.get(f"/v1/scans/{scan_id}/sarif").status_code == 409
    assert api.delete(f"/v1/scans/{scan_id}").status_code == 202
    wait_for(api, scan_id, {ScanStatus.cancelled}, 60)


def test_cancel_running_scan(api: httpx.Client) -> None:
    scan_id = submit(api, SLOW)
    wait_for(api, scan_id, {ScanStatus.running}, 60)
    assert api.delete(f"/v1/scans/{scan_id}").status_code == 202
    assert wait_for(api, scan_id, FINISHED, 60).status == ScanStatus.cancelled


def test_killed_worker_loses_its_scan_and_the_other_worker_keeps_serving(stack: Stack, api: httpx.Client) -> None:
    a, b = submit(api, SLOW), submit(api, SLOW)
    for i in (a, b):
        wait_for(api, i, {ScanStatus.running}, 60)  # one scan on each worker (--max-scans 1)
    assert stack.compose("kill", "worker2").returncode == 0
    # idle-timeout is 20 s: the orphaned message is reclaimed by worker1, which marks it failed; "lost" is also valid
    deadline = time.monotonic() + 180
    ended: list[ScanState] = []
    while not ended and time.monotonic() < deadline:
        time.sleep(3)
        ended = [s for s in (state(api, a), state(api, b)) if s.status in {ScanStatus.failed, ScanStatus.lost}]
    assert len(ended) == 1, "exactly one scan (the one on the killed worker) must end failed or lost"
    if ended[0].status == ScanStatus.failed:
        assert ended[0].error == "worker lost or shut down"
    survivor = b if str(ended[0].id) == a else a
    assert api.delete(f"/v1/scans/{survivor}").status_code == 202
    wait_for(api, survivor, {ScanStatus.cancelled}, 60)
    final = wait_for(api, submit(api, {"url": LAB_URL}), FINISHED, 600)
    assert final.status == ScanStatus.done
    stats = Stats.model_validate_json(api.get("/v1/stats").text)
    assert stats.workers == 1
