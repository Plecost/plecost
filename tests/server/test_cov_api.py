"""Full coverage of plecost/server/app.py: every endpoint x declared status code, every status mapping branch.

Real Redis and real worker subprocesses throughout. Two branches cannot be produced by a healthy store and
are driven by patching the api side: a result that times out / is malformed (patched `Worker.result_by_id`
on a really finished scan) and a scan that vanishes between the two reads of DELETE (patched `_fetch`).
"""
from __future__ import annotations

import asyncio
import dataclasses
import secrets
import socket
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Final
from uuid import UUID

import httpx
import pytest
from streaq import Worker
from streaq.task import TaskResult

from plecost.server import app as app_module
from plecost.server import progress
from plecost.server.app import ApiState, create_app
from plecost.server.models import ScanState
from plecost.server.settings import BUILTIN_MAX_RESPONSE_BYTES, ApiSettings
from plecost.server.tasks import ScanOutput
from tests.server.test_worker import SECRET, worker_process

UNKNOWN: Final = "6f4f7a3e-8f4e-4b0e-9a55-0c1c1f3b2a11"

TOKEN: Final = "t" * 32
AUTH: Final = {"Authorization": f"Bearer {TOKEN}"}
SCAN: Final = {"force": True, "modules": ["fingerprint", "plugins"]}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _redis_on_port(port: int) -> Iterator[None]:
    """A throwaway docker redis (context lighter) on a given port; always removed."""
    name = f"plecost-test-cov-redis-{secrets.token_hex(4)}"
    run = subprocess.run(
        ["docker", "--context", "lighter", "run", "-d", "--rm", "--name", name,
         "-p", f"127.0.0.1:{port}:6379", "redis:7-alpine"],
        check=False, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    try:
        yield
    finally:
        subprocess.run(["docker", "--context", "lighter", "stop", "-t", "1", name], check=False, capture_output=True)


async def _poll(
    client: httpx.AsyncClient, scan_id: str, until: Callable[[str], bool], timeout: float = 90
) -> dict[str, object]:
    async with asyncio.timeout(timeout):
        while True:
            body = (await client.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()
            if until(body["status"]):
                return dict(body)
            await asyncio.sleep(0.3)

FINAL = {"done", "failed", "cancelled", "lost"}


@asynccontextmanager
async def api_app(
    redis_url: str, idle_timeout: int = 60, max_timeout: int = 120, max_rate_limit: int = 100, max_response_bytes: int = BUILTIN_MAX_RESPONSE_BYTES
) -> AsyncIterator[tuple[httpx.AsyncClient, ApiState]]:
    app = create_app(ApiSettings(
        redis_url=redis_url, api_token=TOKEN, signing_secret=SECRET, idle_timeout=idle_timeout,
        max_timeout=max_timeout, max_rate_limit=max_rate_limit, max_response_bytes=max_response_bytes,
    ))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api") as c,
    ):
        yield c, app.state.api


async def _enqueue(client: httpx.AsyncClient, url: str = "http://127.0.0.1:9/", **extra: object) -> str:
    r = await client.post("/v1/scans", headers=AUTH, json={"url": url, **SCAN, **extra})
    assert r.status_code == 202, r.text
    return str(r.json()["id"])


# --- 401 / 422 / 404 / 409 / 202 / 200 with a healthy Redis ---------------------------------------


async def test_every_route_401_and_enqueue_202_and_stats_200(redis_url: str) -> None:
    async with api_app(redis_url) as (c, _):
        for method, path in [("POST", "/v1/scans"), ("GET", f"/v1/scans/{UNKNOWN}"), ("GET", f"/v1/scans/{UNKNOWN}/sarif"),
                             ("DELETE", f"/v1/scans/{UNKNOWN}"), ("GET", "/v1/stats")]:
            r = await c.request(method, path, json={"url": "http://x.test"} if method == "POST" else None)
            assert r.status_code == 401, (method, path)
            assert r.headers["www-authenticate"] == "Bearer"
        scan_id = await _enqueue(c)
        r = await c.get(f"/v1/scans/{scan_id}", headers=AUTH)
        assert r.status_code == 200
        assert r.json()["status"] == "queued"
        assert (await c.get("/v1/stats", headers=AUTH)).status_code == 200
        await c.delete(f"/v1/scans/{scan_id}", headers=AUTH)


@pytest.mark.parametrize(
    ("ceiling", "extra"),
    [({"max_timeout": 20}, {"timeout": 21}), ({"max_rate_limit": 5}, {"rate_limit": 6}),
     ({"max_response_bytes": 2000}, {"max_response_bytes": 2001})],
)
async def test_422_each_operator_ceiling(redis_url: str, ceiling: dict[str, int], extra: dict[str, int]) -> None:
    async with api_app(redis_url, **ceiling) as (c, _):
        r = await c.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", **extra})
        assert r.status_code == 422
        assert "ceilings" in r.json()["detail"]


async def test_422_schema_scanoptions_and_invalid_uuid(redis_url: str) -> None:
    async with api_app(redis_url) as (c, _):
        r = await c.post("/v1/scans", headers=AUTH, json={"url": "ftp://x"})
        assert isinstance(r.json()["detail"], list)  # FastAPI list for schema errors
        r = await c.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "headers": {"Bad Header": "x"}})
        assert r.status_code == 422
        assert "Invalid header name" in r.json()["detail"]  # ScanOptions error: plain message
        assert (await c.get("/v1/scans/not-a-uuid", headers=AUTH)).status_code == 422


async def test_404_unknown_scan_on_get_sarif_and_delete(redis_url: str) -> None:
    async with api_app(redis_url) as (c, _):
        for method, suffix in [("GET", ""), ("GET", "/sarif"), ("DELETE", "")]:
            r = await c.request(method, f"/v1/scans/{UNKNOWN}{suffix}", headers=AUTH)
            assert r.status_code == 404, (method, suffix)
            assert r.json() == {"detail": "scan not found or expired"}


async def test_delete_404_when_the_scan_vanishes_after_the_cancel_mark(
    redis_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with api_app(redis_url) as (c, _):
        scan_id = await _enqueue(c)
        real = app_module._fetch
        calls = 0

        async def vanishing(state: ApiState, sid: UUID) -> tuple[ScanState, ScanOutput | None] | None:
            nonlocal calls
            calls += 1
            return await real(state, sid) if calls == 1 else None

        monkeypatch.setattr(app_module, "_fetch", vanishing)
        r = await c.delete(f"/v1/scans/{scan_id}", headers=AUTH)
        monkeypatch.undo()
        assert r.status_code == 404
        assert calls == 2
        await c.delete(f"/v1/scans/{scan_id}", headers=AUTH)


# --- 503: Redis unreachable ---------------------------------------------------------------------


async def test_503_on_every_authed_route_when_redis_is_down() -> None:
    async with api_app(f"redis://127.0.0.1:{_free_port()}/0") as (c, _):
        for method, path in [("POST", "/v1/scans"), ("GET", f"/v1/scans/{UNKNOWN}"), ("GET", f"/v1/scans/{UNKNOWN}/sarif"),
                             ("DELETE", f"/v1/scans/{UNKNOWN}"), ("GET", "/v1/stats"), ("GET", "/docs"), ("GET", "/openapi.json")]:
            r = await c.request(method, path, headers=AUTH, json={"url": "http://x.test"} if method == "POST" else None)
            assert r.status_code == 503, (method, path)
            assert r.json() == {"detail": "Redis is not reachable"}
        r = await c.get("/healthz")
        assert (r.status_code, r.json()) == (503, {"status": "degraded", "redis": False})


# --- status mapping with real workers -----------------------------------------------------------


async def test_queued_with_cancel_mark_is_cancelled_without_abort(redis_url: str) -> None:
    async with api_app(redis_url) as (c, st):
        scan_id = await _enqueue(c)
        await progress.mark_cancel(st.worker.redis, UUID(scan_id).hex)
        state = (await c.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()
        assert state["status"] == "cancelled"
        assert (await c.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)).status_code == 409


async def test_cancel_mark_before_start_makes_the_worker_raise_scan_cancelled(redis_url: str, tmp_path: Path) -> None:
    async with api_app(redis_url) as (c, st):
        scan_id = await _enqueue(c)
        await progress.mark_cancel(st.worker.redis, UUID(scan_id).hex)  # no abort: the task starts, sees the mark
        with worker_process(redis_url, tmp_path):
            state = await _poll(c, scan_id, lambda s: s in FINAL)
        assert state["status"] == "cancelled"
        assert state["error"] is None


async def test_done_then_malformed_and_unavailable_result(
    redis_url: str, fake_wordpress: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with api_app(redis_url) as (c, _):
        with worker_process(redis_url, tmp_path, "--allow-private-networks"):
            scan_id = await _enqueue(c, fake_wordpress)
            assert (await _poll(c, scan_id, lambda s: s in FINAL))["status"] == "done"
        orig = Worker.result_by_id

        async def malformed(self: Worker[None], task_id: str, timeout: int | None = None) -> TaskResult[object]:
            return dataclasses.replace(await orig(self, task_id, timeout), _result=123)

        async def unavailable(self: Worker[None], task_id: str, timeout: int | None = None) -> TaskResult[object]:
            raise TimeoutError

        monkeypatch.setattr(Worker, "result_by_id", malformed)
        r = await c.get(f"/v1/scans/{scan_id}", headers=AUTH)
        assert (r.json()["status"], r.json()["error"]) == ("failed", "malformed task result")
        assert (await c.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)).status_code == 409
        monkeypatch.setattr(Worker, "result_by_id", unavailable)
        r = await c.get(f"/v1/scans/{scan_id}", headers=AUTH)
        assert (r.json()["status"], r.json()["error"]) == ("failed", "result unavailable")
        monkeypatch.undo()
        sarif = await c.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)
        assert sarif.status_code == 200
        assert sarif.json()["version"] == "2.1.0"


async def test_failed_scan_reports_the_exception_message(redis_url: str, tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")  # a state dir below a regular file: the resume mkdir fails inside the scan
    async with api_app(redis_url) as (c, _):
        with worker_process(redis_url, tmp_path, "--state-dir", str(blocker / "sub")):
            scan_id = await _enqueue(c, brute_force_resume_enabled=True)
            state = await _poll(c, scan_id, lambda s: s in FINAL)
        assert state["status"] == "failed"
        assert isinstance(state["error"], str)
        assert state["error"]
        assert "worker lost" not in state["error"]
        r = await c.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)
        assert (r.status_code, r.json()) == (409, {"detail": "scan is failed, not done"})


async def test_worker_killed_mid_scan_then_reclaimed_is_failed_worker_lost(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    flags = ("--allow-private-networks", "--idle-timeout", "2")
    async with api_app(redis_url, idle_timeout=2) as (c, _):
        with worker_process(redis_url, tmp_path, *flags) as proc:
            scan_id = await _enqueue(c, slow_fake_wordpress)
            await _poll(c, scan_id, lambda s: s == "running", timeout=60)
            proc.kill()  # our own PID, no graceful shutdown
            proc.wait()
        (tmp_path / "w2").mkdir()
        with worker_process(redis_url, tmp_path / "w2", *flags):  # claims the stale message: tries > max_tries
            state = await _poll(c, scan_id, lambda s: s in FINAL, timeout=60)
        assert state["status"] == "failed"
        assert state["error"] == "worker lost or shut down"


async def test_delete_running_scan_maps_streaq_cancelled(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    async with api_app(redis_url) as (c, _):
        with worker_process(redis_url, tmp_path, "--allow-private-networks"):
            scan_id = await _enqueue(c, slow_fake_wordpress)
            await _poll(c, scan_id, lambda s: s == "running", timeout=60)
            d = await c.delete(f"/v1/scans/{scan_id}", headers=AUTH)
            assert d.status_code == 202
            state = await _poll(c, scan_id, lambda s: s == "cancelled", timeout=30)
        assert state["status"] == "cancelled"


# --- /healthz when Redis dies after the api is up, and comes back ----------------------------------


async def test_healthz_follows_redis_dying_and_coming_back_without_restarting_the_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module, "RECONNECT_DELAY", 0.3)
    port = _free_port()
    async with api_app(f"redis://127.0.0.1:{port}/0") as (c, _):
        with _redis_on_port(port):
            async with asyncio.timeout(60):
                while (await c.get("/healthz")).status_code != 200:
                    await asyncio.sleep(0.3)
            assert (await c.get("/v1/stats", headers=AUTH)).status_code == 200
        # container stopped: the api is still `ready`, so the ping itself raises
        async with asyncio.timeout(30):
            while (r := await c.get("/healthz")).status_code != 503:
                await asyncio.sleep(0.3)
        assert r.json() == {"status": "degraded", "redis": False}
        with _redis_on_port(port):
            async with asyncio.timeout(60):
                while (await c.get("/healthz")).status_code != 200:
                    await asyncio.sleep(0.3)
            assert (await c.get("/v1/stats", headers=AUTH)).status_code == 200


async def test_docs_and_openapi_behind_the_token(redis_url: str) -> None:
    async with api_app(redis_url) as (c, _):
        assert (await c.get("/openapi.json", headers=AUTH)).json()["info"]["title"] == "Plecost server"
        assert "swagger" in (await c.get("/docs", headers=AUTH)).text.lower()


async def test_running_scan_with_stale_progress_is_lost_and_not_lost_below_threshold(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "LOST_MARGIN", 0)
    async with api_app(redis_url, idle_timeout=2) as (c, _), api_app(redis_url) as (default, _):
        with worker_process(redis_url, tmp_path, "--allow-private-networks") as proc:
            scan_id = await _enqueue(c, slow_fake_wordpress)
            await _poll(c, scan_id, lambda s: s == "running", timeout=60)
            proc.kill()  # progress stops updating
            proc.wait()
            assert (await _poll(c, scan_id, lambda s: s == "lost", timeout=30))["status"] == "lost"
            assert (await default.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "running"
            await c.delete(f"/v1/scans/{scan_id}", headers=AUTH)
