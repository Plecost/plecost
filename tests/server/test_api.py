"""REST API: integration through the real app (ASGI) and `plecost-server api` as a subprocess, with real workers."""
from __future__ import annotations

import asyncio
import os
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from plecost.server import app as app_module
from plecost.server.app import create_app
from plecost.server.settings import ApiSettings
from tests.server.docker_context import DOCKER_CONTEXT
from tests.server.test_worker import SECRET, worker_process

TOKEN = "t" * 32
AUTH = {"Authorization": f"Bearer {TOKEN}"}
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]
SCAN = {"force": True, "modules": ["fingerprint", "plugins"]}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _settings(redis_url: str, max_concurrency: int | None = None, idle_timeout: int | None = None) -> ApiSettings:
    base = ApiSettings(redis_url=redis_url, api_token=TOKEN, signing_secret=SECRET)
    return replace(
        base,
        max_concurrency=base.max_concurrency if max_concurrency is None else max_concurrency,
        idle_timeout=base.idle_timeout if idle_timeout is None else idle_timeout,
    )


@asynccontextmanager
async def _async_worker(redis_url: str, tmp_path: Path, *flags: str) -> AsyncIterator[None]:
    with worker_process(redis_url, tmp_path, *flags):
        yield


@asynccontextmanager
async def api(
    redis_url: str, max_concurrency: int | None = None, idle_timeout: int | None = None
) -> AsyncIterator[httpx.AsyncClient]:
    """The real app with its lifespan, called through ASGI (a fixture would split enter/exit across tasks)."""
    app = create_app(_settings(redis_url, max_concurrency, idle_timeout))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api") as c,
    ):
        yield c


async def _poll(
    client: httpx.AsyncClient, scan_id: str, until: Callable[[str], bool], timeout: float = 90
) -> dict[str, object]:
    async with asyncio.timeout(timeout):
        while True:
            body = (await client.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()
            if until(body["status"]):
                return dict(body)
            await asyncio.sleep(0.3)


# --- auth, 404, 422, health ---------------------------------------------------------------------


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer nope"}, {"Authorization": f"Basic {TOKEN}"}])
@pytest.mark.parametrize("path", ["/v1/stats", "/docs", "/openapi.json", "/v1/scans/6f4f7a3e-8f4e-4b0e-9a55-0c1c1f3b2a11"])
async def test_401_without_or_with_wrong_token(redis_url: str, path: str, headers: dict[str, str]) -> None:
    async with api(redis_url) as client:
        r = await client.get(path, headers=headers)
        assert r.status_code == 401
        assert r.json() == {"detail": "invalid or missing bearer token"}


async def test_401_on_post_and_delete(redis_url: str) -> None:
    async with api(redis_url) as client:
        assert (await client.post("/v1/scans", json={"url": "http://x.test"})).status_code == 401
        assert (await client.delete("/v1/scans/6f4f7a3e-8f4e-4b0e-9a55-0c1c1f3b2a11")).status_code == 401


async def test_openapi_and_docs_behind_the_token_are_complete(redis_url: str) -> None:
    async with api(redis_url) as client:
        schema = (await client.get("/openapi.json", headers=AUTH)).json()
        assert set(schema["paths"]) == {"/v1/scans", "/v1/scans/{scan_id}", "/v1/scans/{scan_id}/sarif", "/v1/scans/{scan_id}/result", "/v1/stats", "/healthz"}
        for path, methods in schema["paths"].items():
            for op in methods.values():
                assert op["summary"] and op["tags"], path
        assert set(schema["paths"]["/v1/scans/{scan_id}/sarif"]["get"]["responses"]) >= {"200", "401", "404", "409"}
        assert "swagger" in (await client.get("/docs", headers=AUTH)).text.lower()


async def test_healthz_is_open_and_ok(redis_url: str) -> None:
    async with api(redis_url) as client:
        r = await client.get("/healthz")
        assert r.status_code == 200
        assert r.json() == {"status": "ok", "redis": True}


async def test_404_unknown_scan(redis_url: str) -> None:
    async with api(redis_url) as client:
        unknown = "6f4f7a3e-8f4e-4b0e-9a55-0c1c1f3b2a11"
        for method, path in [("GET", ""), ("GET", "/sarif"), ("DELETE", "")]:
            r = await client.request(method, f"/v1/scans/{unknown}{path}", headers=AUTH)
            assert r.status_code == 404, (method, path)
            assert r.json() == {"detail": "scan not found or expired"}


async def test_422_scanoptions_validation_before_enqueue(redis_url: str) -> None:
    async with api(redis_url) as client:
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "headers": {"Bad Header": "x"}})
        assert r.status_code == 422
        assert isinstance(r.json()["detail"], str)
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "plugin_slugs": ["../etc/passwd"]})
        assert r.status_code == 422
        assert isinstance(r.json()["detail"], str)


async def test_422_out_of_bounds_field_and_unknown_field(redis_url: str) -> None:
    async with api(redis_url) as client:
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "concurrency": 500})
        assert r.status_code == 422
        assert r.json()["detail"][0]["loc"] == ["body", "concurrency"]
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "ftp://x.test"})
        assert r.status_code == 422
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "proxy": "http://evil"})
        assert r.status_code == 422


async def test_422_operator_ceiling(redis_url: str) -> None:
    async with api(redis_url, max_concurrency=5) as c:
        r = await c.post("/v1/scans", headers=AUTH, json={"url": "http://x.test", "concurrency": 6})
    assert r.status_code == 422
    assert "ceilings" in r.json()["detail"]


async def test_healthz_503_and_routes_503_when_redis_is_down() -> None:
    async with api(f"redis://127.0.0.1:{_free_port()}/0") as c:
        r = await c.get("/healthz")
        assert r.status_code == 503
        assert r.json() == {"status": "degraded", "redis": False}
        assert (await c.get("/v1/stats", headers=AUTH)).status_code == 503
        assert (await c.get("/v1/stats")).status_code == 401  # auth is checked first


@contextmanager
def _redis_on_port(port: int) -> Iterator[None]:
    """A throwaway docker redis (context lighter) on a given port; always removed."""
    name = f"plecost-test-late-redis-{secrets.token_hex(4)}"
    run = subprocess.run(
        ["docker", "--context", DOCKER_CONTEXT, "run", "-d", "--rm", "--name", name,
         "-p", f"127.0.0.1:{port}:6379", "redis:7-alpine"],
        check=False, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    try:
        yield
    finally:
        subprocess.run(["docker", "--context", DOCKER_CONTEXT, "stop", "-t", "1", name], check=False, capture_output=True)


async def test_api_recovers_when_redis_comes_up_after_the_api_started(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module, "RECONNECT_DELAY", 0.3)
    port = _free_port()
    async with api(f"redis://127.0.0.1:{port}/0") as c:
        assert (await c.get("/healthz")).status_code == 503
        assert (await c.get("/v1/stats", headers=AUTH)).status_code == 503
        with _redis_on_port(port):
            async with asyncio.timeout(60):
                while (await c.get("/healthz")).status_code != 200:
                    await asyncio.sleep(0.3)
            r = await c.post("/v1/scans", headers=AUTH, json={"url": "http://x.test"})
            assert r.status_code == 202, r.text
            assert (await c.get("/v1/stats", headers=AUTH)).status_code == 200


# --- with a real worker ---------------------------------------------------------------------------


async def test_running_scan_is_lost_after_the_configured_idle_timeout(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "LOST_MARGIN", 0)  # threshold = idle_timeout seconds
    async with api(redis_url, idle_timeout=2) as short, api(redis_url) as default:
        with worker_process(redis_url, tmp_path, "--allow-private-networks") as proc:
            r = await short.post("/v1/scans", headers=AUTH, json={"url": slow_fake_wordpress, "force": True})
            scan_id = r.json()["id"]
            await _poll(short, scan_id, lambda s: s == "running", timeout=60)
            proc.kill()  # our own PID: progress stops updating
            proc.wait()
            state = await _poll(short, scan_id, lambda s: s == "lost", timeout=30)
            assert state["status"] == "lost"
            # the default threshold (60 s) still says running
            assert (await default.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "running"
            await short.delete(f"/v1/scans/{scan_id}", headers=AUTH)


async def test_post_poll_done_with_valid_report_and_sarif(
    redis_url: str, fake_wordpress: str, tmp_path: Path
) -> None:
    async with api(redis_url) as client, _async_worker(redis_url, tmp_path, "--allow-private-networks"):
        r = await client.post("/v1/scans", headers=AUTH, json={"url": fake_wordpress, **SCAN})
        assert r.status_code == 202
        accepted = r.json()
        assert accepted["status_url"] == f"/v1/scans/{accepted['id']}"
        state = await _poll(client, accepted["id"], lambda s: s in {"done", "failed", "cancelled", "lost"})
        assert state["status"] == "done", state
        result = state["result"]
        assert isinstance(result, dict)
        assert result["scan_id"].replace("-", "") == accepted["id"].replace("-", "")
        assert "akismet" in [p["slug"] for p in result["plugins"]]
        assert state["created_at"] and state["started_at"] and state["finished_at"]
        sarif = await client.get(f"/v1/scans/{accepted['id']}/sarif", headers=AUTH)
        assert sarif.status_code == 200
        assert sarif.headers["content-type"].startswith("application/sarif+json")
        assert sarif.json()["version"] == "2.1.0"


async def test_scan_blocked_by_ssrf_guard_is_done_with_error_in_report(
    redis_url: str, fake_wordpress: str, tmp_path: Path
) -> None:
    async with api(redis_url) as client, _async_worker(redis_url, tmp_path):
        r = await client.post("/v1/scans", headers=AUTH, json={"url": fake_wordpress, **SCAN})
        state = await _poll(client, r.json()["id"], lambda s: s in {"done", "failed", "cancelled", "lost"})
    assert state["status"] == "done"
    assert isinstance(state["result"], dict)
    assert any(e["module"] == "pre-flight" and e["kind"] == "blocked" for e in state["result"]["errors"])


async def test_delete_queued_scan_with_no_worker_is_cancelled(redis_url: str) -> None:
    async with api(redis_url) as client:
        r = await client.post("/v1/scans", headers=AUTH, json={"url": "http://127.0.0.1:9/", **SCAN})
        scan_id = r.json()["id"]
        assert (await client.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "queued"
        assert (await client.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)).status_code == 409
        d = await client.delete(f"/v1/scans/{scan_id}", headers=AUTH)
        assert d.status_code == 202
        assert d.json()["status"] == "cancelled"
        assert (await client.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "cancelled"


async def test_delete_running_scan_is_cancelled(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    async with api(redis_url) as client, _async_worker(redis_url, tmp_path, "--allow-private-networks"):
        r = await client.post("/v1/scans", headers=AUTH, json={"url": slow_fake_wordpress, "force": True})
        scan_id = r.json()["id"]
        await _poll(client, scan_id, lambda s: s == "running", timeout=60)
        assert (await client.delete(f"/v1/scans/{scan_id}", headers=AUTH)).status_code == 202
        state = await _poll(client, scan_id, lambda s: s != "running", timeout=30)
    assert state["status"] == "cancelled"


async def test_stats_show_worker_capacity(redis_url: str, tmp_path: Path) -> None:
    async with api(redis_url) as client:
        with worker_process(redis_url, tmp_path):
            async with asyncio.timeout(30):
                while True:
                    stats = (await client.get("/v1/stats", headers=AUTH)).json()
                    if stats["workers"] >= 1:
                        break
                    await asyncio.sleep(0.3)
        assert stats["capacity"] >= 2  # this worker runs --max-scans 2; other workers' heartbeats may linger
        assert stats["running"] >= 0
        assert stats["queued"] >= 0


# --- the real command -----------------------------------------------------------------------------


def test_plecost_server_api_subprocess(redis_url: str, tmp_path: Path) -> None:
    port = _free_port()
    log = (tmp_path / "api.log").open("wb")
    proc = subprocess.Popen(
        [*CLI, "api", "--redis-url", redis_url, "--api-token", TOKEN, "--signing-secret", SECRET,
         "--port", str(port)],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                if httpx.get(f"{base}/healthz").status_code == 200:
                    break
            except httpx.TransportError:
                pass
            assert proc.poll() is None, (tmp_path / "api.log").read_text()
            assert time.monotonic() < deadline, "api did not start"
            time.sleep(0.2)
        assert httpx.get(f"{base}/v1/stats").status_code == 401
        assert httpx.get(f"{base}/v1/stats", headers=AUTH).status_code == 200
        assert httpx.get(f"{base}/openapi.json", headers=AUTH).json()["info"]["title"] == "Plecost server"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()
