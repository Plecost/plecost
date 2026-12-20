"""Coverage of the worker side: tasks, progress, settings and cli, every CLI flag, every worker path.

Worker paths run against a real `plecost-server worker` subprocess, real Redis and the fake WordPress.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from typing import TypeVar

import httpx
import pytest
import uvicorn
from coredis import Redis
from coredis.commands.request import CommandRequest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from streaq.task import Task, TaskStatus
from typer.testing import CliRunner

from plecost.server import cli, progress, tasks
from plecost.server.settings import ApiSettings, WorkerSettings
from plecost.server.tasks import ScanCancelledError, ScanOutput, build_worker
from tests.server.fake_wordpress import HOME

SECRET = "test-secret"
TOKEN = "t" * 32
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]
NOW = datetime(2026, 1, 1, tzinfo=UTC)
R = TypeVar("R")
runner = CliRunner(env={"COLUMNS": "250", "NO_COLOR": "1"})

# --- settings validation ------------------------------------------------------------------------


GOOD_API = ApiSettings("redis://r", TOKEN, "s")
GOOD_WORKER = WorkerSettings("redis://r", "s", Path("/x"))


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (lambda: ApiSettings("redis://r", "", "s"), "at least 32"),
        (lambda: ApiSettings("redis://r", "short", "s"), "at least 32"),
        (lambda: ApiSettings("redis://r", TOKEN, ""), "PLECOST_SIGNING_SECRET is required"),
        (lambda: replace(GOOD_API, max_concurrency=51), "--max-concurrency 51 is outside 1..50"),
        (lambda: replace(GOOD_API, max_concurrency=0), "--max-concurrency 0 is outside 1..50"),
        (lambda: replace(GOOD_API, max_timeout=121), "--max-timeout 121 is outside 1..120"),
        (lambda: replace(GOOD_API, max_timeout=0), "--max-timeout 0 is outside 1..120"),
        (lambda: replace(GOOD_API, max_rate_limit=101), "--max-rate-limit 101 is outside 1..100"),
        (lambda: replace(GOOD_API, max_rate_limit=0), "--max-rate-limit 0 is outside 1..100"),
        (lambda: replace(GOOD_API, max_response_bytes=16 * 1024 * 1024 + 1), "--max-response-bytes"),
        (lambda: replace(GOOD_API, max_response_bytes=0), "--max-response-bytes 0 is outside"),
    ],
)
def test_api_settings_validation_errors(build: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        build()


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (lambda: replace(GOOD_WORKER, max_scans=0), "--max-scans must be at least 1"),
        (lambda: replace(GOOD_WORKER, max_scans=-3), "--max-scans must be at least 1"),
        (lambda: WorkerSettings("redis://r", "", Path("/x")), "PLECOST_SIGNING_SECRET is required"),
        (lambda: WorkerSettings("r", "s", Path("/x"), heartbeat_interval=0.0), "--heartbeat-interval"),
        (lambda: WorkerSettings("r", "s", Path("/x"), heartbeat_interval=5.0, heartbeat_ttl=5), "--heartbeat-interval"),
    ],
)
def test_worker_settings_validation_errors(build: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        build()


# --- every CLI flag and env var -----------------------------------------------------------------

API_CASES: list[tuple[str, str, str, str, object]] = [
    ("--redis-url", "PLECOST_REDIS_URL", "redis://x:1/2", "redis_url", "redis://x:1/2"),
    ("--api-token", "PLECOST_API_TOKEN", TOKEN, "api_token", TOKEN),
    ("--signing-secret", "PLECOST_SIGNING_SECRET", "sec", "signing_secret", "sec"),
    ("--host", "PLECOST_HOST", "0.0.0.0", "host", "0.0.0.0"),
    ("--port", "PLECOST_PORT", "9001", "port", 9001),
    ("--max-concurrency", "PLECOST_MAX_CONCURRENCY", "7", "max_concurrency", 7),
    ("--max-timeout", "PLECOST_MAX_TIMEOUT", "8", "max_timeout", 8),
    ("--max-rate-limit", "PLECOST_MAX_RATE_LIMIT", "9", "max_rate_limit", 9),
    ("--max-response-bytes", "PLECOST_MAX_RESPONSE_BYTES", "1234", "max_response_bytes", 1234),
    ("--scan-timeout", "PLECOST_SCAN_TIMEOUT", "99", "scan_timeout", 99),
    ("--idle-timeout", "PLECOST_IDLE_TIMEOUT", "77", "idle_timeout", 77),
]
WORKER_CASES: list[tuple[str, str, str, str, object]] = [
    ("--redis-url", "PLECOST_REDIS_URL", "redis://x:1/2", "redis_url", "redis://x:1/2"),
    ("--signing-secret", "PLECOST_SIGNING_SECRET", "sec", "signing_secret", "sec"),
    ("--max-scans", "PLECOST_MAX_SCANS", "6", "max_scans", 6),
    ("--db-url", "PLECOST_DB_URL", "sqlite:///x.db", "db_url", "sqlite:///x.db"),
    ("--proxy", "PLECOST_PROXY", "http://p:3128", "proxy", "http://p:3128"),
    ("--state-dir", "PLECOST_STATE_DIR", "/tmp/st", "state_dir", Path("/tmp/st")),
    ("--scan-timeout", "PLECOST_SCAN_TIMEOUT", "99", "scan_timeout", 99),
    ("--shutdown-grace", "PLECOST_SHUTDOWN_GRACE", "11", "shutdown_grace", 11),
    ("--idle-timeout", "PLECOST_IDLE_TIMEOUT", "77", "idle_timeout", 77),
    ("--heartbeat-interval", "PLECOST_HEARTBEAT_INTERVAL", "1.5", "heartbeat_interval", 1.5),
    ("--heartbeat-ttl", "PLECOST_HEARTBEAT_TTL", "12", "heartbeat_ttl", 12),
]


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    """Stub both builders: they record the kwargs and stop the command with a ValueError (exit 2)."""
    got: dict[str, object] = {}

    def stop_api(**kwargs: object) -> ApiSettings:
        got.clear()
        got.update(kwargs)
        raise ValueError("stop here")

    def stop_worker(**kwargs: object) -> WorkerSettings:
        got.clear()
        got.update(kwargs)
        raise ValueError("stop here")

    monkeypatch.setattr(cli, "api_settings", stop_api)
    monkeypatch.setattr(cli, "worker_settings", stop_worker)
    for _, env, *_rest in API_CASES + WORKER_CASES:
        monkeypatch.delenv(env, raising=False)
    monkeypatch.delenv("PLECOST_ALLOW_PRIVATE_NETWORKS", raising=False)
    return got


@pytest.mark.parametrize(("flag", "env", "raw", "key", "expected"), API_CASES)
def test_api_flag_and_env(
    seen: dict[str, object], flag: str, env: str, raw: str, key: str, expected: object
) -> None:
    assert runner.invoke(cli.app, ["api", flag, raw]).exit_code == 2
    assert seen[key] == expected
    seen.clear()
    assert runner.invoke(cli.app, ["api"], env={env: raw}).exit_code == 2
    assert seen[key] == expected


@pytest.mark.parametrize(("flag", "env", "raw", "key", "expected"), WORKER_CASES)
def test_worker_flag_and_env(
    seen: dict[str, object], flag: str, env: str, raw: str, key: str, expected: object
) -> None:
    assert runner.invoke(cli.app, ["worker", flag, raw]).exit_code == 2
    assert seen[key] == expected
    seen.clear()
    assert runner.invoke(cli.app, ["worker"], env={env: raw}).exit_code == 2
    assert seen[key] == expected


def test_worker_allow_private_networks_flag_env_and_negation(seen: dict[str, object]) -> None:
    runner.invoke(cli.app, ["worker"])
    assert seen["allow_private_networks"] is False
    runner.invoke(cli.app, ["worker", "--allow-private-networks"])
    assert seen["allow_private_networks"] is True
    runner.invoke(cli.app, ["worker"], env={"PLECOST_ALLOW_PRIVATE_NETWORKS": "true"})
    assert seen["allow_private_networks"] is True
    runner.invoke(
        cli.app, ["worker", "--no-allow-private-networks"], env={"PLECOST_ALLOW_PRIVATE_NETWORKS": "true"}
    )
    assert seen["allow_private_networks"] is False


def test_builders_pass_every_value_through() -> None:
    a = cli.api_settings(
        redis_url="r", api_token=TOKEN, signing_secret="s", host="h", port=2, max_concurrency=3,
        max_timeout=4, max_rate_limit=5, max_response_bytes=6, scan_timeout=7, idle_timeout=8,
    )  # fmt: skip
    assert (a.host, a.port, a.max_concurrency, a.max_timeout, a.max_rate_limit) == ("h", 2, 3, 4, 5)
    assert (a.max_response_bytes, a.scan_timeout, a.idle_timeout) == (6, 7, 8)
    w = cli.worker_settings(
        redis_url="r", signing_secret="s", max_scans=2, db_url="d", allow_private_networks=True, proxy="p",
        state_dir=Path("/s"), scan_timeout=3, shutdown_grace=4, idle_timeout=5, heartbeat_interval=1.0,
        heartbeat_ttl=9,
    )  # fmt: skip
    assert (w.max_scans, w.db_url, w.allow_private_networks, w.proxy, w.state_dir) == (2, "d", True, "p", Path("/s"))
    assert (w.scan_timeout, w.shutdown_grace, w.idle_timeout, w.heartbeat_interval, w.heartbeat_ttl) == (3, 4, 5, 1.0, 9)


# --- progress branches --------------------------------------------------------------------------


@asynccontextmanager
async def _redis(url: str) -> AsyncIterator[Redis[str]]:
    client = Redis[str].from_url(url, decode_responses=True)
    async with client:
        yield client


class ExpiringRedis(Redis[str]):
    """Deletes the `ghost` worker key just before its GET: it expires between SCAN and GET."""

    async def execute_command(self, command: CommandRequest[R]) -> R:
        if command.name == b"GET" and "ghost" in str(command.keys):
            await self.delete([progress.worker_key("ghost")])
        return await super().execute_command(command)


async def test_module_done_of_another_module_keeps_current(redis_url: str) -> None:
    async with _redis(redis_url) as redis:
        w = progress.ProgressWriter(redis, "cov1", NOW)
        w.on_module_start("b")
        w.on_module_done("a")
        assert w._rec["current_module"] == "b"
        assert w._rec["modules_done"] == ["a"]


async def test_stop_without_start_still_flushes(redis_url: str) -> None:
    async with _redis(redis_url) as redis:
        w = progress.ProgressWriter(redis, "cov2", NOW)
        await w.stop(NOW)
        rec = await progress.read_progress(redis, "cov2")
        assert rec is not None and rec["finished_at"] == NOW
        await redis.delete([progress.progress_key("cov2")])


async def test_read_workers_skips_a_worker_that_expired_between_scan_and_get(redis_url: str) -> None:
    client = ExpiringRedis.from_url(redis_url, decode_responses=True)
    assert isinstance(client, ExpiringRedis)
    async with client:
        await progress.write_worker_heartbeat(client, "ghost", 1, 0, ttl=30)
        await progress.write_worker_heartbeat(client, "real-cov", 2, 1, ttl=30)
        try:
            ids = [w["worker_id"] for w in await progress.read_workers(client)]
            assert "real-cov" in ids
            assert "ghost" not in ids
        finally:
            await client.delete([progress.worker_key("real-cov")])


# --- tasks unit ---------------------------------------------------------------------------------


def test_plecost_version_falls_back_when_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> str:
        raise PackageNotFoundError(name)

    monkeypatch.setattr(tasks, "version", missing)
    assert tasks._plecost_version() == "0"


# --- worker end to end (real subprocess) --------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _login_app() -> Starlette:
    """Fake WordPress with one REST user and a wp-login.php that always rejects."""

    async def home(request: Request) -> Response:
        return Response(HOME, media_type="text/html")

    async def users(request: Request) -> Response:
        return JSONResponse([{"id": 1, "name": "admin", "slug": "admin"}])

    async def login(request: Request) -> Response:
        return Response('<div id="login_error">bad</div>', media_type="text/html")

    async def not_found(request: Request) -> Response:
        return Response("Not found", status_code=404)

    return Starlette(
        routes=[
            Route("/", home),
            Route("/wp-json/wp/v2/users", users),
            Route("/wp-login.php", login, methods=["GET", "POST"]),
            Route("/{path:path}", not_found),
        ]
    )


@pytest.fixture
async def login_wordpress() -> AsyncIterator[str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(_login_app(), host="127.0.0.1", port=port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            if task.done():
                await task
            await asyncio.sleep(0.02)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task


@contextmanager
def worker_process(redis_url: str, tmp_path: Path, *flags: str) -> Iterator[subprocess.Popen[bytes]]:
    """The real worker (TMPDIR inside tmp_path); stopped with SIGTERM, killed by PID if it lingers."""
    (tmp_path / "tmp").mkdir(exist_ok=True)
    log = (tmp_path / "worker.log").open("wb")
    proc = subprocess.Popen(
        [*CLI, "worker", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--db-url", f"sqlite+aiosqlite:///{tmp_path}/none.db", "--max-scans", "2",
         "--state-dir", str(tmp_path / "state"), "--allow-private-networks", *flags],
        stdout=log, stderr=subprocess.STDOUT,
        env={**os.environ, "NO_COLOR": "1", "TMPDIR": str(tmp_path / "tmp")},
    )  # fmt: skip
    try:
        yield proc
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


@asynccontextmanager
async def _queue(redis_url: str) -> AsyncIterator[tuple[tasks.RunScanTask, progress.RedisClient]]:
    worker, run_scan = build_worker(WorkerSettings(redis_url, SECRET, Path("/nonexistent")))
    async with worker:
        yield run_scan, worker.redis


def _req(url: str, **extra: object) -> str:
    return json.dumps({"url": url, "force": True, **extra})


async def test_failed_scan_is_reported_and_logged(redis_url: str, fake_wordpress: str, tmp_path: Path) -> None:
    with worker_process(redis_url, tmp_path):
        async with _queue(redis_url) as (run_scan, _):
            # require_cve_db with a database that does not exist: Scanner.run raises DatabaseNotFoundError
            task = await run_scan.enqueue(_req(fake_wordpress, require_cve_db=True))
            res = await task.result(timeout=60)
    assert not res.success
    assert "CVE database" in str(res.exception) or "DatabaseNotFoundError" in repr(res.exception)
    assert " failed" in (tmp_path / "worker.log").read_text()


async def test_scan_timeout_flag_cuts_the_scan_with_total_timeout_default(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    # --scan-timeout 20 -> total_timeout = max(1, 20 - 60) = 1 s, far below the ~0.5 s per request scan
    with worker_process(redis_url, tmp_path, "--scan-timeout", "20"):
        async with _queue(redis_url) as (run_scan, _):
            task = await run_scan.enqueue(_req(slow_fake_wordpress))
            res = await task.result(timeout=60)
    assert res.success
    assert ScanOutput.model_validate_json(res.result).report.timed_out


async def test_cancel_mark_before_start_runs_no_scan(redis_url: str, fake_wordpress: str, tmp_path: Path) -> None:
    async with _queue(redis_url) as (run_scan, redis):
        task = await run_scan.enqueue(_req(fake_wordpress))  # no worker yet: stays queued
        await progress.mark_cancel(redis, task.id)
        try:
            with worker_process(redis_url, tmp_path):
                res = await task.result(timeout=60)
        finally:
            await redis.delete([progress.cancel_key(task.id)])
    assert not res.success
    assert ScanCancelledError.__name__ in repr(res.exception) + str(res.exception)
    log = (tmp_path / "worker.log").read_text()
    assert "cancelled before start" in log
    assert "started:" not in log


async def test_abort_while_running_logs_cancelled(redis_url: str, slow_fake_wordpress: str, tmp_path: Path) -> None:
    with worker_process(redis_url, tmp_path):
        async with _queue(redis_url) as (run_scan, _):
            task = await run_scan.enqueue(_req(slow_fake_wordpress))
            await _until_running(task)
            assert await task.abort(timeout=10)
            res = await task.result(timeout=30)
            assert not res.success
    assert "scan " in (tmp_path / "worker.log").read_text()
    assert " cancelled\n" in (tmp_path / "worker.log").read_text()


async def _until_running(task: Task[[str], str]) -> None:
    deadline = time.monotonic() + 60
    while await task.status() != TaskStatus.RUNNING:
        assert time.monotonic() < deadline, "scan never started"
        await asyncio.sleep(0.2)


async def test_brute_force_passwords_use_a_temp_wordlist_and_resume_state(
    redis_url: str, login_wordpress: str, tmp_path: Path
) -> None:
    passwords = ["pw-one", "pw-two"]
    with worker_process(redis_url, tmp_path):
        async with _queue(redis_url) as (run_scan, _):
            task = await run_scan.enqueue(_req(
                login_wordpress, modules=["fingerprint", "users", "brute_force"], brute_force=True,
                brute_force_passwords=passwords, brute_force_resume_enabled=True,
            ))  # fmt: skip
            res = await task.result(timeout=120)
            assert res.success, res.exception
            scan_id = task.id
    state = json.loads((tmp_path / "state" / f"{scan_id}.json").read_text())
    digest = hashlib.sha256("\n".join(passwords).encode()).hexdigest()
    assert state["passwords_sha256"] == digest  # the brute force read the inline passwords
    assert state["progress"]["wp-login"]["admin"] == 2
    assert list((tmp_path / "tmp").glob("plecost-wl-*")) == []  # the temp wordlist is gone


# --- real api process ---------------------------------------------------------------------------


def test_api_command_serves_healthz_then_stops_on_sigterm(redis_url: str, tmp_path: Path) -> None:
    port = _free_port()
    log = (tmp_path / "api.log").open("wb")
    proc = subprocess.Popen(
        [*CLI, "api", "--redis-url", redis_url, "--api-token", TOKEN, "--signing-secret", SECRET,
         "--port", str(port)],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                resp = httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2)
                break
            except httpx.TransportError:
                assert time.monotonic() < deadline, (tmp_path / "api.log").read_text()
                time.sleep(0.2)
        assert resp.status_code == 200
        assert resp.json()["redis"] is True
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=20) is not None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        log.close()
