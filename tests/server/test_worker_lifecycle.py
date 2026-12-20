"""Worker lifecycle: SIGTERM grace, heartbeat, `worker --check`. Real Redis, real worker subprocesses."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from streaq.task import StreaqError, Task, TaskStatus

from plecost.server import progress
from plecost.server.settings import WorkerSettings
from plecost.server.tasks import RunScanTask, build_worker

SECRET = "test-secret"
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]


def _spawn(redis_url: str, tmp_path: Path, name: str, *flags: str) -> subprocess.Popen[bytes]:
    log = (tmp_path / f"{name}.log").open("wb")
    return subprocess.Popen(
        [*CLI, "worker", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--db-url", f"sqlite+aiosqlite:///{tmp_path}/none.db", "--max-scans", "2",
         "--state-dir", str(tmp_path / "state"), "--allow-private-networks", *flags],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip


def _reap(*procs: subprocess.Popen[bytes]) -> None:
    """Kill only our own PIDs."""
    for p in procs:
        if p.poll() is None:
            p.kill()
        p.wait()


@asynccontextmanager
async def _queue(redis_url: str) -> AsyncIterator[tuple[RunScanTask, progress.RedisClient]]:
    settings = WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/nonexistent"))
    worker, run_scan = build_worker(settings)
    async with worker:
        yield run_scan, worker.redis


async def _until(cond: Callable[[], Awaitable[bool]], timeout: float, what: str) -> None:
    deadline = time.monotonic() + timeout
    while not await cond():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        await asyncio.sleep(0.2)


async def _running(task: Task[str]) -> bool:
    return await task.status() == TaskStatus.RUNNING


def _request(url: str, *modules: str) -> str:
    body: dict[str, object] = {"url": url, "force": True}
    if modules:
        body["modules"] = list(modules)
    return json.dumps(body)


async def _worker_ids(redis: progress.RedisClient) -> set[str]:
    return {w["worker_id"] for w in await progress.read_workers(redis)}


async def test_sigterm_hands_back_long_scan_and_next_worker_fails_it(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    w1 = _spawn(redis_url, tmp_path, "w1", "--shutdown-grace", "3")
    w2: subprocess.Popen[bytes] | None = None
    try:
        async with _queue(redis_url) as (run_scan, _redis):
            task = await run_scan.enqueue(_request(slow_fake_wordpress))
            await _until(lambda: _running(task), 60, "scan running")
            t0 = time.monotonic()
            w1.send_signal(signal.SIGTERM)
            w1.wait(timeout=3 + 15)
            assert time.monotonic() - t0 < 3 + 12
            assert await task.status() != TaskStatus.DONE  # handed back (streaq shows it queued), not finished
            w2 = _spawn(redis_url, tmp_path, "w2", "--idle-timeout", "2")
            res = await task.result(timeout=90)
            assert not res.success
            assert isinstance(res.exception, StreaqError)
            assert "Max retry attempts reached" in str(res.exception)
    finally:
        _reap(*(p for p in (w1, w2) if p is not None))


async def test_sigterm_lets_a_short_scan_finish_within_grace(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    w1 = _spawn(redis_url, tmp_path, "w1", "--shutdown-grace", "60")
    try:
        async with _queue(redis_url) as (run_scan, _redis):
            task = await run_scan.enqueue(_request(slow_fake_wordpress, "fingerprint"))
            await _until(lambda: _running(task), 60, "scan running")
            w1.send_signal(signal.SIGTERM)
            res = await task.result(timeout=60)
            assert res.success
            w1.wait(timeout=30)
            assert w1.returncode == 0
    finally:
        _reap(w1)


async def test_heartbeat_shows_capacity_and_running_then_expires(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    async with _queue(redis_url) as (run_scan, redis):
        before = await _worker_ids(redis)
        w1 = _spawn(redis_url, tmp_path, "w1", "--shutdown-grace", "1")
        try:
            async def _new() -> bool:
                return bool(await _worker_ids(redis) - before)

            await _until(_new, 30, "heartbeat")
            (wid,) = await _worker_ids(redis) - before
            task = await run_scan.enqueue(_request(slow_fake_wordpress))
            await _until(lambda: _running(task), 60, "scan running")

            async def _one_running() -> bool:
                return any(w["worker_id"] == wid and w["running"] == 1 for w in await progress.read_workers(redis))

            await _until(_one_running, 20, "running=1 in heartbeat")
            rec = next(w for w in await progress.read_workers(redis) if w["worker_id"] == wid)
            assert rec["max_scans"] == 2
            w1.send_signal(signal.SIGTERM)
            w1.wait(timeout=30)

            async def _gone() -> bool:
                return wid not in await _worker_ids(redis)

            await _until(_gone, progress.WORKER_TTL + 10, "heartbeat expiry")
        finally:
            _reap(w1)


def _check(redis_url: str, tmp_path: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*CLI, "worker", "--check", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--state-dir", str(tmp_path / "state"), *flags],
        check=False, capture_output=True, text=True, timeout=60, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip


def test_check_exit_zero_with_redis_up(redis_url: str, tmp_path: Path) -> None:
    res = _check(redis_url, tmp_path)
    assert res.returncode == 0, res.stderr
    assert "ok" in res.stdout


def test_check_nonzero_with_redis_down(tmp_path: Path) -> None:
    res = _check("redis://127.0.0.1:1/0", tmp_path)
    assert res.returncode != 0
    assert "cannot reach Redis" in res.stderr
