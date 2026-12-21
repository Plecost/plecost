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

import pytest
from streaq import StreaqError
from streaq.task import Task, TaskStatus

from plecost.server import progress
from plecost.server.settings import WorkerSettings
from plecost.server.tasks import RunScanTask, build_worker, run_heartbeat

SECRET = "test-secret"
HB_INTERVAL = 0.5  # short heartbeat so the expiry test does not wait the default 30 s
HB_TTL = 3
HB_FLAGS = ("--heartbeat-interval", str(HB_INTERVAL), "--heartbeat-ttl", str(HB_TTL))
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


async def _running(task: Task[..., str]) -> bool:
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
        w1 = _spawn(redis_url, tmp_path, "w1", "--shutdown-grace", "1", *HB_FLAGS)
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

            await _until(_gone, HB_TTL + 5, "heartbeat expiry")
        finally:
            _reap(w1)


async def test_heartbeat_loop_beats_at_once_and_survives_a_failed_beat() -> None:
    calls: list[float] = []

    async def beat() -> None:
        calls.append(time.monotonic())
        if len(calls) == 1:
            raise ConnectionError("redis blip")

    t0 = time.monotonic()
    task = asyncio.create_task(run_heartbeat(beat, 0.1))
    try:
        await _until(_at_least(calls, 3), 5, "three beats")
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert calls[0] - t0 < 0.05  # the first beat does not wait one interval


def _at_least(calls: list[float], n: int) -> Callable[[], Awaitable[bool]]:
    async def cond() -> bool:
        return len(calls) >= n

    return cond


def test_heartbeat_settings_are_validated() -> None:
    with pytest.raises(ValueError, match="heartbeat"):
        WorkerSettings(redis_url="r", signing_secret="s", state_dir=Path("/x"), heartbeat_interval=5, heartbeat_ttl=5)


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


async def _make_db(path: Path) -> str:
    from plecost.database.engine import make_engine
    from plecost.database.models import Base

    url = f"sqlite+aiosqlite:///{path}"
    engine = make_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    finally:
        await engine.dispose()
    return url


async def test_check_with_a_readable_db_url_is_ok(redis_url: str, tmp_path: Path) -> None:
    url = await _make_db(tmp_path / "ok.db")
    res = _check(redis_url, tmp_path, "--db-url", url)
    assert res.returncode == 0, res.stderr


def test_check_warns_when_the_db_is_not_ready(redis_url: str, tmp_path: Path) -> None:
    missing = _check(redis_url, tmp_path, "--db-url", f"sqlite+aiosqlite:///{tmp_path}/missing.db")
    garbage = tmp_path / "garbage.db"
    garbage.write_text("this is not a sqlite file" * 100)
    broken = _check(redis_url, tmp_path, "--db-url", f"sqlite+aiosqlite:///{garbage}")
    for res in (missing, broken):
        assert res.returncode == 0, res.stderr
        assert "warning: CVE database not ready" in res.stdout
    assert not (tmp_path / "missing.db").exists()  # the check must not create it


def test_check_without_db_url_only_checks_redis(redis_url: str, tmp_path: Path) -> None:
    res = _check(redis_url, tmp_path)
    assert res.returncode == 0
