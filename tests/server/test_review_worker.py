"""Fixes from the independent review of the worker side: progress write failures, URL logging, request bounds."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TypeVar

import pytest
from coredis import Redis
from coredis.commands.request import CommandRequest
from pydantic import ValidationError
from streaq.task import TaskStatus

from plecost.server import tasks
from plecost.server.models import MAX_WORDLIST_SIZE, ScanRequest
from plecost.server.progress import ProgressWriter, read_progress
from plecost.server.settings import WorkerSettings
from plecost.server.tasks import ScanOutput, build_worker

R = TypeVar("R")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECRET = "test-secret"


class FlakyRedis(Redis[str]):
    """A real client whose Nth SET raises a connection error (a Redis blip), then works again."""

    sets = 0
    fail_on = 0

    async def execute_command(self, command: CommandRequest[R]) -> R:
        if command.name == b"SET":
            self.sets += 1
            if self.sets == self.fail_on:
                raise ConnectionError("simulated redis blip")
        return await super().execute_command(command)


@asynccontextmanager
async def _flaky(url: str, fail_on: int) -> AsyncIterator[FlakyRedis]:
    client = FlakyRedis.from_url(url, decode_responses=True)
    assert isinstance(client, FlakyRedis)
    client.fail_on = fail_on
    async with client:
        await client.flushdb()
        try:
            yield client
        finally:
            await client.flushdb()


# --- 1. the flush loop survives a failed flush --------------------------------------------------


async def test_flush_loop_survives_one_failed_flush(redis_url: str, caplog: pytest.LogCaptureFixture) -> None:
    async with _flaky(redis_url, fail_on=3) as redis:  # SET 1 = start, 2 = first loop flush, 3 = fails
        writer = ProgressWriter(redis, "s1", NOW, interval=0.05)
        await writer.start()
        deadline = time.monotonic() + 5
        while redis.sets < 6:  # still flushing well after the failed one
            assert time.monotonic() < deadline, "the flush loop died after the failed flush"
            await asyncio.sleep(0.05)
        assert writer._task is not None
        assert not writer._task.done()
        before = await read_progress(redis, "s1")
        await asyncio.sleep(0.3)
        after = await read_progress(redis, "s1")
        assert before is not None
        assert after is not None
        assert before["updated_at"] is not None
        assert after["updated_at"] is not None
        assert after["updated_at"] > before["updated_at"]
        await writer.stop(NOW)
    assert "progress flush failed" in caplog.text


# --- 2/4. in-process worker: a failed final flush must not decide the outcome; the logged url is clean -------


@asynccontextmanager
async def _in_process_worker(redis_url: str) -> AsyncIterator[tasks.RunScanTask]:
    """The real worker loop in this process (so monkeypatch reaches it) plus a second client to enqueue."""
    ws = WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/nonexistent"),
                        allow_private_networks=True)
    worker, _ = build_worker(ws)
    runner = asyncio.create_task(worker.run_async())
    queue_worker, run_scan = build_worker(ws)
    try:
        async with queue_worker:
            yield run_scan
    finally:
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)


async def test_failed_last_flush_does_not_fail_a_finished_scan(
    redis_url: str, fake_wordpress: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    original = ProgressWriter._flush

    async def flush(self: ProgressWriter) -> None:
        if self._rec["finished_at"] is not None:  # only the last flush, written by stop()
            raise ConnectionError("simulated redis blip")
        await original(self)

    monkeypatch.setattr(ProgressWriter, "_flush", flush)
    caplog.set_level(logging.INFO, logger="plecost.server")
    async with _in_process_worker(redis_url) as run_scan:
        task = await run_scan.enqueue(json.dumps({"url": fake_wordpress, "force": True, "modules": ["fingerprint"]}))
        res = await task.result(timeout=60)
        assert res.success, res.exception
        assert await task.status() == TaskStatus.DONE
        assert ScanOutput.model_validate_json(res.result).report.scan_id == task.id
    assert "final progress flush failed" in caplog.text


async def test_scan_start_log_has_no_url_credentials(
    redis_url: str, fake_wordpress: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="plecost.server")
    url = fake_wordpress.replace("http://", "http://alice:s3cr3t-pw@")
    async with _in_process_worker(redis_url) as run_scan:
        task = await run_scan.enqueue(json.dumps({"url": url, "force": True, "modules": ["fingerprint"]}))
        res = await task.result(timeout=60)
        assert res.success, res.exception
    assert f"started: {fake_wordpress}" in caplog.text
    assert "s3cr3t-pw" not in caplog.text
    assert "alice" not in caplog.text


# --- 3. no resume state through the api ---------------------------------------------------------


def test_resume_field_is_gone_and_rejected() -> None:
    assert "brute_force_resume_enabled" not in ScanRequest.model_fields
    with pytest.raises(ValidationError):
        ScanRequest.model_validate({"url": "http://x.test", "brute_force_resume_enabled": True})


# --- 5. bounds on list and map fields ---------------------------------------------------------------

_URL = "http://x.test"


def _opts(n: int) -> dict[str, str]:
    return {f"k{i}": "v" for i in range(n)}


# (field, value at the limit, value over it)
_BOUNDS: list[tuple[str, Callable[[], object], Callable[[], object]]] = [
    ("modules", lambda: ["m"] * 100, lambda: ["m"] * 101),
    ("modules", lambda: ["m" * 256], lambda: ["m" * 257]),
    ("skip_modules", lambda: ["m"] * 100, lambda: ["m"] * 101),
    ("scope", lambda: ["h"] * 100, lambda: ["h"] * 101),
    ("headers", lambda: {f"X-{i}": "v" for i in range(50)}, lambda: {f"X-{i}": "v" for i in range(51)}),
    ("headers", lambda: {"X-A": "v" * 8192}, lambda: {"X-A": "v" * 8193}),
    ("headers", lambda: {"X" * 256: "v"}, lambda: {"X" * 257: "v"}),
    ("plugin_slugs", lambda: ["p"] * MAX_WORDLIST_SIZE, lambda: ["p"] * (MAX_WORDLIST_SIZE + 1)),
    ("theme_slugs", lambda: ["t"] * MAX_WORDLIST_SIZE, lambda: ["t"] * (MAX_WORDLIST_SIZE + 1)),
    ("plugin_slugs", lambda: ["p" * 256], lambda: ["p" * 257]),
    ("module_options", lambda: {f"m{i}": {"k": "v"} for i in range(50)}, lambda: {f"m{i}": {} for i in range(51)}),
    ("module_options", lambda: {"m": _opts(50)}, lambda: {"m": _opts(51)}),
    ("module_options", lambda: {"m": {"k": "v" * 8192}}, lambda: {"m": {"k": "v" * 8193}}),
    ("module_options", lambda: {"m": {"k" * 128: "v"}}, lambda: {"m": {"k" * 129: "v"}}),
]


@pytest.mark.parametrize(("field", "ok", "too_big"), _BOUNDS)
def test_request_field_bounds(field: str, ok: Callable[[], object], too_big: Callable[[], object]) -> None:
    assert getattr(ScanRequest.model_validate({"url": _URL, field: ok()}), field) == ok()
    with pytest.raises(ValidationError):
        ScanRequest.model_validate({"url": _URL, field: too_big()})


# --- 6. the temp wordlist is written off the event loop ---------------------------------------------


async def test_temp_wordlist_is_written_in_a_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = asyncio.to_thread

    async def spy(func: Callable[[], None]) -> None:
        calls.append(func.__name__)
        await real(func)

    monkeypatch.setattr(asyncio, "to_thread", spy)
    async with tasks.temp_wordlist(["a", "b"]) as path:
        assert path is not None
        assert Path(path).read_text() == "a\nb\n"
        assert Path(path).stat().st_mode & 0o777 == 0o600
    assert calls == ["write"]
    assert not Path(path).exists()
