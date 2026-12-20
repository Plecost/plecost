"""run_scan: unit tests for the helpers, integration with the worker as a real subprocess."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from streaq.task import TaskStatus
from streaq.types import StreaqCancelled

from plecost.server.report_model import ScanReport
from plecost.server.settings import WorkerSettings
from plecost.server.tasks import (
    ScanOutput,
    build_worker,
    effective_total_timeout,
    temp_wordlist,
)

SECRET = "test-secret"
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]


# --- unit ---------------------------------------------------------------------------------------


def test_total_timeout_defaults_to_scan_timeout_minus_margin() -> None:
    assert effective_total_timeout(None, 7200) == 7140
    assert effective_total_timeout(30.0, 7200) == 30.0
    assert effective_total_timeout(None, 10) == 1.0  # never zero or negative


async def test_temp_wordlist_is_written_private_and_deleted() -> None:
    async with temp_wordlist(["a", "b"]) as path:
        assert path is not None
        assert Path(path).read_text() == "a\nb\n"
        assert Path(path).stat().st_mode & 0o777 == 0o600
    assert not Path(path).exists()


async def test_temp_wordlist_deleted_when_the_body_raises() -> None:
    with pytest.raises(RuntimeError):
        async with temp_wordlist(["x"]) as path:
            assert path is not None
            seen = path
            raise RuntimeError
    assert not Path(seen).exists()


async def test_temp_wordlist_none() -> None:
    async with temp_wordlist(None) as path:
        assert path is None


def test_envelope_round_trip_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        ScanOutput.model_validate_json(json.dumps({"report": {}, "sarif": {}}))


# --- integration --------------------------------------------------------------------------------


def _settings(redis_url: str) -> WorkerSettings:
    return WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/nonexistent"))


@contextmanager
def worker_process(redis_url: str, tmp_path: Path, *flags: str) -> Iterator[subprocess.Popen[bytes]]:
    """The real `plecost-server worker`; stopped with SIGTERM, then killed by PID if it lingers."""
    log = (tmp_path / "worker.log").open("wb")
    proc = subprocess.Popen(
        [*CLI, "worker", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--db-url", f"sqlite+aiosqlite:///{tmp_path}/none.db", "--max-scans", "2",
         "--state-dir", str(tmp_path / "state"), *flags],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip
    try:
        yield proc
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


async def _scan(redis_url: str, url: str) -> ScanOutput:
    worker, run_scan = build_worker(_settings(redis_url))
    async with worker:
        task = await run_scan.enqueue(json.dumps({"url": url, "force": True, "modules": ["fingerprint", "plugins"]}))
        res = await task.result(timeout=120)
        return ScanOutput.model_validate_json(res.result)


async def test_scan_done_valid_report_finds_akismet(
    redis_url: str, fake_wordpress: str, tmp_path: Path
) -> None:
    with worker_process(redis_url, tmp_path, "--allow-private-networks"):
        out = await _scan(redis_url, fake_wordpress)
    assert isinstance(out.report, ScanReport)
    assert out.report.is_wordpress
    assert "akismet" in [p.slug for p in out.report.plugins]
    assert (tmp_path / "worker.log").read_text().count("done") >= 1


async def test_scan_blocked_without_allow_private_networks(
    redis_url: str, fake_wordpress: str, tmp_path: Path
) -> None:
    with worker_process(redis_url, tmp_path):
        out = await _scan(redis_url, fake_wordpress)
    errors = [e for e in out.report.errors if e.module == "pre-flight"]
    assert errors
    assert errors[0].kind == "blocked"


async def test_abort_running_scan_is_cancelled(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    with worker_process(redis_url, tmp_path, "--allow-private-networks"):
        worker, run_scan = build_worker(_settings(redis_url))
        async with worker:
            task = await run_scan.enqueue(json.dumps({"url": slow_fake_wordpress, "force": True}))
            async with asyncio.timeout(60):
                while await task.status() != TaskStatus.RUNNING:
                    await asyncio.sleep(0.2)
            assert await task.abort(timeout=10)
            res = await task.result(timeout=30)
            assert not res.success
            assert isinstance(res.exception, StreaqCancelled)
