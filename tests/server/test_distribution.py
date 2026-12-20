"""Distribution: real Redis, real worker subprocesses, a slow fake WordPress. Who ran what comes from each worker's log."""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import datetime
from pathlib import Path

from plecost.server.settings import WorkerSettings
from plecost.server.tasks import ScanOutput, build_worker

SECRET = "test-secret"
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]
LOG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) INFO plecost\.server scan (\S+) (started|done)\b")


@contextmanager
def worker_process(redis_url: str, tmp_path: Path, name: str, max_scans: int) -> Iterator[Path]:
    """A real `plecost-server worker`; yields its log path; SIGTERM on exit, killed by PID if it lingers."""
    log_path = tmp_path / f"{name}.log"
    log = log_path.open("wb")
    proc = subprocess.Popen(
        [*CLI, "worker", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--db-url", f"sqlite+aiosqlite:///{tmp_path}/none.db", "--max-scans", str(max_scans),
         "--state-dir", str(tmp_path / f"state-{name}"), "--allow-private-networks"],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"},
    )  # fmt: skip
    try:
        yield log_path
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def intervals(log_path: Path) -> dict[str, tuple[datetime, datetime]]:
    """scan id -> (started, done) from one worker's log."""
    marks: dict[str, dict[str, datetime]] = {}
    for line in log_path.read_text().splitlines():
        m = LOG_LINE.match(line)
        if m:
            marks.setdefault(m[2], {})[m[3]] = datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S,%f")
    return {sid: (t["started"], t["done"]) for sid, t in marks.items() if len(t) == 2}


def max_concurrent(spans: list[tuple[datetime, datetime]]) -> int:
    events = sorted([(s, 1) for s, _ in spans] + [(e, -1) for _, e in spans], key=lambda ev: (ev[0], ev[1]))
    cur = peak = 0
    for _, delta in events:  # an end sorts before a start at the same instant
        cur += delta
        peak = max(peak, cur)
    return peak


async def run_scans(redis_url: str, url: str, count: int) -> list[str]:
    """Enqueue `count` scans, wait for all, return their ids; every one must be done."""
    worker, run_scan = build_worker(
        WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=Path("/nonexistent"))
    )
    async with worker:
        body = json.dumps({"url": url, "force": True, "modules": ["fingerprint", "plugins"]})
        tasks = [await run_scan.enqueue(body) for _ in range(count)]
        results = await asyncio.gather(*(t.result(timeout=180) for t in tasks))
    for res in results:
        assert res.success
        ScanOutput.model_validate_json(res.result)
    return [t.id for t in tasks]


def test_max_concurrent_counts_overlap() -> None:
    t = datetime(2026, 1, 1)

    def sec(n: int) -> datetime:
        return t.replace(second=n)

    assert max_concurrent([(sec(0), sec(5)), (sec(5), sec(9))]) == 1
    assert max_concurrent([(sec(0), sec(5)), (sec(4), sec(9))]) == 2


async def test_two_workers_both_run_scans_never_two_at_once(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    with ExitStack() as stack:
        logs = [stack.enter_context(worker_process(redis_url, tmp_path, f"w{i}", 1)) for i in range(2)]
        ids = await run_scans(redis_url, slow_fake_wordpress, 4)
    per_worker = [intervals(p) for p in logs]
    ran = [sid for spans in per_worker for sid in spans]
    assert sorted(ran) == sorted(ids)  # each scan ran exactly once
    assert all(per_worker), f"a worker ran nothing: {[len(s) for s in per_worker]}"
    for spans in per_worker:
        assert max_concurrent(list(spans.values())) == 1


async def test_single_worker_max_scans_2_runs_at_most_two_at_once(
    redis_url: str, slow_fake_wordpress: str, tmp_path: Path
) -> None:
    with worker_process(redis_url, tmp_path, "solo", 2) as log:
        ids = await run_scans(redis_url, slow_fake_wordpress, 3)
    spans = intervals(log)
    assert sorted(spans) == sorted(ids)
    assert max_concurrent(list(spans.values())) == 2
