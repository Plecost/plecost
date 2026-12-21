"""Fixes from the independent review of the api/cli side: each test failed before its fix."""
from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from streaq import Worker
from streaq.task import TaskResult, TaskStatus
from typer.testing import CliRunner

from plecost.server import cli, progress
from plecost.server import settings as settings_module
from plecost.server.settings import ApiSettings, WorkerSettings
from tests.server.test_cov_api import AUTH, FINAL, _enqueue, _poll, api_app
from tests.server.test_worker import SECRET, worker_process

TOKEN = "t" * 32
runner = CliRunner(env={"COLUMNS": "250", "NO_COLOR": "1"})


# 1. a result with a field this api does not know is a clean `failed`, not a 500
async def test_result_from_a_newer_worker_is_failed_not_500(
    redis_url: str, fake_wordpress: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with api_app(redis_url) as (c, _):
        with worker_process(redis_url, tmp_path, "--allow-private-networks"):
            scan_id = await _enqueue(c, fake_wordpress)
            assert (await _poll(c, scan_id, lambda s: s in FINAL))["status"] == "done"
        orig = Worker.result_by_id

        async def newer(self: Worker[None], task_id: str, timeout: int | None = None) -> TaskResult[object]:
            res = await orig(self, task_id, timeout)
            assert isinstance(res.result, str)
            return dataclasses.replace(res, _result=json.dumps({**json.loads(res.result), "added_later": 1}))

        monkeypatch.setattr(Worker, "result_by_id", newer)
        r = await c.get(f"/v1/scans/{scan_id}", headers=AUTH)
        assert r.status_code == 200
        assert (r.json()["status"], r.json()["error"]) == ("failed", "result format not understood by this api version")
        assert (await c.get(f"/v1/scans/{scan_id}/sarif", headers=AUTH)).status_code == 409


# 2. idle_timeout must stay above the progress flush interval
def test_idle_timeout_must_be_above_the_flush_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    for cls_args in (
        lambda v: ApiSettings(redis_url="r", api_token=TOKEN, signing_secret="s", idle_timeout=v),
        lambda v: WorkerSettings(redis_url="r", signing_secret="s", state_dir=Path("/s"), idle_timeout=v),
    ):
        with pytest.raises(ValueError, match="idle-timeout"):
            cls_args(0)
        cls_args(1)  # 1 + the 30 s margin is far above 3 flush intervals
    monkeypatch.setattr(settings_module, "LOST_MARGIN", 0)
    with pytest.raises(ValueError, match="idle-timeout"):
        ApiSettings(redis_url="r", api_token=TOKEN, signing_secret="s", idle_timeout=5)
    ApiSettings(redis_url="r", api_token=TOKEN, signing_secret="s", idle_timeout=6)


# 3. `lost` needs a heartbeat written by a worker, never the api's created_at
async def test_long_queued_scan_is_not_lost(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async with api_app(redis_url, idle_timeout=1) as (c, st):
        scan_id = uuid4()
        old = datetime.now(UTC) - timedelta(hours=1)
        await progress.write_created(st.worker.redis, scan_id.hex, old)

        async def running(self: Worker[None], task_id: str) -> TaskStatus:
            return TaskStatus.RUNNING

        monkeypatch.setattr(Worker, "status_by_id", running)
        assert (await c.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "running"
        # once a worker wrote its heartbeat (started_at set) the same staleness does mean lost
        rec = await progress.read_progress(st.worker.redis, scan_id.hex)
        assert rec is not None
        rec["started_at"] = old
        await st.worker.redis.set(progress.progress_key(scan_id.hex), progress._progress.dump_json(rec).decode())
        assert (await c.get(f"/v1/scans/{scan_id}", headers=AUTH)).json()["status"] == "lost"


# 4. URLs with passwords never reach the terminal
def test_worker_check_masks_redis_and_db_passwords(tmp_path: Path, redis_url: str) -> None:
    args = ["worker", "--check", "--signing-secret", SECRET, "--state-dir", str(tmp_path)]
    bad_redis = runner.invoke(cli.app, [*args, "--redis-url", "redis://:redispw@127.0.0.1:1/0"])
    assert bad_redis.exit_code != 0
    assert "redispw" not in bad_redis.output
    assert "127.0.0.1:1" in bad_redis.output
    bad_db = runner.invoke(
        cli.app, [*args, "--redis-url", redis_url, "--db-url", "postgresql+asyncpg://u:dbpw@127.0.0.1:1/x"]
    )
    assert bad_db.exit_code == 0  # an unreachable CVE DB is a warning, not a restart loop
    assert "CVE database not ready" in bad_db.output
    assert "dbpw" not in bad_db.output


# 5. engine finding (read-only): an env proxy in the worker process turns the connect-time SSRF guard off
@pytest.mark.parametrize("var", ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"])
def test_env_proxy_disables_the_connect_time_guard(monkeypatch: pytest.MonkeyPatch, var: str) -> None:
    from plecost.engine.http_client import PlecostHTTPClient
    from plecost.models import ScanOptions

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    opts = ScanOptions(url="http://127.0.0.1:1", allow_private_networks=False)
    assert PlecostHTTPClient(opts)._guarded is True
    monkeypatch.setenv(var, "http://proxy.internal:3128")
    assert PlecostHTTPClient(opts)._guarded is False  # documents the current behaviour (see report)
