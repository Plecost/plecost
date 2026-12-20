"""Worker startup and `--check` warn that the SSRF guard is advisory when a proxy is in use."""
from __future__ import annotations

import dataclasses
import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from plecost.server import cli
from plecost.server import tasks as tasks_module
from plecost.server.settings import WorkerSettings

runner = CliRunner(env={"COLUMNS": "250", "NO_COLOR": "1"})
PROXY_ENV = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "PLECOST_PROXY"]
BASE = ["worker", "--signing-secret", "s", "--redis-url", "redis://unused"]


class _FakeServer:
    def run_sync(self) -> None:
        return None


@pytest.fixture(autouse=True)
def stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in PROXY_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "_ping", _noop_ping)
    monkeypatch.setattr(tasks_module, "build_worker", lambda settings: (_FakeServer(), None))


async def _noop_ping(redis_url: str) -> None:
    return None


def test_check_warns_with_proxy_flag() -> None:
    result = runner.invoke(cli.app, [*BASE, "--check", "--proxy", "http://p:3128"])
    assert result.exit_code == 0
    assert cli.PROXY_WARNING in result.output
    assert "ok" in result.output


@pytest.mark.parametrize("var", ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"])
def test_check_warns_with_each_env_var(var: str) -> None:
    result = runner.invoke(cli.app, [*BASE, "--check"], env={var: "http://p:3128"})
    assert result.exit_code == 0
    assert cli.PROXY_WARNING in result.output


def test_check_silent_without_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("plecost.engine.http_client._env_proxy_set", lambda: False)  # ignore the machine's own proxy config
    result = runner.invoke(cli.app, [*BASE, "--check"])
    assert result.exit_code == 0
    assert cli.PROXY_WARNING not in result.output


def test_check_silent_when_private_networks_allowed() -> None:
    result = runner.invoke(
        cli.app, [*BASE, "--check", "--allow-private-networks", "--proxy", "http://p:3128"], env={"HTTP_PROXY": "http://p"}
    )
    assert result.exit_code == 0
    assert cli.PROXY_WARNING not in result.output


def test_worker_logs_one_warning_with_proxy(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        result = runner.invoke(cli.app, [*BASE, "--proxy", "http://p:3128"])
    assert result.exit_code == 0
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [cli.PROXY_WARNING]


def test_worker_logs_warning_with_env_proxy(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        runner.invoke(cli.app, BASE, env={"ALL_PROXY": "socks5://p:1080"})
    assert cli.PROXY_WARNING in [r.getMessage() for r in caplog.records]


def test_worker_no_warning_without_proxy_or_with_private_networks(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr("plecost.engine.http_client._env_proxy_set", lambda: False)
    with caplog.at_level(logging.WARNING):
        runner.invoke(cli.app, BASE)
        runner.invoke(cli.app, [*BASE, "--allow-private-networks", "--proxy", "http://p"])
    assert cli.PROXY_WARNING not in [r.getMessage() for r in caplog.records]


def test_proxy_warning_pure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("plecost.engine.http_client._env_proxy_set", lambda: False)
    on = WorkerSettings(redis_url="r", signing_secret="s", state_dir=Path("/x"), proxy="http://p")
    assert cli._proxy_warning(on) == cli.PROXY_WARNING
    assert cli._proxy_warning(dataclasses.replace(on, allow_private_networks=True)) is None
