"""`worker --check` / startup: a CVE DB that is not ready yet is a warning, a DB that can never work is a failure."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from plecost.database.engine import make_engine
from plecost.database.models import Base
from plecost.server import cli
from plecost.server import tasks as tasks_module

runner = CliRunner(env={"COLUMNS": "250", "NO_COLOR": "1"})
BASE = ["worker", "--signing-secret", "s", "--redis-url", "redis://unused"]


class _FakeServer:
    def run_sync(self) -> None:
        return None


async def _noop_ping(redis_url: str) -> None:
    return None


@pytest.fixture(autouse=True)
def stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_ping", _noop_ping)
    monkeypatch.setattr(tasks_module, "build_worker", lambda settings: (_FakeServer(), None))


async def _create_tables(url: str) -> None:
    engine = make_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    finally:
        await engine.dispose()


def _url(path: Path) -> str:
    return f"sqlite+aiosqlite:///{path}"


def test_missing_file_warns_and_exits_0(tmp_path: Path) -> None:
    result = runner.invoke(cli.app, [*BASE, "--check", "--db-url", _url(tmp_path / "none.db")])
    assert result.exit_code == 0
    assert "warning: CVE database not ready (Database file not found)" in result.output
    assert "scans run without CVEs until update-db finishes" in result.output
    assert result.output.rstrip().endswith("ok")


def test_empty_file_without_tables_warns_and_exits_0(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    db.write_bytes(b"")
    result = runner.invoke(cli.app, [*BASE, "--check", "--db-url", _url(db)])
    assert result.exit_code == 0
    assert "warning: CVE database not ready" in result.output
    assert result.output.rstrip().endswith("ok")


def test_database_with_tables_has_no_warning(tmp_path: Path) -> None:
    db = tmp_path / "ok.db"
    asyncio.run(_create_tables(_url(db)))
    result = runner.invoke(cli.app, [*BASE, "--check", "--db-url", _url(db)])
    assert result.exit_code == 0
    assert "warning" not in result.output


def test_unsupported_url_fails() -> None:
    result = runner.invoke(cli.app, [*BASE, "--check", "--db-url", "mysql://u:secret@h/db"])
    assert result.exit_code != 0
    assert "Unsupported database URL" in result.output
    assert "secret" not in result.output


def test_missing_asyncpg_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("importlib.util.find_spec", lambda name, *a: None)
    result = runner.invoke(cli.app, [*BASE, "--check", "--db-url", "postgresql+asyncpg://u:secret@h/db"])
    assert result.exit_code != 0
    assert "asyncpg" in result.output
    assert "secret" not in result.output


def test_startup_logs_warning_and_does_not_crash(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="plecost.server.cli"):
        result = runner.invoke(cli.app, [*BASE, "--db-url", _url(tmp_path / "none.db")])
    assert result.exit_code == 0
    assert any(
        r.levelno == logging.WARNING and "CVE database not ready" in r.getMessage() for r in caplog.records
    )
