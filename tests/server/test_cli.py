import re
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from plecost.server import cli
from plecost.server.settings import ApiSettings, WorkerSettings

TOKEN = "t" * 32
runner = CliRunner(env={"COLUMNS": "250", "NO_COLOR": "1"})

API_FLAGS = [
    "--redis-url", "--api-token", "--signing-secret", "--host", "--port", "--max-concurrency",
    "--max-timeout", "--max-rate-limit", "--max-response-bytes", "--scan-timeout", "--idle-timeout",
    "--result-ttl",
]  # fmt: skip
WORKER_FLAGS = [
    "--redis-url", "--signing-secret", "--max-scans", "--db-url", "--allow-private-networks",
    "--proxy", "--state-dir", "--scan-timeout", "--shutdown-grace", "--idle-timeout", "--check", "--result-ttl",
]  # fmt: skip
ENV_VARS = [
    "PLECOST_REDIS_URL", "PLECOST_API_TOKEN", "PLECOST_SIGNING_SECRET", "PLECOST_MAX_SCANS",
    "PLECOST_DB_URL", "PLECOST_HOST", "PLECOST_PORT", "PLECOST_PROXY", "PLECOST_STATE_DIR",
]  # fmt: skip


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(("command", "flags"), [("api", API_FLAGS), ("worker", WORKER_FLAGS)])
def test_help_lists_every_flag(command: str, flags: list[str]) -> None:
    result = runner.invoke(cli.app, [command, "--help"])
    assert result.exit_code == 0
    for flag in flags:
        assert flag in re.sub(r"\x1b\[[0-9;]*m", "", result.output)  # CI forces Rich colour


def test_pure_builders() -> None:
    settings = cli.api_settings(
        redis_url="redis://r", api_token=TOKEN, signing_secret="s", host="h", port=1,
        max_concurrency=2, max_timeout=3, max_rate_limit=4, max_response_bytes=5, scan_timeout=6,
    )  # fmt: skip
    assert (settings.port, settings.max_response_bytes, settings.scan_timeout) == (1, 5, 6)
    with pytest.raises(ValueError, match="at least 32"):
        cli.api_settings(
            redis_url="r", api_token="short", signing_secret="s", host="h", port=1,
            max_concurrency=1, max_timeout=1, max_rate_limit=1, max_response_bytes=1,
            scan_timeout=1,
        )  # fmt: skip


def test_worker_flag_and_env_both_set_a_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[dict[str, object]] = []

    def stop(**kwargs: object) -> WorkerSettings:
        seen.append(kwargs)
        raise ValueError("stop here")

    monkeypatch.setattr(cli, "worker_settings", stop)
    env = {"PLECOST_SIGNING_SECRET": "sec", "PLECOST_MAX_SCANS": "7", "PLECOST_PROXY": "http://p"}
    runner.invoke(cli.app, ["worker", "--db-url", "sqlite:///x.db", "--max-scans", "9"], env=env)
    got = seen[0]
    assert got["signing_secret"] == "sec"  # from env
    assert got["proxy"] == "http://p"  # from env
    assert got["db_url"] == "sqlite:///x.db"  # from flag
    assert got["max_scans"] == 9  # flag wins over env
    runner.invoke(cli.app, ["worker"], env=env)
    assert seen[1]["max_scans"] == 7  # env alone


def test_api_flag_and_env_both_set_a_value(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def stop(**kwargs: object) -> ApiSettings:
        seen.append(kwargs)
        raise ValueError("stop here")

    monkeypatch.setattr(cli, "api_settings", stop)
    env = {"PLECOST_API_TOKEN": TOKEN, "PLECOST_PORT": "9001"}
    runner.invoke(cli.app, ["api", "--host", "0.0.0.0", "--redis-url", "redis://x"], env=env)
    assert seen[0]["api_token"] == TOKEN  # env
    assert seen[0]["port"] == 9001  # env
    assert seen[0]["host"] == "0.0.0.0"  # flag
    assert seen[0]["redis_url"] == "redis://x"  # flag


@pytest.mark.parametrize(
    "args",
    [
        ["--signing-secret", "s"],  # no token
        ["--signing-secret", "s", "--api-token", "short"],
        ["--api-token", TOKEN],  # no signing secret
    ],
)
def test_api_refuses_bad_secrets(args: list[str]) -> None:
    result = runner.invoke(cli.app, ["api", *args])
    assert result.exit_code == 2
    assert "error:" in result.output


def test_worker_refuses_missing_signing_secret() -> None:
    result = runner.invoke(cli.app, ["worker"])
    assert result.exit_code == 2


def test_main_without_extra_exits_2_with_exact_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "streaq", None)  # makes `import streaq` raise ImportError
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert capsys.readouterr().err == (
        'plecost was installed without the server feature: pip install "plecost[server]"\n'
    )


def test_import_plecost_loads_no_server_deps() -> None:
    code = (
        "import sys, plecost;"
        "bad = [m for m in ('pydantic', 'fastapi', 'streaq') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], check=False, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("flag", "builtin"),
    [("--max-concurrency", 50), ("--max-timeout", 120), ("--max-rate-limit", 100),
     ("--max-response-bytes", 16 * 1024 * 1024)],
)  # fmt: skip
def test_ceiling_flags_say_they_only_lower_and_reject_a_higher_value(flag: str, builtin: int) -> None:
    helptext = " ".join(runner.invoke(cli.app, ["api", "--help"]).output.split())
    assert f"lowers the built-in maximum of {builtin}" in helptext
    result = runner.invoke(
        cli.app, ["api", "--signing-secret", "s", "--api-token", TOKEN, flag, str(builtin + 1)]
    )
    assert result.exit_code == 2
    assert f"can only lower the built-in maximum of {builtin}" in result.output


def test_builtin_maximums_match_the_request_model_bounds() -> None:
    from plecost.server import settings
    from plecost.server.models import ScanRequest

    def le(name: str) -> object:
        return next(m.le for m in ScanRequest.model_fields[name].metadata if hasattr(m, "le"))

    assert le("concurrency") == settings.BUILTIN_MAX_CONCURRENCY
    assert le("timeout") == settings.BUILTIN_MAX_TIMEOUT
    assert le("rate_limit") == settings.BUILTIN_MAX_RATE_LIMIT
    assert le("max_response_bytes") == settings.BUILTIN_MAX_RESPONSE_BYTES


def test_api_idle_timeout_flag_and_env_reach_the_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def stop(**kwargs: object) -> ApiSettings:
        seen.append(kwargs)
        raise ValueError("stop here")

    monkeypatch.setattr(cli, "api_settings", stop)
    base = ["api", "--signing-secret", "s", "--api-token", TOKEN]
    runner.invoke(cli.app, base, env={"PLECOST_IDLE_TIMEOUT": "15"})
    runner.invoke(cli.app, [*base, "--idle-timeout", "20"], env={"PLECOST_IDLE_TIMEOUT": "15"})
    assert [g["idle_timeout"] for g in seen] == [15, 20]


def test_result_ttl_flag_and_env_reach_the_settings_and_are_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def stop(**kwargs: object) -> ApiSettings:
        seen.append(kwargs)
        raise ValueError("stop here")

    monkeypatch.setattr(cli, "api_settings", stop)
    base = ["api", "--signing-secret", "s", "--api-token", TOKEN]
    runner.invoke(cli.app, base, env={"PLECOST_RESULT_TTL": "300"})
    runner.invoke(cli.app, [*base, "--result-ttl", "600"], env={"PLECOST_RESULT_TTL": "300"})
    runner.invoke(cli.app, base)
    assert [g["result_ttl"] for g in seen] == [300, 600, 86400]
    monkeypatch.undo()
    bad = runner.invoke(cli.app, [*base, "--result-ttl", "59"])
    assert bad.exit_code == 2
    assert "--result-ttl 59" in bad.output
    worker_bad = runner.invoke(cli.app, ["worker", "--signing-secret", "s", "--result-ttl", "604801"])
    assert worker_bad.exit_code == 2
    assert "--result-ttl 604801" in worker_bad.output


def test_cli_module_imports_no_heavy_dependency() -> None:
    """The guard in main() can only run if importing the cli module loads no server dependency."""
    code = (
        "import sys; sys.modules['fastapi'] = None; sys.modules['uvicorn'] = None;"
        "sys.modules['streaq'] = None; import plecost.server.cli"
    )
    result = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
