"""PC-0: every new `scan` flag lands in the right ScanOptions field; bad headers exit 2."""
from __future__ import annotations

import base64
from datetime import datetime
from typing import Any

import pytest
from typer.testing import CliRunner

from plecost.cli import app
from plecost.models import Finding, ScanOptions, ScanResult, ScanSummary, Severity, validate_headers

runner = CliRunner()


class _CapturedScanner:
    captured: list[ScanOptions] = []

    def __init__(self, opts: ScanOptions, **_: Any) -> None:
        type(self).captured.append(opts)
        self._opts = opts

    async def run(self) -> ScanResult:
        return ScanResult(
            scan_id="t", url=self._opts.url, timestamp=datetime.now(), duration_seconds=0.0,
            is_wordpress=True, wordpress_version=None, plugins=[], themes=[], users=[],
            waf_detected=None, findings=[], summary=ScanSummary(),
        )


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> list[ScanOptions]:
    _CapturedScanner.captured = []
    monkeypatch.setattr("plecost.scanner.Scanner", _CapturedScanner)
    return _CapturedScanner.captured


def _scan(*args: str) -> Any:
    return runner.invoke(app, ["scan", "https://t.example", *args])


def test_defaults_keep_previous_behaviour(captured: list[ScanOptions]) -> None:
    assert _scan().exit_code == 0
    o = captured[0]
    assert o.headers == {} and o.rate_limit is None and o.scope == []
    assert o.follow_redirects is True and o.total_timeout is None
    assert o.brute_force_resume is None and o.brute_force_xmlrpc_multicall is False
    assert o.user_agent == ScanOptions.user_agent


def test_every_flag_lands_in_its_field(captured: list[ScanOptions]) -> None:
    r = _scan(
        "-H", "X-Api-Key: abc", "--cookie", "a=1; b=2", "--http-auth", "bob:s3:cret",
        "--vhost", "staging.example", "--user-agent", "UA/1", "--rate-limit", "2.5",
        "--scope", "a.example, *.cdn.example", "--no-follow-redirects", "--max-duration", "30",
        "--brute-force-resume", "/tmp/state.json", "--brute-force-multicall",
        "--format", "sarif", "--fail-on", "none",
    )
    assert r.exit_code == 0, r.output
    o = captured[0]
    assert o.headers == {
        "X-Api-Key": "abc",
        "Cookie": "a=1; b=2",
        "Authorization": "Basic " + base64.b64encode(b"bob:s3:cret").decode(),
        "Host": "staging.example",
    }
    assert (o.user_agent, o.rate_limit, o.scope) == ("UA/1", 2.5, ["a.example", "*.cdn.example"])
    assert o.follow_redirects is False and o.total_timeout == 30
    assert o.brute_force_resume == "/tmp/state.json" and o.brute_force_xmlrpc_multicall is True


def test_http_auth_from_envvar(captured: list[ScanOptions]) -> None:
    r = runner.invoke(app, ["scan", "https://t.example"], env={"PLECOST_HTTP_AUTH": "u:p"})
    assert r.exit_code == 0
    assert captured[0].headers["Authorization"].startswith("Basic ")
    assert captured[0].http_auth_header == captured[0].headers["Authorization"]


@pytest.mark.parametrize(
    "args",
    [
        ["-H", "no-colon"],
        ["-H", "Bad Name: v"],
        ["-H", "X-A: v\r\nX-B: w"],
        ["-H", "Content-Length: 5"],
        ["-H", "Authorization: Bearer x", "--http-auth", "a:b"],
        ["-H", "cookie: a=1", "--cookie", "b=2"],
        ["--http-auth", "nocolon"],
        ["--rate-limit", "0"],
        ["--format", "xml"],
        ["--fail-on", "bogus"],
    ],
)
def test_bad_input_exits_2(args: list[str], captured: list[ScanOptions]) -> None:
    assert _scan(*args).exit_code == 2
    assert captured == []


def test_scan_options_validates_headers_for_library_callers() -> None:
    with pytest.raises(ValueError):
        ScanOptions(url="https://x", headers={"X-A": "v\nInjected: 1"})
    with pytest.raises(ValueError):
        ScanOptions(url="https://x", headers={"Transfer-Encoding": "chunked"})
    validate_headers({"X-Ok": "fine"})


def test_repr_hides_headers_and_credentials() -> None:
    r = repr(ScanOptions(url="https://x", headers={"Cookie": "SECRET1"}, credentials=("u", "SECRET2")))
    assert "SECRET1" not in r and "SECRET2" not in r


def test_new_finding_fields_default_empty() -> None:
    f = Finding(
        id="PC-BKP-001", remediation_id="REM-BKP-001", title="t", severity=Severity.CRITICAL,
        description="d", evidence={}, remediation="r", references=[], cvss_score=None, module="backups",
    )
    assert f.epss is None and f.exploit_refs == [] and f.category == "backup_files"


def test_modules_list_shows_new_modules() -> None:
    r = runner.invoke(app, ["modules", "list"])
    assert r.exit_code == 0 and "backups" in r.output and "media" in r.output
