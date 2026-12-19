"""py.typed shipping, ScanOptions credential hint, Finding cvss/cvss_score consistency."""
from __future__ import annotations

import dataclasses
import importlib.resources

import pytest

from plecost.models import Finding, ScanOptions, Severity


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = dict(
        id="PC-X-001", remediation_id="REM-X-001", title="t", severity=Severity.LOW,
        description="d", evidence={}, remediation="r", references=[], cvss_score=None, module="m",
    )
    base.update(kw)
    return Finding(**base)  # type: ignore[arg-type]


def test_py_typed_marker_is_in_the_package() -> None:
    assert importlib.resources.files("plecost").joinpath("py.typed").is_file()


def test_scan_options_user_password_hint() -> None:
    with pytest.raises(TypeError, match=r"credentials=\(user, password\)"):
        ScanOptions(url="https://x", user="a", password="b")  # type: ignore[call-arg]


def test_scan_options_credentials_and_replace_still_work() -> None:
    opts = ScanOptions(url="https://x", credentials=("a", "b"))
    assert dataclasses.replace(opts, verify_ssl=False).credentials == ("a", "b")


def test_finding_cvss_alias_is_synced_both_ways() -> None:
    assert _finding(cvss_score=7.5).cvss == 7.5
    assert _finding(cvss=4.0).cvss_score == 4.0
    f = _finding()
    assert f.cvss is None and f.cvss_score is None


def test_finding_cvss_conflict_rejected() -> None:
    with pytest.raises(ValueError, match="conflicts"):
        _finding(cvss_score=1.0, cvss=2.0)
