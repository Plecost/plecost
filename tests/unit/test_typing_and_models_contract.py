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


_SCAN_OPTIONS_4_8_0 = [
    "url", "concurrency", "timeout", "proxy", "modules", "skip_modules", "credentials", "stealth",
    "aggressive", "user_agent", "random_user_agent", "verify_ssl", "force", "deep", "output",
    "db_url", "module_options", "brute_force", "brute_force_wordlist", "brute_force_combine",
    "brute_force_use_defaults",
]


def test_scan_options_4_8_0_order_is_a_prefix() -> None:
    names = [f.name for f in dataclasses.fields(ScanOptions)]
    assert names[: len(_SCAN_OPTIONS_4_8_0)] == _SCAN_OPTIONS_4_8_0
    assert "user" not in names and "password" not in names  # InitVars stay out of fields()


def test_every_new_scan_option_has_a_default() -> None:
    for f in dataclasses.fields(ScanOptions)[1:]:
        assert f.default is not dataclasses.MISSING or f.default_factory is not dataclasses.MISSING, f.name


def test_scan_options_init_order_puts_initvars_last() -> None:
    import inspect

    params = list(inspect.signature(ScanOptions).parameters)
    assert params[-2:] == ["user", "password"]
    assert params.index("allow_private_networks") > params.index("max_evidence_chars")


def test_scan_options_4_10_fields_are_appended_in_order() -> None:
    names = [f.name for f in dataclasses.fields(ScanOptions)]
    tail = ["headers", "rate_limit", "scope", "follow_redirects", "brute_force_resume", "brute_force_xmlrpc_multicall",
            "http_auth_header"]
    after = names[names.index("allow_private_networks") + 1 :]
    assert after == tail + ["plugin_slugs", "theme_slugs"]  # later releases only append


def test_finding_new_fields_are_last() -> None:
    names = [f.name for f in dataclasses.fields(Finding)]
    assert names[-2:] == ["epss", "exploit_refs"]
