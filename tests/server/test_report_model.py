import json
from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from plecost.models import (
    Finding,
    MagecartInfo,
    ModuleCoverage,
    Plugin,
    PluginVuln,
    ScanError,
    ScanResult,
    ScanSummary,
    Severity,
    Theme,
    User,
    WooCommerceInfo,
    WPECommerceInfo,
)
from plecost.reporters.json_reporter import JSONReporter
from plecost.server.report_model import ScanReport


def _minimal() -> ScanResult:
    return ScanResult(
        scan_id="s1", url="https://a.test", timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        duration_seconds=1.5, is_wordpress=False, wordpress_version=None, plugins=[],
        themes=[], users=[], waf_detected=None, findings=[], summary=ScanSummary(),
    )


def _full() -> ScanResult:
    vuln = PluginVuln("CVE-2023-1", "SQLi", "HIGH", 8.8, True, "1.0-2.0", "d", "r", ["https://x"])
    cve = Finding(
        id="PC-CVE-CVE-2023-1", remediation_id="REM-CVE-001", title="t", severity=Severity.HIGH,
        description="d", evidence={"n": 1, "l": ["a", {"b": None}]}, remediation="r",
        references=["https://x"], cvss_score=None, module="cves", cve_id="CVE-2023-1",
        has_exploit=True, kev=True, fixed_version="2.1", affected_range="<2.1", component="p",
        component_type="plugin", installed_version="1.5", cvss=8.8, cvss_vector="CVSS:3.1/AV:N",
        epss=0.5, exploit_refs=["https://poc"],
    )
    plain = Finding(
        id="PC-HDR-001", remediation_id="REM-HDR-001", title="hsts", severity=Severity.LOW,
        description="d", evidence={}, remediation="r", references=[], cvss_score=None, module="headers",
    )
    return ScanResult(
        scan_id="s2", url="https://b.test", timestamp=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        duration_seconds=12.25, is_wordpress=True, wordpress_version="6.6",
        plugins=[Plugin("p", "1.5", "2.1", "https://b.test/p", True, True, [vuln], "closed")],
        themes=[Theme("t", "1", "2", "https://b.test/t", True, False, [vuln])],
        users=[User(1, "admin", "Admin", "rest_api"), User(None, "x", None, "rss_feed")],
        waf_detected="Cloudflare", findings=[cve, plain],
        summary=ScanSummary(critical=0, high=1, medium=0, low=1, info=0), blocked=True,
        woocommerce=WooCommerceInfo(True, "9.0", ["core"], ["wc/v3"]),
        wp_ecommerce=WPECommerceInfo(True, None, ["chronopay"], ["readme"]),
        magecart=MagecartInfo(True, ["/checkout"], 7, ["evil.test"]),
        cve_status="unavailable", cve_db_date="2026-12-19", cve_error="no db",
        errors=[ScanError("m", "https://b.test/x", "boom", "timeout")],
        coverage={"plugins": ModuleCoverage("timed_out", 10, 2)},
        timed_out=True, waf_blocked_requests=3, requests_by_module={"plugins": 12, "users": 4},
    )


@pytest.mark.parametrize("build", [_minimal, _full])
def test_report_roundtrip(build: Callable[[], ScanResult]) -> None:
    raw = JSONReporter(build()).to_string()
    report = ScanReport.model_validate_json(raw)
    assert report.model_dump(mode="json") == json.loads(raw)


def test_full_report_is_really_full() -> None:
    report = ScanReport.model_validate_json(JSONReporter(_full()).to_string())
    assert set(report.findings_by_category) == {"cve", "hsts"}
    assert report.woocommerce and report.wp_ecommerce and report.magecart


def test_unknown_key_rejected() -> None:
    doc = json.loads(JSONReporter(_minimal()).to_string())
    doc["surprise"] = 1
    with pytest.raises(ValidationError):
        ScanReport.model_validate(doc)


def test_unknown_nested_key_rejected() -> None:
    doc = json.loads(JSONReporter(_full()).to_string())
    doc["plugins"][0]["surprise"] = 1
    with pytest.raises(ValidationError):
        ScanReport.model_validate(doc)
