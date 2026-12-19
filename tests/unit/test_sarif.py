import json
from datetime import datetime
from pathlib import Path

import jsonschema

from plecost.models import Finding, ScanError, ScanResult, ScanSummary, Severity
from plecost.reporters.sarif import to_sarif

SCHEMA = json.loads((Path(__file__).parent.parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())


def finding(fid="PC-MCFG-001", sev=Severity.HIGH, url="https://example.com/wp-config.php.swp", **kw):
    return Finding(
        id=fid, remediation_id="REM-X-001", title="Title", severity=sev, description="Desc",
        evidence={"url": url} if url else {}, remediation="Fix it", references=["https://ref.example/1"],
        cvss_score=None, module="misconfigs", **kw,
    )


def result(findings, url="https://example.com", **kw):
    return ScanResult(
        scan_id="s1", url=url, timestamp=datetime(2026, 1, 1), duration_seconds=1.0, is_wordpress=True,
        wordpress_version="6.4", plugins=[], themes=[], users=[], waf_detected=None, findings=findings,
        summary=ScanSummary(critical=0, high=0, medium=0, low=0, info=0), **kw,
    )


def test_validates_against_schema():
    doc = to_sarif([result([finding(), finding("PC-CVE-CVE-1", Severity.INFO, cvss=7.34, cve_id="CVE-1")])], "4.10.0")
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    assert doc["version"] == "2.1.0"


def test_uri_is_relative_with_region_and_full_url_in_properties():
    res = to_sarif([result([finding()])], "1")["runs"][0]["results"][0]
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "example.com/wp-config.php.swp"
    assert loc["region"] == {"startLine": 1}
    assert res["properties"]["url"] == "https://example.com/wp-config.php.swp"


def test_uri_falls_back_to_target():
    res = to_sarif([result([finding(url=None)])], "1")["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "example.com"


def test_level_and_security_severity():
    sevs = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    run = to_sarif([result([finding(f"PC-A-{i}", s) for i, s in enumerate(sevs)])], "1")["runs"][0]
    levels = [r["level"] for r in run["results"]]
    assert levels == ["error", "error", "warning", "note", "note"]
    scores = [r["properties"].get("security-severity") for r in run["tool"]["driver"]["rules"]]
    assert scores == ["9.5", "8.0", "5.5", "2.0", None]


def test_cvss_wins_security_severity():
    run = to_sarif([result([finding(cvss=7.34)])], "1")["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "7.3"


def test_rules_deduplicated_and_indexed():
    run = to_sarif([result([finding(), finding(url="https://example.com/b"), finding("PC-B-001")])], "1")["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["PC-MCFG-001", "PC-B-001"]
    assert [r["ruleIndex"] for r in run["results"]] == [0, 0, 1]
    assert run["tool"]["driver"]["rules"][0]["helpUri"] == "https://ref.example/1"


def test_fingerprints_stable_and_distinct():
    a = to_sarif([result([finding()])], "1")["runs"][0]["results"][0]["partialFingerprints"]
    b = to_sarif([result([finding()])], "1")["runs"][0]["results"][0]["partialFingerprints"]
    c = to_sarif([result([finding(url="https://example.com/other")])], "1")["runs"][0]["results"][0]["partialFingerprints"]
    assert a == b and a["plecost/v1"] == a["primaryLocationLineHash"]
    assert a["plecost/v1"] != c["plecost/v1"] and len(a["plecost/v1"]) == 32


def test_message_capped_and_none_props_dropped():
    f = finding()
    f.description = "x" * 5000
    res = to_sarif([result([f])], "1")["runs"][0]["results"][0]
    assert len(res["message"]["text"]) == 2000
    assert "cve_id" not in res["properties"] and res["properties"]["kev"] is False


def test_multi_target_distinct_automation_ids_and_partial_omitted():
    ok1, ok2 = result([finding()], url="https://a.com"), result([], url="https://a.com:8080")
    blocked = result([], url="https://b.com", blocked=True)
    pre = result([], url="https://c.com", errors=[ScanError("pre-flight", "https://c.com", "x", "blocked")])
    timed = result([], url="https://d.com", timed_out=True)
    runs = to_sarif([ok1, ok2, blocked, pre, timed], "1")["runs"]
    assert [r["automationDetails"]["id"] for r in runs] == ["plecost/a.com/", "plecost/a.com:8080/"]
    assert all(r["invocations"][0]["executionSuccessful"] for r in runs)
    assert "command" not in runs[0]["invocations"][0]
