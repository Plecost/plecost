import csv
import io
import json
from datetime import datetime

from plecost.models import Finding, ScanResult, ScanSummary, Severity
from plecost.reporters.csv_reporter import COLUMNS, to_csv
from plecost.reporters.json_reporter import JSONReporter, to_json_multi, to_jsonl

EXPECTED = (
    "target,scan_id,timestamp,finding_id,remediation_id,severity,category,module,title,component_type,"
    "component,installed_version,affected_range,fixed_version,cve_id,cvss,kev,has_exploit,epss,"
    "exploit_refs,references,evidence_url,description,remediation"
).split(",")


def res(url, title="T"):
    f = Finding(
        id="PC-X-001", remediation_id="REM-X-001", title=title, severity=Severity.HIGH, description="a,b\nc",
        evidence={"url": url + "/x"}, remediation="r", references=["r1", "r2"], cvss_score=None,
        module="m", kev=True, exploit_refs=["e1", "e2"],
    )
    return ScanResult(
        scan_id="s", url=url, timestamp=datetime(2026, 1, 1), duration_seconds=1.0, is_wordpress=True,
        wordpress_version=None, plugins=[], themes=[], users=[], waf_detected=None, findings=[f],
        summary=ScanSummary(critical=0, high=0, medium=0, low=0, info=0),
    )


def test_column_snapshot():
    assert COLUMNS == EXPECTED


def test_rows_lists_bools_and_line_endings():
    out = to_csv([res("https://a.com"), res("https://b.com")])
    assert out.count("\r\n") >= 3
    rows = list(csv.DictReader(io.StringIO(out, newline="")))
    assert [r["target"] for r in rows] == ["https://a.com", "https://b.com"]
    assert rows[0]["kev"] == "true" and rows[0]["has_exploit"] == "false"
    assert rows[0]["references"] == "r1 r2" and rows[0]["exploit_refs"] == "e1 e2"
    assert rows[0]["description"] == "a,b\nc" and rows[0]["cvss"] == ""


def test_formula_escaping():
    for bad in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"):
        rows = list(csv.DictReader(io.StringIO(to_csv([res("https://a.com", bad)]), newline="")))
        assert rows[0]["title"] == "'" + bad


def test_jsonl_one_line_per_target_and_json_multi():
    results = [res("https://a.com"), res("https://b.com")]
    lines = to_jsonl(results).splitlines()
    assert [json.loads(line)["url"] for line in lines] == ["https://a.com", "https://b.com"]
    assert "findings_by_category" in json.loads(lines[0])
    assert json.loads(to_json_multi(results[:1])) == json.loads(JSONReporter(results[0]).to_string())
    assert isinstance(json.loads(to_json_multi(results)), list)
