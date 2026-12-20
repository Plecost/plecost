import json
from datetime import datetime

from plecost.engine.context import ScanContext
from plecost.models import Finding, ScanOptions, ScanResult, ScanSummary, Severity


def test_new_option_defaults_keep_old_behaviour():
    o = ScanOptions(url="https://x.com")
    assert (o.require_cve_db, o.total_timeout, o.module_timeout, o.passive_only) == (False, None, None, False)
    assert (o.max_response_bytes, o.plugin_wordlist_size, o.theme_wordlist_size, o.max_evidence_chars) == (
        2_000_000, None, None, 4000,
    )


def test_context_errors_and_coverage():
    ctx = ScanContext(ScanOptions(url="https://x.com"))
    ctx.add_error("plugins", "https://x.com/a", "boom", "network")
    ctx.mark_coverage("plugins", checked=10, failed=2)
    ctx.set_status("plugins", "completed")
    assert ctx.errors[0].kind == "network"
    assert (ctx.coverage["plugins"].checked, ctx.coverage["plugins"].failed) == (10, 2)


def test_to_dict_is_json_serializable():
    f = Finding(id="PC-X-1", remediation_id="R", title="t", severity=Severity.HIGH, description="d",
                evidence={}, remediation="r", references=[], cvss_score=None, module="m")
    r = ScanResult(scan_id="1", url="u", timestamp=datetime(2026, 1, 1), duration_seconds=1.0,
                   is_wordpress=True, wordpress_version=None, plugins=[], themes=[], users=[],
                   waf_detected=None, findings=[f], summary=ScanSummary())
    d = json.loads(json.dumps(r.to_dict()))
    assert d["findings"][0]["severity"] == "HIGH"
    assert d["timestamp"] == "2026-01-01T00:00:00"
    assert d["errors"] == [] and d["coverage"] == {} and d["timed_out"] is False


def test_waf_blocked_requests_defaults_to_zero_in_dict():
    r = ScanResult(scan_id="1", url="u", timestamp=datetime(2026, 1, 1), duration_seconds=1.0,
                   is_wordpress=True, wordpress_version=None, plugins=[], themes=[], users=[],
                   waf_detected=None, findings=[], summary=ScanSummary())
    assert r.to_dict()["waf_blocked_requests"] == 0
