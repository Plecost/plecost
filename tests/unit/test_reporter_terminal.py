import io
from rich.console import Console
from plecost.reporters.terminal import TerminalReporter, VerboseDisplay
from plecost.models import ScanResult, ScanSummary, Finding, Severity
from datetime import datetime


def make_result():
    return ScanResult(
        scan_id="abc", url="https://example.com", timestamp=datetime.now(),
        duration_seconds=3.1, is_wordpress=True, wordpress_version="6.4.2",
        plugins=[], themes=[], users=[], waf_detected=None,
        findings=[Finding("PC-WP-001", "REM-WP-001", "Version disclosure",
                          Severity.LOW, "WP found", {}, "Remove tag", [], None, "fingerprint")],
        summary=ScanSummary(low=1)
    )


def test_terminal_reporter_outputs_url():
    buf = io.StringIO()
    console = Console(file=buf, no_color=True)
    TerminalReporter(make_result(), console=console).print()
    output = buf.getvalue()
    assert "https://example.com" in output
    assert "6.4.2" in output
    assert "PC-WP-001" in output


def test_verbose_display_tracks_module_state():
    """VerboseDisplay tracks pending → running → done state per module."""
    buf = io.StringIO()
    console = Console(file=buf, no_color=True)
    display = VerboseDisplay(console, module_names=["fingerprint", "waf"])

    assert display._modules["fingerprint"] == "pending"
    assert display._modules["waf"] == "pending"

    display.on_module_start("fingerprint")
    assert display._modules["fingerprint"] == "running"
    assert display._modules["waf"] == "pending"

    display.on_module_done("fingerprint")
    assert display._modules["fingerprint"] == "done"

    display.on_module_start("waf")
    display.on_module_done("waf")
    assert display._modules["waf"] == "done"


def test_verbose_display_accumulates_findings():
    """VerboseDisplay stores findings as they arrive."""
    buf = io.StringIO()
    console = Console(file=buf, no_color=True)
    display = VerboseDisplay(console, module_names=["fingerprint"])

    finding = Finding("PC-WP-001", "REM-WP-001", "Version disclosure",
                      Severity.LOW, "WP found", {}, "Remove tag", [], None, "fingerprint")
    display.on_finding(finding)
    assert len(display._findings) == 1
    assert display._findings[0].id == "PC-WP-001"


def _cve_result(per_component: int = 4) -> ScanResult:
    findings = [Finding("PC-WP-001", "REM-WP-001", "Version disclosure",
                        Severity.LOW, "WP found", {}, "Remove tag", [], None, "fingerprint")]
    for comp in ("alpha", "beta"):
        for n in range(per_component):
            findings.append(Finding(
                f"PC-CVE-CVE-2024-{comp[0]}{n}", "REM", "A very long vulnerability title " * 6,
                Severity.HIGH if n == 0 else Severity.MEDIUM, "full description text", {"k": "v"},
                "Update it", ["https://ref"], 7.5, "cves", category="cve", cve_id=f"CVE-2024-{comp[0]}{n}",
                kev=n == 0, fixed_version="2.0" if n == 1 else None, component=comp,
                component_type="plugin", installed_version="1.0", cvss=7.5,
            ))
    r = make_result()
    r.findings = findings
    r.summary = ScanSummary(high=2, medium=2 * (per_component - 1), low=1)
    return r


def _render(result: ScanResult, **kw: bool) -> str:
    buf = io.StringIO()
    TerminalReporter(result, console=Console(file=buf, no_color=True, width=100), **kw).print()
    return buf.getvalue()


def test_compact_groups_cves_by_component_one_line_each():
    out = _render(_cve_result())
    assert "alpha 1.0 - CVEs: 4" in out and "beta 1.0 - CVEs: 4" in out
    for comp in ("a", "b"):
        for n in range(4):
            assert sum(f"CVE-2024-{comp}{n}" in line for line in out.splitlines()) == 1
    assert "fixed in 2.0" in out and "KEV" in out
    assert "PC-WP-001" in out and "LOW" in out
    assert "full description text" not in out and "Remediation" not in out
    assert "plecost explain <ID>" in out


def test_compact_lines_truncated_and_ascii_only():
    out = _render(_cve_result())
    assert all(len(line) <= 100 for line in out.splitlines())
    assert "..." in out
    assert all(ord(c) < 0x2500 or c in "─│┌┐└┘├┤┬┴┼━┃┏┓┗┛┡┩╇╈╭╮╯╰┳┻╋" for c in out)  # no emoji, only box drawing


def test_compact_is_proportional_and_much_shorter_than_verbose():
    r = _cve_result(per_component=30)
    compact, full = _render(r), _render(r, verbose=True)
    assert len(compact.splitlines()) < 100
    assert len(full.splitlines()) > 10 * len(compact.splitlines())


def test_compact_quiet_keeps_only_high_and_critical():
    out = _render(_cve_result(), quiet=True)
    assert "CVE-2024-a0" in out and "CVE-2024-a1" not in out and "PC-WP-001" not in out


def test_verbose_keeps_full_detail():
    out = _render(_cve_result(), verbose=True)
    assert "full description text" in out and "Remediation" in out
