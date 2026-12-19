"""CSV reporter: one row per finding."""
from __future__ import annotations

import csv
import io
from collections.abc import Sequence

from plecost.models import ScanResult

COLUMNS = [
    "target", "scan_id", "timestamp", "finding_id", "remediation_id", "severity", "category", "module",
    "title", "component_type", "component", "installed_version", "affected_range", "fixed_version",
    "cve_id", "cvss", "kev", "has_exploit", "epss", "exploit_refs", "references", "evidence_url",
    "description", "remediation",
]


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        value = " ".join(str(v) for v in value)
    text = str(value)
    # formula injection: titles can come from the target's HTML
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(results: Sequence[ScanResult]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(COLUMNS)
    for r in results:
        for f in r.findings:
            w.writerow(_cell(v) for v in (
                r.url, r.scan_id, r.timestamp.isoformat(), f.id, f.remediation_id, f.severity.value,
                f.category, f.module, f.title, f.component_type, f.component, f.installed_version,
                f.affected_range, f.fixed_version, f.cve_id, f.cvss, f.kev, f.has_exploit, f.epss,
                f.exploit_refs, f.references, f.evidence.get("url"), f.description, f.remediation,
            ))
    return buf.getvalue()
