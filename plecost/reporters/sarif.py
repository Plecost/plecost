"""SARIF 2.1.0 reporter (one run per fully scanned target)."""
from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlsplit

from plecost.models import Finding, ScanResult, Severity

SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Plecost/plecost"
MAX_RUNS = 20  # GitHub rejects a SARIF file with more runs
_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
_SEVERITY_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "2.0"}
_MESSAGE_CAP = 2000


def is_partial(result: ScanResult) -> bool:
    """True when the target was not fully scanned (blocked, blocked or out-of-scope pre-flight, or timed out)."""
    return result.blocked or result.timed_out or any(
        e.module == "pre-flight" and e.kind in ("blocked", "out_of_scope") for e in result.errors
    )


def _uri(finding: Finding, target: str) -> str:
    """Relative artifact path (host/path): GitHub rejects absolute URIs whose scheme is not file."""
    parts = urlsplit(str(finding.evidence.get("url") or target))
    return quote(f"{parts.netloc}{parts.path}", safe="/:@")


def _rule(finding: Finding) -> dict[str, Any]:
    props: dict[str, Any] = {"tags": ["security", finding.category]}
    if finding.cvss is not None:
        props["security-severity"] = f"{finding.cvss:.1f}"
    elif finding.severity in _SEVERITY_SCORE:
        props["security-severity"] = _SEVERITY_SCORE[finding.severity]
    rule: dict[str, Any] = {
        "id": finding.id,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        "properties": props,
    }
    if finding.references:
        rule["helpUri"] = finding.references[0]
    return rule


def _result(finding: Finding, index: int, target: str) -> dict[str, Any]:
    uri = _uri(finding, target)
    digest = hashlib.sha256(f"{target}|{finding.id}|{finding.component or ''}|{uri}".encode()).hexdigest()[:32]
    props: dict[str, Any] = {
        "severity": finding.severity.value, "category": finding.category, "module": finding.module,
        "url": finding.evidence.get("url") or target,
        "cve_id": finding.cve_id, "cvss": finding.cvss, "kev": finding.kev,
        "has_exploit": finding.has_exploit, "epss": finding.epss,
        "exploit_refs": finding.exploit_refs or None, "component": finding.component,
        "component_type": finding.component_type, "installed_version": finding.installed_version,
        "fixed_version": finding.fixed_version,
    }
    return {
        "ruleId": finding.id,
        "ruleIndex": index,
        "level": _LEVEL[finding.severity],
        "message": {"text": f"{finding.title}. {finding.description}"[:_MESSAGE_CAP]},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri}, "region": {"startLine": 1},
        }}],
        "partialFingerprints": {"plecost/v1": digest, "primaryLocationLineHash": digest},
        "properties": {k: v for k, v in props.items() if v is not None},
    }


def _run(result: ScanResult, tool_version: str, category_id: str) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    for f in result.findings:
        rules.setdefault(f.id, _rule(f))
    index = {rid: i for i, rid in enumerate(rules)}
    run_props = {
        "target": result.url, "scan_id": result.scan_id,
        "wordpress_version": result.wordpress_version, "cve_db_date": result.cve_db_date,
    }
    return {
        "tool": {"driver": {
            "name": "Plecost", "version": tool_version, "informationUri": INFORMATION_URI,
            "rules": list(rules.values()),
        }},
        "automationDetails": {"id": category_id},
        "invocations": [{"executionSuccessful": not is_partial(result)}],
        "properties": {k: v for k, v in run_props.items() if v is not None},
        "results": [_result(f, index[f.id], result.url) for f in result.findings],
    }


def to_sarif(results: Sequence[ScanResult], tool_version: str) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in results:
        if is_partial(r):  # an empty run would close that category's open alerts upstream
            continue
        base = f"plecost/{urlsplit(r.url).netloc or r.url}/"
        cat, n = base, 1
        while cat in seen:
            n += 1
            cat = f"{base[:-1]}-{n}/"
        seen.add(cat)
        runs.append(_run(r, tool_version, cat))
    return {"$schema": SCHEMA_URI, "version": "2.1.0", "runs": runs}
