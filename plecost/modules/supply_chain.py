"""Known backdoored plugin releases (passive): matches detected plugin versions against a data file.

Finding: PC-SUP-001 (CRITICAL; HIGH when only some copies of the release were backdoored).
Data: plecost/data/compromised_versions.json. Each entry names the installed directory under
wp-content/plugins/ and the public file that exposes the installed version (its "oracle").
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources
from typing import NotRequired, TypedDict

from packaging.version import InvalidVersion, Version

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.i18n import t
from plecost.models import Finding, Severity
from plecost.modules.base import ScanModule

_MAX_VERSION_CHARS = 64


class Oracle(TypedDict):
    file: str   # path inside wp-content/plugins/<slug>/ that publicly exposes the installed version
    regex: str  # first capture group = version


class _Versions(TypedDict):
    versions: list[str]  # exact releases
    ranges: list[list[str]]  # inclusive [min, max]


class Entry(_Versions):
    slug: str
    incident: str
    date: str
    source: str  # primary source URL
    accessed: str  # date the sources were read
    references: list[str]  # further primary sources
    oracle: Oracle
    certainty: NotRequired[str]  # "all_copies" (default) or "some_copies"
    condition: NotRequired[str]  # human text, required with some_copies


def _text(raw: dict[str, object], key: str) -> str:
    v = raw.get(key)
    if not isinstance(v, str) or not v:
        raise ValueError(f"compromised_versions: bad or missing {key!r}")
    return v


def _validate(raw: object) -> Entry:
    if not isinstance(raw, dict):
        raise ValueError("compromised_versions entry must be an object")
    versions, ranges, refs, oracle = raw.get("versions"), raw.get("ranges"), raw.get("references"), raw.get("oracle")
    if not (isinstance(versions, list) and all(isinstance(v, str) for v in versions)):
        raise ValueError("compromised_versions: bad versions")
    if not (isinstance(ranges, list) and all(
            isinstance(r, list) and len(r) == 2 and all(isinstance(x, str) for x in r) for r in ranges)):
        raise ValueError("compromised_versions: bad ranges")
    if not (isinstance(refs, list) and all(isinstance(u, str) and u.startswith("https://") for u in refs)):
        raise ValueError("compromised_versions: references must be https URLs")
    if not isinstance(oracle, dict):
        raise ValueError("compromised_versions: bad oracle")
    entry: Entry = {
        "slug": _text(raw, "slug"), "versions": versions, "ranges": ranges, "incident": _text(raw, "incident"),
        "date": _text(raw, "date"), "source": _text(raw, "source"), "accessed": _text(raw, "accessed"),
        "references": refs, "oracle": {"file": _text(oracle, "file"), "regex": _text(oracle, "regex")},
    }
    if not entry["source"].startswith("https://"):
        raise ValueError("compromised_versions: source must be an https URL")
    try:
        re.compile(entry["oracle"]["regex"])
    except re.error as exc:
        raise ValueError(f"compromised_versions: bad oracle regex: {exc}") from exc
    certainty = raw.get("certainty", "all_copies")
    if certainty not in ("all_copies", "some_copies"):
        raise ValueError("compromised_versions: bad certainty")
    entry["certainty"] = certainty
    if certainty == "some_copies":
        entry["condition"] = _text(raw, "condition")
    return entry


@lru_cache(maxsize=1)
def _load_entries() -> dict[str, list[Entry]]:
    raw = resources.files("plecost.data").joinpath("compromised_versions.json").read_text(encoding="utf-8")
    by_slug: dict[str, list[Entry]] = {}
    for item in json.loads(raw)["entries"]:
        entry = _validate(item)
        by_slug.setdefault(entry["slug"], []).append(entry)
    return by_slug


def compromised_slugs() -> list[str]:
    """Plugin directories that have an entry (probed actively even when not in the wordlist)."""
    return list(_load_entries())


def oracle_probes() -> list[tuple[str, str, re.Pattern[str]]]:
    """(slug, file, version regex), one per distinct (slug, file)."""
    seen: dict[tuple[str, str], re.Pattern[str]] = {}
    for slug, entries in _load_entries().items():
        for e in entries:
            seen.setdefault((slug, e["oracle"]["file"]), re.compile(e["oracle"]["regex"], re.MULTILINE))
    return [(slug, file, rx) for (slug, file), rx in seen.items()]


def _parse(value: str) -> Version | None:
    if not value or len(value) > _MAX_VERSION_CHARS:
        return None
    try:
        return Version(value)
    except (InvalidVersion, ValueError):
        return None


def _matches(installed: Version, entry: _Versions) -> bool:
    for v in entry.get("versions", []):
        if _parse(v) == installed:
            return True
    for lo, hi in entry.get("ranges", []):
        low, high = _parse(lo), _parse(hi)
        if low is not None and high is not None and low <= installed <= high:
            return True
    return False


class SupplyChainModule(ScanModule):
    name = "supply_chain"
    depends_on = ["plugins"]

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        entries = _load_entries()
        for plugin in ctx.plugins:
            installed = _parse(plugin.version or "")
            if installed is None:
                continue
            for entry in entries.get(plugin.slug, []):
                if not _matches(installed, entry):
                    continue
                partial = entry.get("certainty") == "some_copies"
                ctx.add_finding(Finding(
                    id="PC-SUP-001", remediation_id="REM-SUP-001",
                    title=t("findings.pc_sup_001.title"),
                    severity=Severity.HIGH if partial else Severity.CRITICAL,
                    description=t("findings.pc_sup_001.description"),
                    evidence={
                        "method": "passive",
                        "plugin": plugin.slug,
                        "installed_version": plugin.version or "",
                        "incident": entry["incident"],
                        "incident_date": entry["date"],
                        "source": entry["source"],
                        **({"condition": entry["condition"]} if partial else {}),
                    },
                    remediation=t("findings.pc_sup_001.remediation"),
                    references=[entry["source"], *entry["references"]],
                    cvss_score=8.1 if partial else 9.8, module=self.name,
                    component=plugin.slug, component_type="plugin",
                    installed_version=plugin.version,
                ))
                break
