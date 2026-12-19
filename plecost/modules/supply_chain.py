"""Known backdoored plugin releases (passive): matches detected plugin versions against a data file.

Finding: PC-SUP-001 (CRITICAL). Data: plecost/data/compromised_versions.json.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from packaging.version import InvalidVersion, Version

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.i18n import t
from plecost.models import Finding, Severity
from plecost.modules.base import ScanModule

_MAX_VERSION_CHARS = 64


@lru_cache(maxsize=1)
def _load_entries() -> dict[str, list[dict[str, Any]]]:
    raw = resources.files("plecost.data").joinpath("compromised_versions.json").read_text(encoding="utf-8")
    by_slug: dict[str, list[dict[str, Any]]] = {}
    for entry in json.loads(raw)["entries"]:
        by_slug.setdefault(entry["slug"], []).append(entry)
    return by_slug


def _parse(value: str) -> Version | None:
    if not value or len(value) > _MAX_VERSION_CHARS:
        return None
    try:
        return Version(value)
    except (InvalidVersion, ValueError):
        return None


def _matches(installed: Version, entry: dict[str, Any]) -> bool:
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
                ctx.add_finding(Finding(
                    id="PC-SUP-001", remediation_id="REM-SUP-001",
                    title=t("findings.pc_sup_001.title"),
                    severity=Severity.CRITICAL,
                    description=t("findings.pc_sup_001.description"),
                    evidence={
                        "method": "passive",
                        "plugin": plugin.slug,
                        "installed_version": plugin.version or "",
                        "incident": entry["incident"],
                        "incident_date": entry["date"],
                        "source": entry["source"],
                    },
                    remediation=t("findings.pc_sup_001.remediation"),
                    references=[entry["source"]],
                    cvss_score=9.8, module=self.name,
                    component=plugin.slug, component_type="plugin",
                    installed_version=plugin.version,
                ))
                break
