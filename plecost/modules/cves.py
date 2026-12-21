from __future__ import annotations

import re

from rich.markup import escape as markup_escape

from plecost.database.store import CVEStore, VulnerabilityRecord
from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, PluginVuln, Severity
from plecost.modules.base import ScanModule

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


# NVD uses these as the product name when the vendor gave none; the DB title then starts with it.
_PLACEHOLDER_NAME_RE = re.compile(r"^\s*(?:n/a|na|none|unknown|-)(?=\s|$)", re.IGNORECASE)


def _clean_title(title: str, slug: str) -> str:
    """Replace a leading placeholder product name ("n/a < 5.3.2") with the component slug."""
    if not title.strip():
        return slug
    return _PLACEHOLDER_NAME_RE.sub(slug, title, count=1)


class CVEsModule(ScanModule):
    name = "cves"
    depends_on = ["plugins", "themes"]

    def __init__(self, store: CVEStore) -> None:
        self._store = store

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient | None) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return
        # AC-10: fetch rejected_ids once and reuse across all find() / find_all_by_slug() calls
        rejected_ids = await self._store.get_rejected_ids()
        matches: list[tuple[VulnerabilityRecord, str]] = []  # findings are built after one EPSS lookup
        # Check core
        if ctx.wordpress_version:
            for vuln in await self._store.find("core", "wordpress", ctx.wordpress_version, rejected_ids):
                matches.append((vuln, ctx.wordpress_version))
        # Check plugins
        for plugin in ctx.plugins:
            if plugin.version:
                affecting = await self._store.find("plugin", plugin.slug, plugin.version, rejected_ids)
                matches.extend((vuln, plugin.version) for vuln in affecting)
            else:  # unknown version: cannot match, list every known CVE (documented behaviour)
                affecting = await self._store.find_all_by_slug("plugin", plugin.slug, rejected_ids)
            plugin.vulns = [self._to_plugin_vuln(v) for v in affecting]
        # AC-9: Check themes (both vuln list and findings)
        for theme in ctx.themes:
            if theme.version:
                affecting = await self._store.find("theme", theme.slug, theme.version, rejected_ids)
                matches.extend((vuln, theme.version) for vuln in affecting)
            else:  # unknown version: cannot match, list every known CVE (documented behaviour)
                affecting = await self._store.find_all_by_slug("theme", theme.slug, rejected_ids)
            theme.vulns = [self._to_plugin_vuln(v) for v in affecting]
        epss = await self._store.get_epss(sorted({v.cve_id for v, _ in matches if v.cve_id.startswith("CVE-")}))
        for vuln, installed in matches:
            ctx.add_finding(self._make_finding(vuln, installed, epss.get(vuln.cve_id)))

    def _to_plugin_vuln(self, vuln: VulnerabilityRecord) -> PluginVuln:
        version_range = (
            f"{vuln.version_start_incl or vuln.version_start_excl or '*'}"
            f"–{vuln.version_end_incl or vuln.version_end_excl or '*'}"
        )
        return PluginVuln(
            cve_id=vuln.cve_id,
            title=_clean_title(vuln.title, vuln.software_slug),
            severity=vuln.severity,
            cvss_score=vuln.cvss_score,
            has_exploit=vuln.has_exploit,
            version_range=version_range,
            description=vuln.description,
            remediation=vuln.remediation,
            references=vuln.references,
        )

    def _make_finding(
        self, vuln: VulnerabilityRecord, installed_version: str | None = None, epss: float | None = None,
    ) -> Finding:
        sev = _SEVERITY_MAP.get(vuln.severity, Severity.MEDIUM)
        exploit_note = " **Public exploit available.**" if vuln.has_exploit else ""
        version_range = (
            f"{vuln.version_start_incl or vuln.version_start_excl or '*'}"
            f"–{vuln.version_end_incl or vuln.version_end_excl or '*'}"
        )
        evidence: dict[str, str] = {"cve_id": vuln.cve_id, "software": vuln.software_slug,
                                    "version_range": version_range}
        if installed_version:
            evidence["installed_version"] = installed_version
        return Finding(
            id=f"PC-CVE-{vuln.cve_id}",
            remediation_id=f"REM-CVE-{vuln.cve_id}",
            title=f"{markup_escape(_clean_title(vuln.title, vuln.software_slug))} ({markup_escape(vuln.cve_id)})",
            severity=sev,
            description=f"{markup_escape(vuln.description.rstrip('.'))}.{exploit_note} Affects versions {version_range}.",
            evidence=evidence,
            remediation=vuln.remediation,
            references=vuln.references,
            cvss_score=vuln.cvss_score,
            module=self.name,
            cve_id=vuln.cve_id if vuln.cve_id.startswith("CVE-") else None,  # WPV-... ids are not CVEs
            has_exploit=vuln.has_exploit,
            kev=vuln.kev,
            fixed_version=vuln.version_end_excl,
            affected_range=version_range,
            component=vuln.software_slug,
            component_type=vuln.software_type,
            installed_version=installed_version,
            cvss=vuln.cvss_score,
            epss=epss,
            exploit_refs=vuln.exploit_refs[:5],
        )
