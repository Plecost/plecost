"""Pydantic model of the document produced by `JSONReporter(result).to_string()`.

Hand-written (not a TypeAdapter over the dataclasses) so every field carries an
OpenAPI description and unknown keys are rejected: drift in `ScanResult.to_dict()`
fails validation instead of passing silently.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from plecost.models import Severity


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Finding(_Strict):
    id: str = Field(description="Stable permanent finding ID, e.g. PC-MCFG-001.")
    remediation_id: str = Field(description="Stable permanent remediation ID, e.g. REM-MCFG-001.")
    title: str
    severity: Severity
    description: str
    evidence: dict[str, JsonValue] = Field(description="Free-form, finding-specific evidence.")
    remediation: str
    references: list[str]
    cvss_score: float | None = Field(description="Deprecated alias of `cvss`.")
    module: str = Field(description="Scan module that emitted the finding.")
    category: str = Field(description="Grouping key, also used in `findings_by_category`.")
    cve_id: str | None = Field(description="Only for PC-CVE-* findings.")
    has_exploit: bool = Field(description="A public exploit is known.")
    kev: bool = Field(description="Listed in the CISA Known Exploited Vulnerabilities catalog.")
    fixed_version: str | None
    affected_range: str | None
    component: str | None = Field(description="Plugin or theme slug, or 'wordpress'.")
    component_type: str | None = Field(description="'plugin', 'theme' or 'core'.")
    installed_version: str | None
    cvss: float | None
    cvss_vector: str | None
    epss: float | None = Field(description="EPSS exploitation probability, 0..1, CVE findings only.")
    exploit_refs: list[str] = Field(description="Public exploit/PoC links (max 5).")


class PluginVuln(_Strict):
    cve_id: str
    title: str
    severity: str = Field(description="CRITICAL, HIGH, MEDIUM, LOW or INFO.")
    cvss_score: float | None
    has_exploit: bool
    version_range: str = Field(description="Affected versions, e.g. '1.0.0-2.3.4' or '*-*'.")
    description: str
    remediation: str
    references: list[str]


class Plugin(_Strict):
    slug: str
    version: str | None
    latest_version: str | None
    url: str
    outdated: bool
    abandoned: bool
    vulns: list[PluginVuln]
    wporg_status: str | None = Field(
        description="WordPress.org listing: 'listed', 'not_listed' or 'closed'; null = not checked."
    )


class Theme(_Strict):
    slug: str
    version: str | None
    latest_version: str | None
    url: str
    outdated: bool
    active: bool
    vulns: list[PluginVuln]


class User(_Strict):
    id: int | None
    username: str
    display_name: str | None
    source: str = Field(description="How the user was found, e.g. 'rest_api' or 'author_archive'.")


class ScanSummary(_Strict):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class WooCommerceInfo(_Strict):
    detected: bool
    version: str | None
    active_plugins: list[str]
    api_namespaces: list[str]


class WPECommerceInfo(_Strict):
    detected: bool
    version: str | None
    active_gateways: list[str]
    checks_run: list[str]


class MagecartInfo(_Strict):
    detected: bool
    pages_scanned: list[str]
    scripts_analyzed: int
    malicious_domains: list[str]


class ScanError(_Strict):
    module: str
    target: str
    error: str
    kind: Literal["network", "timeout", "exception", "blocked"]


class ModuleCoverage(_Strict):
    status: Literal["completed", "failed", "timed_out", "skipped"]
    checked: int
    failed: int


class ScanReport(_Strict):
    scan_id: str
    url: str
    timestamp: str = Field(description="ISO 8601 start time of the scan.")
    duration_seconds: float
    is_wordpress: bool
    wordpress_version: str | None
    plugins: list[Plugin]
    themes: list[Theme]
    users: list[User]
    waf_detected: str | None = Field(description="Name of the detected WAF, if any.")
    findings: list[Finding]
    summary: ScanSummary
    blocked: bool = Field(description="The pre-flight probe got a 403; no module ran.")
    woocommerce: WooCommerceInfo | None
    wp_ecommerce: WPECommerceInfo | None
    magecart: MagecartInfo | None
    cve_status: Literal["ok", "unavailable", "empty"] = Field(description="State of the CVE database.")
    cve_db_date: str | None = Field(description="Last applied CVE patch date, if known.")
    cve_error: str | None
    errors: list[ScanError] = Field(description="Non-fatal errors recorded during the scan.")
    coverage: dict[str, ModuleCoverage] = Field(description="Per-module completeness, by module name.")
    timed_out: bool = Field(description="total_timeout cut the scan: the result is partial.")
    waf_blocked_requests: int = Field(description="403s that looked like WAF block pages.")
    requests_by_module: dict[str, int] = Field(description="Requests sent, by module.")
    findings_by_category: dict[str, list[Finding]] = Field(description="`findings` grouped by `category`.")
