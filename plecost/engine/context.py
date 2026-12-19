from __future__ import annotations

from collections.abc import Callable

from plecost.models import (
    Finding,
    MagecartInfo,
    ModuleCoverage,
    Plugin,
    ScanError,
    ScanOptions,
    Theme,
    User,
    WooCommerceInfo,
    WPECommerceInfo,
)


class ScanContext:
    """Shared state for all scan modules."""

    def __init__(
        self,
        opts: ScanOptions,
        on_finding: Callable[[Finding], None] | None = None,
        on_progress: Callable[[str, int, int], None] | None = None,
    ) -> None:
        self.opts = opts
        self.url = opts.url.rstrip("/")
        self._ssl_verify_failed: bool = False
        self.is_wordpress: bool = False
        self.wordpress_version: str | None = None
        self.waf_detected: str | None = None
        self.blocked: bool = False
        self.woocommerce: WooCommerceInfo | None = None
        self.wp_ecommerce: WPECommerceInfo | None = None
        self.magecart: MagecartInfo | None = None
        self.xmlrpc_accessible: bool = False
        self.xmlrpc_multicall_available: bool = False
        self.plugins: list[Plugin] = []
        self.themes: list[Theme] = []
        self.users: list[User] = []
        self.findings: list[Finding] = []
        self.errors: list[ScanError] = []
        self.coverage: dict[str, ModuleCoverage] = {}
        self._on_finding = on_finding
        self._on_progress = on_progress

    def report_progress(self, module: str, current: int, total: int) -> None:
        if self._on_progress:
            self._on_progress(module, current, total)

    def add_finding(self, finding: Finding) -> None:
        cap = self.opts.max_evidence_chars
        if cap is not None:
            for k, v in finding.evidence.items():
                if isinstance(v, str) and len(v) > cap:
                    finding.evidence[k] = v[:cap] + f"…[truncated {len(v) - cap} chars]"
        self.findings.append(finding)
        if self._on_finding:
            self._on_finding(finding)

    def add_plugin(self, plugin: Plugin) -> None:
        self.plugins.append(plugin)

    def add_theme(self, theme: Theme) -> None:
        self.themes.append(theme)

    def add_user(self, user: User) -> None:
        self.users.append(user)

    def add_error(self, module: str, target: str, error: str, kind: str = "exception") -> None:
        """Record a non-fatal error. kind: 'network' | 'timeout' | 'exception'."""
        self.errors.append(ScanError(module=module, target=target, error=error, kind=kind))

    def mark_coverage(self, module: str, checked: int, failed: int) -> None:
        """Report how many probes a module attempted (checked) and how many errored (failed).

        The scheduler sets the module status; call this at the end of a wordlist scan.
        """
        cov = self.coverage.setdefault(module, ModuleCoverage())
        cov.checked = checked
        cov.failed = failed

    def set_status(self, module: str, status: str) -> None:
        self.coverage.setdefault(module, ModuleCoverage()).status = status
