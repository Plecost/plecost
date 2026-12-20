from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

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

if TYPE_CHECKING:
    from plecost.modules.brute.resume import ResumeState

MAX_EVIDENCE_ITEMS = 200
MAX_TITLE_CHARS = 300


# C0 controls and DEL except \t and \n: target-controlled text must not carry terminal escapes (ESC, OSC).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _strip_ctrl(value: Any) -> Any:
    """Recursively remove control characters from every string (and dict key) in a finding field."""
    if isinstance(value, str):
        return _CTRL_RE.sub("", value)
    if isinstance(value, dict):
        return {_strip_ctrl(k): _strip_ctrl(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_strip_ctrl(v) for v in value]
    return value


def _truncate(value: Any, cap: int) -> Any:
    """Recursively cap strings and collection sizes inside evidence."""
    if isinstance(value, str):
        return value[:cap] + f"…[truncated {len(value) - cap} chars]" if len(value) > cap else value
    if isinstance(value, dict):
        items = list(value.items())
        out = {k: _truncate(v, cap) for k, v in items[:MAX_EVIDENCE_ITEMS]}
        if len(items) > MAX_EVIDENCE_ITEMS:
            out["..."] = f"{len(items) - MAX_EVIDENCE_ITEMS} more"
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        seq = list(value)
        out_l = [_truncate(v, cap) for v in seq[:MAX_EVIDENCE_ITEMS]]
        if len(seq) > MAX_EVIDENCE_ITEMS:
            out_l.append(f"...{len(seq) - MAX_EVIDENCE_ITEMS} more")
        return out_l
    return value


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
        self.waf_blocked_requests: int = 0
        self.requests_by_module: dict[str, int] = {}
        self.blocked: bool = False
        self.woocommerce: WooCommerceInfo | None = None
        self.wp_ecommerce: WPECommerceInfo | None = None
        self.magecart: MagecartInfo | None = None
        self.xmlrpc_accessible: bool = False
        self.xmlrpc_multicall_available: bool = False
        self.brute_resume: ResumeState | None = None  # shared by BruteForceModule and BruteModule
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
        finding.title = _strip_ctrl(finding.title)
        finding.description = _strip_ctrl(finding.description)
        finding.evidence = _strip_ctrl(finding.evidence)
        cap = self.opts.max_evidence_chars
        if cap is not None:
            finding.evidence = _truncate(finding.evidence, cap)
            finding.title = finding.title[:MAX_TITLE_CHARS]
            if len(finding.description) > cap:
                finding.description = finding.description[:cap] + f"…[truncated {len(finding.description) - cap} chars]"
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
        """Record a non-fatal error. kind: 'network' | 'timeout' | 'exception' | 'blocked'."""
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
