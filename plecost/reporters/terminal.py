from __future__ import annotations

from importlib.metadata import version as pkg_version

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape as markup_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from plecost.i18n import t
from plecost.models import Finding, ScanResult, Severity

try:
    _PLECOST_VERSION = pkg_version("plecost")
except Exception:
    _PLECOST_VERSION = "unknown"

_SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "white",
}

_SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


_COMPACT_MAX_WIDTH = 100


class TerminalReporter:
    def __init__(
        self, result: ScanResult, console: Console | None = None, quiet: bool = False, verbose: bool = False
    ) -> None:
        self._result = result
        self._console = console or Console()
        self._quiet = quiet
        self._verbose = verbose

    def print(self) -> None:
        r = self._result
        # Header panel
        lines = [
            f"[bold cyan]{t('reporter.panel.url')}:[/bold cyan] {r.url}",
            f"[bold cyan]{t('reporter.panel.scan_id')}:[/bold cyan] {r.scan_id}",
            f"[bold cyan]{t('reporter.panel.timestamp')}:[/bold cyan] {r.timestamp.isoformat()}",
            f"[bold cyan]{t('reporter.panel.duration')}:[/bold cyan] {r.duration_seconds}s",
        ]
        if r.blocked:
            lines.append(f"[bold red]{t('reporter.panel.status')}:[/bold red] [bold red]{t('reporter.panel.blocked')}[/bold red]")
        else:
            lines.append(f"[bold cyan]{t('reporter.panel.wordpress')}:[/bold cyan] {t('reporter.panel.yes') if r.is_wordpress else t('reporter.panel.no')}")
            if r.wordpress_version:
                lines.append(f"[bold cyan]{t('reporter.panel.wp_version')}:[/bold cyan] {r.wordpress_version}")
            if r.waf_detected:
                lines.append(f"[bold cyan]{t('reporter.panel.waf')}:[/bold cyan] {r.waf_detected}")

        self._console.print(Panel("\n".join(lines), title=f"[bold]{t('reporter.panel.title', version=_PLECOST_VERSION)}[/bold]"))

        # Summary table
        s = r.summary
        summary_table = Table(title=t("reporter.table.summary"))
        summary_table.add_column(t("reporter.column.severity"))
        summary_table.add_column(t("reporter.column.count"), justify="right")
        for sev, count in [("CRITICAL", s.critical), ("HIGH", s.high), ("MEDIUM", s.medium),
                            ("LOW", s.low), ("INFO", s.info)]:
            color = _SEVERITY_COLORS.get(Severity(sev), "white")
            summary_table.add_row(f"[{color}]{sev}[/{color}]", str(count))
        self._console.print(summary_table)

        if not r.findings:
            self._console.print(f"[green]{t('reporter.panel.no_findings')}[/green]")
            return

        if not self._verbose:
            self._print_compact()
            return

        # Findings table
        findings_table = Table(title=t("reporter.table.findings"), show_lines=True)
        findings_table.add_column(t("reporter.column.id"), style="bold")
        findings_table.add_column(t("reporter.column.severity"), width=10)
        findings_table.add_column(t("reporter.column.title"))
        findings_table.add_column(t("reporter.column.module"))

        for finding in sorted(r.findings, key=lambda f: list(Severity).index(f.severity)):
            if self._quiet and finding.severity not in (Severity.CRITICAL, Severity.HIGH):
                continue
            color = _SEVERITY_COLORS.get(finding.severity, "white")
            findings_table.add_row(
                finding.id,
                f"[{color}]{finding.severity.value}[/{color}]",
                markup_escape(finding.title),
                finding.module,
            )

        self._console.print(findings_table)

        # Finding details
        for finding in sorted(r.findings, key=lambda f: list(Severity).index(f.severity)):
            if self._quiet and finding.severity not in (Severity.CRITICAL, Severity.HIGH):
                continue
            self._print_finding_detail(finding)

        # Plugins
        if r.plugins:
            plugins_table = Table(title=t("reporter.table.detected_plugins"))
            plugins_table.add_column(t("reporter.column.slug"))
            plugins_table.add_column(t("reporter.column.version"))
            plugins_table.add_column(t("reporter.column.known_cves"), justify="right")
            for p in r.plugins:
                if p.vuln_count > 0:
                    cve_cell = f"[bold red]{p.vuln_count}[/bold red]"
                else:
                    cve_cell = "[green]0[/green]"
                plugins_table.add_row(p.slug, p.version or t("reporter.panel.unknown"), cve_cell)
            self._console.print(plugins_table)

            for p in r.plugins:
                if not p.vulns:
                    continue
                cve_table = Table(
                    title=f"[bold]{p.slug}[/bold] — {t('reporter.table.known_vulnerabilities')}",
                    show_lines=True,
                )
                cve_table.add_column(t("reporter.column.cve_id"), style="bold", no_wrap=True)
                cve_table.add_column(t("reporter.column.severity"), width=10)
                cve_table.add_column(t("reporter.column.cvss"), justify="right", width=5)
                cve_table.add_column(t("reporter.column.exploit"), width=7, justify="center")
                cve_table.add_column(t("reporter.column.affects_versions"), no_wrap=True)
                cve_table.add_column(t("reporter.column.title"))

                sorted_vulns = sorted(
                    p.vulns,
                    key=lambda v: _SEVERITY_ORDER.get(v.severity, 99),
                )
                for v in sorted_vulns:
                    try:
                        sev_enum = Severity(v.severity)
                    except ValueError:
                        sev_enum = Severity.INFO
                    color = _SEVERITY_COLORS.get(sev_enum, "white")
                    cvss = f"{v.cvss_score:.1f}" if v.cvss_score else "N/A"
                    exploit = "[bold red]YES[/bold red]" if v.has_exploit else "no"
                    cve_table.add_row(
                        v.cve_id,
                        f"[{color}]{v.severity}[/{color}]",
                        cvss,
                        exploit,
                        v.version_range,
                        v.title,
                    )
                self._console.print(cve_table)

        # Themes
        if r.themes:
            themes_table = Table(title=t("reporter.table.detected_themes"))
            themes_table.add_column(t("reporter.column.slug"))
            themes_table.add_column(t("reporter.column.version"))
            for th in r.themes:
                themes_table.add_row(
                    th.slug,
                    th.version or t("reporter.panel.unknown"),
                )
            self._console.print(themes_table)

        # Users
        if r.users:
            users_table = Table(title=t("reporter.table.detected_users"))
            users_table.add_column(t("reporter.column.username"))
            users_table.add_column(t("reporter.column.source"))
            for u in r.users:
                users_table.add_row(u.username, u.source)
            self._console.print(users_table)


    def _print_compact(self) -> None:
        """Default layout: inventory tables, then one line per finding (CVEs grouped by component)."""
        r = self._result
        if r.plugins:
            table = Table(title=t("reporter.table.detected_plugins"))
            table.add_column(t("reporter.column.slug"))
            table.add_column(t("reporter.column.version"))
            table.add_column(t("reporter.column.known_cves"), justify="right")
            for p in r.plugins:
                table.add_row(p.slug, p.version or t("reporter.panel.unknown"), str(p.vuln_count))
            self._console.print(table)
        if r.themes:
            table = Table(title=t("reporter.table.detected_themes"))
            table.add_column(t("reporter.column.slug"))
            table.add_column(t("reporter.column.version"))
            for th in r.themes:
                table.add_row(th.slug, th.version or t("reporter.panel.unknown"))
            self._console.print(table)
        if r.users:
            table = Table(title=t("reporter.table.detected_users"))
            table.add_column(t("reporter.column.username"))
            table.add_column(t("reporter.column.source"))
            for u in r.users:
                table.add_row(u.username, u.source)
            self._console.print(table)

        findings = [
            f for f in sorted(r.findings, key=lambda f: list(Severity).index(f.severity))
            if not (self._quiet and f.severity not in (Severity.CRITICAL, Severity.HIGH))
        ]
        width = min(self._console.width, _COMPACT_MAX_WIDTH)
        others = [f for f in findings if not f.component]
        if others:
            self._console.print(Text(t("reporter.table.findings"), style="bold"))
            for f in others:
                self._print_line(f.id, f.severity, [], f.title, width)

        groups: dict[str, list[Finding]] = {}
        for f in findings:
            if f.component:
                groups.setdefault(f.component, []).append(f)
        # findings are severity-sorted, so each group's first item is its worst
        for comp, items in sorted(groups.items(), key=lambda kv: (list(Severity).index(kv[1][0].severity), -len(kv[1]))):
            version = next((f.installed_version for f in items if f.installed_version), None)
            head = f"{comp} {version}" if version else comp
            self._console.print(Text(f"{head} - {t('reporter.compact.cves', count=len(items))}", style="bold"))
            for f in items:
                extra = []
                if f.fixed_version:
                    extra.append(t("reporter.compact.fixed_in", version=f.fixed_version))
                if f.kev:
                    extra.append("KEV")
                if f.has_exploit:
                    extra.append("EXPLOIT")
                cvss = f.cvss if f.cvss is not None else f.cvss_score
                self._print_line(f.cve_id or f.id.removeprefix("PC-CVE-"), f.severity, [f"CVSS {cvss:.1f}"] if cvss is not None else [], f.title, width, extra)
        self._console.print(Text(t("reporter.compact.footer"), style="dim"))

    def _print_line(
        self, ident: str, sev: Severity, pre: list[str], title: str, width: int, post: list[str] | None = None
    ) -> None:
        """One finding on one line, title truncated so the line never exceeds `width`."""
        head = "  ".join([f"  {ident:<16}", f"{sev.value:<8}", *pre])
        tail = "  ".join(post or [])
        room = width - len(head) - len(tail) - (4 if tail else 2)
        if len(title) > room:
            title = title[: max(room - 3, 0)] + "..."
        line = Text(head, style=_SEVERITY_COLORS.get(sev, "white"))
        line.append(f"  {title}")
        if tail:
            line.append(f"  {tail}", style="dim")
        self._console.print(line, soft_wrap=True)

    def _print_finding_detail(self, finding: Finding) -> None:
        color = _SEVERITY_COLORS.get(finding.severity, "white")
        detail = Table(show_lines=True, box=box.SIMPLE_HEAD, expand=True)
        detail.add_column("Field", style="bold", no_wrap=True, width=14)
        detail.add_column("Value")

        detail.add_row(t("reporter.field.description"), markup_escape(finding.description))

        first = True
        for key, val in finding.evidence.items():
            label = t("reporter.field.evidence") if first else ""
            detail.add_row(label, f"[bold]{markup_escape(str(key))}:[/bold] {markup_escape(str(val))}")
            first = False

        detail.add_row(t("reporter.field.remediation"), markup_escape(finding.remediation))

        if finding.references:
            for i, ref in enumerate(finding.references):
                detail.add_row(t("reporter.field.references") if i == 0 else "", markup_escape(ref))

        if finding.cvss_score is not None:
            detail.add_row(t("reporter.field.cvss_score"), str(finding.cvss_score))

        signals = []
        if finding.kev:
            signals.append("[bold red]KEV[/bold red]")
        if finding.epss is not None:
            signals.append(f"EPSS {finding.epss * 100:.1f}%")
        if signals:
            detail.add_row("Exploitation", "  ".join(signals))
        for i, link in enumerate(finding.exploit_refs):
            detail.add_row("Exploit links" if i == 0 else "", markup_escape(link))

        title = f"[{color}]{finding.id}[/{color}]  [{color}]{finding.severity.value}[/{color}]  {markup_escape(finding.title)}"
        self._console.print(Panel(detail, title=title, title_align="left"))


class VerboseDisplay:
    """Rich Live display for verbose scan progress: modules + real-time findings."""

    _STATUS_ICON = {"pending": " ", "running": "[cyan]⠹[/cyan]", "done": "[green]✓[/green]"}

    def __init__(self, console: Console, module_names: list[str]) -> None:
        self._modules: dict[str, str] = {name: "pending" for name in module_names}
        self._progress: dict[str, tuple[int, int]] = {}  # name -> (current, total)
        self._findings: list[Finding] = []
        self._console = console
        self._live: Live | None = None

    def start(self) -> None:
        self._live = Live(self._render(), console=self._console, refresh_per_second=4)
        self._live.start()

    def stop(self) -> None:
        if self._live:
            self._live.stop()

    def on_module_start(self, name: str) -> None:
        self._modules[name] = "running"
        self._refresh()

    def on_module_done(self, name: str) -> None:
        self._modules[name] = "done"
        self._progress.pop(name, None)
        self._refresh()

    def on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        self._refresh()

    def on_module_progress(self, name: str, current: int, total: int) -> None:
        self._progress[name] = (current, total)
        self._refresh()

    def _refresh(self) -> None:
        if self._live:
            self._live.update(self._render())

    _MAX_VISIBLE_MODULES = 12

    def _render(self) -> Group:
        total_modules = len(self._modules)
        done_count = sum(1 for s in self._modules.values() if s == "done")

        # Collect active (running) modules first, then recent pending/done to fill up to limit
        running = [(n, s) for n, s in self._modules.items() if s == "running"]
        others = [(n, s) for n, s in self._modules.items() if s != "running"]

        # Show running modules + most recent others, up to MAX_VISIBLE_MODULES
        visible = running + others
        visible = visible[-self._MAX_VISIBLE_MODULES:]

        summary_line = (
            f"[dim]{t('verbose.table.modules')}:[/dim] "
            f"[green]{done_count}[/green][dim]/{total_modules} done[/dim]"
        )
        mod_table = Table(title=summary_line, box=None, show_header=True, padding=(0, 1))
        mod_table.add_column("", width=3, no_wrap=True)
        mod_table.add_column(t("verbose.column.module"), no_wrap=True)
        mod_table.add_column(t("verbose.column.progress"), width=14, no_wrap=True)
        for name, state in visible:
            progress_str = ""
            if state == "running" and name in self._progress:
                cur, tot = self._progress[name]
                pct = int(cur / tot * 100) if tot else 0
                progress_str = f"[cyan]{cur}/{tot}[/cyan] [dim]({pct}%)[/dim]"
            mod_table.add_row(self._STATUS_ICON[state], name, progress_str)

        find_table = Table(title=t("verbose.table.findings", count=len(self._findings)), box=box.SIMPLE)
        find_table.add_column(t("verbose.column.severity"), width=10)
        find_table.add_column(t("verbose.column.id"))
        find_table.add_column(t("verbose.column.title"))
        for f in self._findings[-20:]:
            color = _SEVERITY_COLORS.get(f.severity, "white")
            find_table.add_row(f"[{color}]{f.severity.value}[/{color}]", f.id, markup_escape(f.title))

        return Group(mod_table, find_table)
