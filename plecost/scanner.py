from __future__ import annotations

import asyncio
import dataclasses
import os
import re
import sys
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from plecost.database.store import CVEStore

from plecost.exceptions import DatabaseNotFoundError
from plecost.engine.context import ScanContext
from plecost.engine.http_client import BlockedDestinationError, OutOfScopeError, PlecostHTTPClient
from plecost.engine.scheduler import Scheduler
from plecost.models import Finding, ScanOptions, ScanResult, ScanSummary, Severity
from plecost.modules.auth import AuthModule
from plecost.modules.backups import BackupsModule
from plecost.modules.base import ScanModule
from plecost.modules.brute import BruteModule
from plecost.modules.brute_force import BruteForceModule
from plecost.modules.content_analysis import ContentAnalysisModule
from plecost.modules.cves import CVEsModule
from plecost.modules.debug_exposure import DebugExposureModule
from plecost.modules.directory_listing import DirectoryListingModule
from plecost.modules.emergency_scripts import EmergencyScriptsModule
from plecost.modules.fingerprint import FingerprintModule
from plecost.modules.http_headers import HTTPHeadersModule
from plecost.modules.magecart import MagecartModule
from plecost.modules.media import MediaModule
from plecost.modules.misconfigs import MisconfigsModule
from plecost.modules.plugins import PluginsModule
from plecost.modules.rest_api import RESTAPIModule
from plecost.modules.ssl_tls import SSLTLSModule
from plecost.modules.themes import ThemesModule
from plecost.modules.timthumb import TimThumbModule
from plecost.modules.users import UsersModule
from plecost.modules.waf import WAFModule
from plecost.modules.webshells import WebshellsModule
from plecost.modules.woocommerce import WooCommerceModule
from plecost.modules.wp_ecommerce import WPECommerceModule
from plecost.modules.wp_hardening import WPHardeningModule
from plecost.modules.supply_chain import SupplyChainModule
from plecost.modules.xmlrpc import XMLRPCModule


_URL_CREDS_RE = re.compile(r"(://[^:/@\s]*:)[^@\s]*@")


def _redact(text: str) -> str:
    """Mask passwords in URLs (user:pass@host -> user:***@host) before they reach logs or results."""
    return _URL_CREDS_RE.sub(r"\1***@", text)


def _build_summary(findings: list[Finding]) -> ScanSummary:
    s = ScanSummary()
    for f in findings:
        if f.severity == Severity.CRITICAL:
            s.critical += 1
        elif f.severity == Severity.HIGH:
            s.high += 1
        elif f.severity == Severity.MEDIUM:
            s.medium += 1
        elif f.severity == Severity.LOW:
            s.low += 1
        else:
            s.info += 1
    return s


class Scanner:
    def __init__(
        self,
        opts: ScanOptions,
        on_module_start: Callable[[str], None] | None = None,
        on_module_done: Callable[[str], None] | None = None,
        on_finding: Callable[[Finding], None] | None = None,
        on_module_progress: Callable[[str, int, int], None] | None = None,
    ) -> None:
        self._opts = opts
        self._on_module_start = on_module_start
        self._on_module_done = on_module_done
        self._on_finding = on_finding
        self._on_progress = on_module_progress

    async def run_many(self, urls: list[str]) -> list[ScanResult]:
        """Scan multiple targets sequentially and return a list of ScanResults."""
        results: list[ScanResult] = []
        for target_url in urls:
            opts = dataclasses.replace(self._opts, url=target_url)
            # AC-6: propagate all callbacks to the per-target Scanner
            scanner = Scanner(
                opts,
                on_module_start=self._on_module_start,
                on_module_done=self._on_module_done,
                on_finding=self._on_finding,
                on_module_progress=self._on_progress,
            )
            result = await scanner.run()
            results.append(result)
        return results

    def run_sync(self) -> ScanResult:
        """Blocking run() for callers without an event loop (raises inside a running loop)."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.run())
        raise RuntimeError("run_sync() cannot be used inside a running event loop; use 'await run()' instead")

    async def run(self) -> ScanResult:
        start = time.monotonic()
        ctx = ScanContext(self._opts, on_finding=self._on_finding, on_progress=self._on_progress)
        store = None
        try:
            store, cve_status, cve_db_date, cve_error, plugin_wl, theme_wl = await self._init_cve_store()
            if self._opts.require_cve_db and cve_status != "ok":
                raise DatabaseNotFoundError(
                    f"CVE database {cve_status}: {cve_error or 'no data'}. Run 'plecost update-db'."
                )
            if self._opts.plugin_slugs is not None:  # explicit slugs win over the DB wordlist, even without a DB
                plugin_wl = list(self._opts.plugin_slugs)
            if self._opts.theme_slugs is not None:
                theme_wl = list(self._opts.theme_slugs)
            modules = self._build_modules(store, plugin_wl, theme_wl)
            scheduler = Scheduler(modules, on_module_start=self._on_module_start, on_module_done=self._on_module_done)
            timed_out = False
            deadline = asyncio.timeout(self._opts.total_timeout)
            try:
                async with deadline:
                    await self._scan(ctx, scheduler)
            except TimeoutError:
                if not deadline.expired():
                    raise  # an internal timeout, not the total scan deadline
                timed_out = True
        finally:
            if store is not None:
                await store.dispose()
        duration = time.monotonic() - start
        return ScanResult(
            scan_id=str(uuid.uuid4()), url=self._opts.url, blocked=ctx.blocked,
            timestamp=datetime.now(), duration_seconds=round(duration, 2),
            is_wordpress=ctx.is_wordpress, wordpress_version=ctx.wordpress_version,
            plugins=ctx.plugins, themes=ctx.themes, users=ctx.users,
            waf_detected=ctx.waf_detected, findings=ctx.findings,
            summary=_build_summary(ctx.findings),
            woocommerce=ctx.woocommerce,
            wp_ecommerce=ctx.wp_ecommerce,
            magecart=ctx.magecart,
            cve_status=cve_status, cve_db_date=cve_db_date, cve_error=cve_error,
            errors=ctx.errors, coverage=ctx.coverage, timed_out=timed_out,
            waf_blocked_requests=ctx.waf_blocked_requests, requests_by_module=ctx.requests_by_module,
        )

    async def _init_cve_store(
        self,
    ) -> tuple[CVEStore | None, str, str | None, str | None, list[str], list[str]]:
        """Open the CVE store. Returns (store, status, db_date, error, plugin_wl, theme_wl).

        The store is returned even on a late failure so the caller can dispose it.
        """
        from pathlib import Path

        from plecost.database.store import CVEStore
        opts = self._opts
        db_url = (
            opts.db_url
            or os.environ.get("PLECOST_DB_URL")
            or f"sqlite+aiosqlite:///{Path.home() / '.plecost' / 'db' / 'plecost.db'}"
        )
        store = None
        try:
            store = CVEStore.from_url(db_url)
            await store.check_schema()  # read-only: scans never migrate a shared DB
            plugin_top_n = opts.plugin_wordlist_size if opts.plugin_wordlist_size is not None else (None if opts.deep else 150)
            theme_top_n = opts.theme_wordlist_size if opts.theme_wordlist_size is not None else (None if opts.deep else 50)
            plugin_wl = await store.get_plugins_wordlist(top_n=plugin_top_n)
            theme_wl = await store.get_themes_wordlist(top_n=theme_top_n)
            db_date = await store.get_db_date()
        except Exception as e:
            err = _redact(str(e))
            print(
                f"[plecost] Warning: CVE database unavailable ({err}). "
                "Run 'plecost update-db' to download it.",
                file=sys.stderr,
            )
            if store is not None:
                await store.dispose()
            return None, "unavailable", None, err, [], []
        status = "ok" if plugin_wl else "empty"
        hints = [] if plugin_wl else ["CVE database has no plugin data"]
        if store.missing_columns:
            hints.append(
                f"CVE database schema is outdated (missing {', '.join(sorted(store.missing_columns))}); "
                "run 'plecost update-db'"
            )
        return store, status, db_date, "; ".join(hints) or None, plugin_wl, theme_wl

    def _build_modules(self, store: CVEStore | None, plugin_wl: list[str], theme_wl: list[str]) -> list[ScanModule]:
        modules: list[ScanModule] = [
            FingerprintModule(), WAFModule(),
            PluginsModule(wordlist=plugin_wl, store=store),
            ThemesModule(wordlist=theme_wl, store=store),
            UsersModule(), XMLRPCModule(), RESTAPIModule(),
            MisconfigsModule(), DirectoryListingModule(),
            HTTPHeadersModule(), SSLTLSModule(),
            DebugExposureModule(), ContentAnalysisModule(), AuthModule(),
            WooCommerceModule(),
            WPECommerceModule(),
            MagecartModule(store),  # store puede ser None si DB no disponible
            WebshellsModule(),
            BruteForceModule(),
            TimThumbModule(),
            EmergencyScriptsModule(),
            WPHardeningModule(store),
            SupplyChainModule(),
            BruteModule(),
            BackupsModule(), MediaModule(),
        ]
        if store is not None:
            modules.append(CVEsModule(store))
        return modules

    async def _scan(self, ctx: ScanContext, scheduler: Scheduler) -> None:
        scan_opts = self._opts
        async with PlecostHTTPClient(scan_opts) as http:
            http.requests_by_module = ctx.requests_by_module  # shared, so a total_timeout cut keeps the counts
            blocked = await self._check_access(ctx, http)
            if not blocked:
                await self._learn_origin_403(ctx, http)
                await scheduler.run(ctx, http)
                self._note_waf_blocks(ctx, http)
            elif ctx._ssl_verify_failed:
                # SSL verification failed — auto-retry without certificate verification
                ctx.blocked = False
                ctx._ssl_verify_failed = False
                scan_opts = dataclasses.replace(scan_opts, verify_ssl=False)
        if not ctx.blocked and scan_opts is not self._opts:
            # Re-run with SSL disabled
            async with PlecostHTTPClient(scan_opts) as http:
                http.requests_by_module = ctx.requests_by_module
                blocked = await self._check_access(ctx, http)
                if not blocked:
                    await self._learn_origin_403(ctx, http)
                    await scheduler.run(ctx, http)
                    self._note_waf_blocks(ctx, http)

    @staticmethod
    async def _learn_origin_403(ctx: ScanContext, http: PlecostHTTPClient) -> None:
        """A directory without an index answers 403 from the origin itself; remember that page."""
        try:
            await http.learn_origin_403(ctx.url + "/wp-content/uploads/")
        except Exception:
            pass  # no baseline: block pages are judged by their content alone

    @staticmethod
    def _note_waf_blocks(ctx: ScanContext, http: PlecostHTTPClient) -> None:
        """Report WAF block pages seen during the scan: probes were denied, so coverage is reduced."""
        n = http.waf_blocks
        if not n:
            return
        ctx.waf_blocked_requests += n
        ctx.waf_detected = ctx.waf_detected or "unidentified WAF (block pages)"
        ctx.add_finding(Finding(
            id="PC-WAF-002", remediation_id="REM-WAF-002",
            title=f"{n} requests were blocked by a WAF; coverage is reduced",
            severity=Severity.INFO,
            description=(
                f"{n} responses were HTTP 403 with a WAF or front-proxy block page. The probes they answered "
                "were denied, so checks that depend on them (backups, webshells, restricted files) may be "
                "false negatives."
            ),
            evidence={"blocked_requests": str(n)},
            remediation="Allow-list the scanner's IP in the WAF for the audit, or rescan from inside the perimeter.",
            references=[], cvss_score=None, module="waf",
        ))
    async def _check_access(self, ctx: ScanContext, http: PlecostHTTPClient) -> bool:
        """Pre-flight: probe the target URL. Returns True (blocked) if access is denied."""
        import httpx as _httpx
        try:
            r = await http.get(ctx.url + "/")
            if r.status_code == 403:
                ctx.blocked = True
                ctx.add_finding(Finding(
                    id="PC-PRE-001", remediation_id="REM-PRE-001",
                    title="Target host blocked this scanner (HTTP 403)",
                    severity=Severity.INFO,
                    description=(
                        f"The target {ctx.url} returned HTTP 403 Forbidden on the initial "
                        "probe request. The server is actively blocking this scanner's IP or "
                        "User-Agent. No further analysis was performed."
                    ),
                    evidence={"url": ctx.url + "/", "status_code": "403"},
                    remediation=(
                        "Try scanning from a different IP, use --proxy to route through a "
                        "different exit node, or use --user-agent to change the User-Agent string."
                    ),
                    references=[],
                    cvss_score=None,
                    module="pre-flight",
                ))
                return True
            if http.out_of_scope:  # the root redirected outside --scope: nothing worth scanning
                host, url = next(iter(http.out_of_scope.items()))
                ctx.add_error("pre-flight", url, f"{host} is outside --scope: the target redirected there and was not followed", "out_of_scope")
                return True
        except OutOfScopeError as e:
            ctx.add_error("pre-flight", ctx.url, str(e), "out_of_scope")
            return True
        except BlockedDestinationError as e:
            # Not an HTTP 403: ctx.blocked stays False; returning True only skips the scheduler.
            ctx.add_error("pre-flight", ctx.url, str(e), "blocked")
            return True
        except (_httpx.ConnectError, _httpx.TransportError) as e:
            err = str(e).lower()
            if any(kw in err for kw in ("ssl", "tls", "certificate")):
                if self._opts.credentials or self._opts.headers:
                    # Never replay credentials, cookies or custom headers over an unverified connection.
                    msg = (
                        f"The certificate of {ctx.url} could not be verified ({e}). Because credentials, "
                        "cookies or custom headers are set, Plecost did not retry without verification."
                    )
                    ctx.add_error("pre-flight", ctx.url, msg, "network")
                    ctx.add_finding(Finding(
                        id="PC-PRE-002", remediation_id="REM-PRE-002",
                        title="SSL certificate verification failed - scan not retried",
                        severity=Severity.INFO,
                        description=msg,
                        evidence={"url": ctx.url + "/", "error": str(e)},
                        remediation="Pass --no-verify-ssl explicitly if you accept sending them unverified.",
                        references=[],
                        cvss_score=None,
                        module="pre-flight",
                    ))
                    return True
                ctx._ssl_verify_failed = True
                ctx.add_finding(Finding(
                    id="PC-PRE-002", remediation_id="REM-PRE-002",
                    title="SSL certificate verification failed — retrying without verification",
                    severity=Severity.INFO,
                    description=(
                        f"The target {ctx.url} has an SSL/TLS certificate that could not be "
                        f"verified ({e}). Plecost is automatically retrying with SSL "
                        "verification disabled."
                    ),
                    evidence={"url": ctx.url + "/", "error": str(e)},
                    remediation=(
                        "The site's certificate is not trusted by the system CA bundle. "
                        "Use --no-verify-ssl explicitly to suppress this notice."
                    ),
                    references=[],
                    cvss_score=None,
                    module="pre-flight",
                ))
                return True
        except Exception:
            pass
        return False
