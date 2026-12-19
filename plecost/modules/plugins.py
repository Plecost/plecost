from __future__ import annotations

import asyncio
import json
import re
from typing import TYPE_CHECKING

import httpx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, Plugin, Severity
from plecost.modules._wordlist import Tally, is_abandoned, is_outdated, load_meta, run_pool
from plecost.modules.base import ScanModule
from plecost.modules.fingerprint import _ASSET_VER_RE
from plecost.modules.supply_chain import compromised_slugs, oracle_probes

if TYPE_CHECKING:
    from plecost.database.store import CVEStore

# The whole URL token, so a ?ver= is only ever taken from the URL of the plugin itself.
_PLUGIN_PATH_RE = re.compile(r'/wp-content/plugins/([a-z0-9_-]{1,200})/[^"\'\s<>]*', re.IGNORECASE)
_VER_RE = re.compile(r'[Ss]table\s+tag:\s*([\d.]{1,32})')
# Dotted numeric versions only: a hash cache-buster such as ?ver=1a2b3c must not yield "1".
_QVER_RE = re.compile(r'\?ver=(\d{1,6}(?:\.\d{1,6}){0,4})(?![\w.])')
_MAX_HTML_SLUGS = 200  # the target controls its HTML
_MAX_WPORG_CHECKS = 100  # and must not make us hammer api.wordpress.org
_MAX_WPORG_ERRORS = 10
# Patterns that only appear in a real WordPress plugin readme.txt
_README_VALID_RE = re.compile(r'(===\s+\S|Stable\s+tag:|Contributors:|Plugin\s+Name:)', re.IGNORECASE)


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")
_WPORG_API = "https://api.wordpress.org/plugins/info/1.2/"
_MAX_WPORG_BYTES = 1_048_576


async def _wporg_status(client: httpx.AsyncClient, slug: str) -> tuple[str, dict[str, object]]:
    """Return (status, closure info): status is "listed", "not_listed" or "closed".

    Real shapes (api.wordpress.org, 2026-12): closed plugin ->
    {"error":"closed","name":..,"slug":..,"description":..,"closed":true,
     "closed_date":"2016-11-21","reason":"security-issue","reason_text":"Security Issue"};
    unknown slug (premium/private) -> {"error":"Plugin not found."} (HTTP 404); open -> plugin object.
    """
    params = {"action": "plugin_information", "request[slug]": slug}
    async with client.stream("GET", _WPORG_API, params=params) as r:
        if r.status_code == 404:
            return "not_listed", {}
        r.raise_for_status()
        body = b""
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > _MAX_WPORG_BYTES:
                raise ValueError("WordPress.org response too large")
    data = json.loads(body)
    if isinstance(data, dict) and data.get("error") == "closed":
        return "closed", data
    return "listed", {}


class PluginsModule(ScanModule):
    """Plugin detection (passive HTML, readme.txt wordlist probes).

    Detected plugins are also checked against api.wordpress.org for closure (PC-PLG-003);
    this never touches the target. Disable with module_options["plugins"]["wporg_check"] = "false".
    """

    name = "plugins"
    depends_on = ["fingerprint"]

    def __init__(self, wordlist: list[str] | None = None, store: CVEStore | None = None) -> None:
        self._wordlist = wordlist or []
        self._store = store

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return

        # Passive: scan homepage for plugin paths
        found: dict[str, str | None] = {}  # slug -> version
        active: set[str] = set()  # slugs confirmed by an active readme.txt probe
        tally = Tally(ctx, self.name)
        try:
            r = await http.get(ctx.url + "/")
            # ?ver= equal to the core version is WordPress's default for unversioned assets
            core_ver = ctx.wordpress_version or (am.group(1) if (am := _ASSET_VER_RE.search(r.text)) else None)
            premium = set(compromised_slugs())  # version only from their oracle file, never from ?ver=
            ignored = 0
            for m in _PLUGIN_PATH_RE.finditer(r.text):
                slug = m.group(1)
                if slug not in found and len(found) >= _MAX_HTML_SLUGS:
                    ignored += 1
                    continue
                ver_m = _QVER_RE.search(m.group(0))
                ver = ver_m.group(1) if ver_m else None
                if ver == core_ver or slug in premium:
                    ver = None
                # Keep the best version seen: don't overwrite a known version with None
                if slug not in found or (ver and found[slug] is None):
                    found[slug] = ver
            if ignored:
                ctx.add_error(self.name, ctx.url + "/", f"{ignored} plugin paths beyond the cap of "
                              f"{_MAX_HTML_SLUGS} ignored", "exception")
        except Exception as exc:
            tally.fail(ctx.url + "/", exc)

        # Active: brute-force wordlist
        # First probe a nonexistent slug to establish the 404 baseline.
        # Some servers return non-404 for nonexistent paths (WAF blanket block or WordPress
        # routing through index.php). In those cases we validate response content instead.
        baseline_is_404 = True
        baseline_is_soft_200 = False  # server returns 200 for non-existent paths
        if ctx.opts.passive_only:
            await self._finish(ctx, found, active, tally)
            return
        try:
            probe = await http.get(f"{ctx.url}/wp-content/plugins/__plecost_probe__/readme.txt")
            baseline_is_404 = probe.status_code == 404
            if not baseline_is_404 and probe.status_code == 200:
                # Server returns 200 for everything (e.g. WordPress routing to index.php).
                # A real readme.txt must pass content validation; fake ones won't.
                baseline_is_soft_200 = True
        except Exception as exc:
            tally.fail(f"{ctx.url}/wp-content/plugins/__plecost_probe__/readme.txt", exc)

        total = len(self._wordlist)

        async def check_plugin(slug: str) -> None:
            url = f"{ctx.url}/wp-content/plugins/{slug}/readme.txt"
            try:
                r = await http.get(url)
                if baseline_is_soft_200:
                    # Server returns 200 for everything; only trust a real readme.txt
                    exists = r.status_code == 200 and bool(_README_VALID_RE.search(r.text[:2000]))
                else:
                    exists = r.status_code == 200 or (baseline_is_404 and r.status_code == 403)
                if exists:
                    active.add(slug)
                    ver = None
                    if r.status_code == 200 and (m := _VER_RE.search(r.text)):
                        ver = m.group(1)
                    if slug not in found:
                        found[slug] = ver
                    elif ver:
                        # readme.txt "Stable tag" is authoritative; always prefer it
                        # over the ?ver= picked up from passive HTML scanning
                        found[slug] = ver
                elif baseline_is_soft_200 and slug in found:
                    # In a soft-200 environment the server returns 200 for
                    # everything, so the only way to confirm a plugin is absent
                    # is failing the content validation above (exists=False).
                    # Remove the passive-only detection to avoid "unknown version"
                    # false positives caused by CDN links or injected HTML paths.
                    del found[slug]
            except Exception as exc:
                tally.fail(url, exc)
            finally:
                tally.checked += 1
                ctx.report_progress("plugins", tally.checked, total)

        await run_pool(self._wordlist, ctx.opts.concurrency, check_plugin)

        # Active check for plugins found passively but not in the wordlist:
        # they have no version yet, so try to fetch their readme.txt directly.
        wordlist_set = set(self._wordlist)
        no_version = [slug for slug, ver in found.items() if ver is None and slug not in wordlist_set]
        if no_version:
            async def fetch_passive_version(slug: str) -> None:
                url = f"{ctx.url}/wp-content/plugins/{slug}/readme.txt"
                try:
                    r = await http.get(url)
                    if r.status_code == 200:
                        if baseline_is_soft_200 and not _README_VALID_RE.search(r.text[:2000]):
                            # Fake 200 — readme.txt not readable, but the plugin was
                            # found in the HTML so installation is confirmed; keep it
                            # with version=None rather than discarding it entirely.
                            return
                        if m := _VER_RE.search(r.text):
                            found[slug] = m.group(1)
                            active.add(slug)
                except Exception as exc:
                    tally.fail(url, exc)

            await run_pool(no_version, ctx.opts.concurrency, fetch_passive_version)

        # Premium plugins with a known supply-chain incident are not in the wordlist: read the
        # public file that exposes their version (readme.txt or a changelog), a handful of GETs.
        async def probe_oracle(probe: tuple[str, str, re.Pattern[str]]) -> None:
            slug, file, rx = probe
            url = f"{ctx.url}/wp-content/plugins/{slug}/{file}"
            try:
                r = await http.get(url)
                if r.status_code == 200 and (m := rx.search(r.text[:20000])):
                    found[slug] = m.group(1)
                    active.add(slug)
            except Exception as exc:
                tally.fail(url, exc)

        await asyncio.gather(*(probe_oracle(p) for p in oracle_probes()))  # a handful, not a wordlist

        await self._finish(ctx, found, active, tally)

    async def _finish(
        self, ctx: ScanContext, found: dict[str, str | None], active: set[str], tally: Tally,
    ) -> None:
        tally.done()
        statuses = await self._check_wporg(ctx, list(found))
        closed = {s: info for s, (st, info) in statuses.items() if st == "closed"}
        meta = await load_meta(ctx, self._store, "plugins", list(found))
        for slug, version in found.items():
            latest, updated = meta.get(slug, ("", ""))
            ctx.add_plugin(Plugin(
                slug=slug, version=version, latest_version=latest or None,
                url=f"{ctx.url}/wp-content/plugins/{slug}/",
                outdated=is_outdated(version, latest), abandoned=is_abandoned(updated),
                wporg_status=statuses[slug][0] if slug in statuses else None,
            ))
            method = "active" if slug in active else "passive"
            if is_outdated(version, latest):
                ctx.add_finding(Finding(
                    id="PC-PLG-001", remediation_id="REM-PLG-001",
                    title=f"Outdated plugin: {slug} {version} (latest {latest})",
                    severity=Severity.LOW,
                    description=f"Plugin '{slug}' is at version {version}; the latest release is {latest}.",
                    evidence={"slug": slug, "installed_version": str(version), "latest_version": latest,
                              "method": method},
                    remediation="Update the plugin to the latest version.",
                    references=[], cvss_score=None, module=self.name,
                    component=slug, component_type="plugin", installed_version=version,
                ))
            if is_abandoned(updated):
                ctx.add_finding(Finding(
                    id="PC-PLG-002", remediation_id="REM-PLG-002",
                    title=f"Plugin appears abandoned: {slug}",
                    severity=Severity.MEDIUM,
                    description=f"Plugin '{slug}' has not been updated since {updated[:10]} (more than 2 years).",
                    evidence={"slug": slug, "last_updated": updated[:10], "method": method},
                    remediation="Replace the plugin with a maintained alternative.",
                    references=[], cvss_score=None, module=self.name,
                    component=slug, component_type="plugin", installed_version=version,
                ))

        for slug, info in closed.items():
            reason = str(info.get("reason_text") or info.get("reason") or "")
            closed_date = str(info.get("closed_date") or "")
            version = found[slug]
            ctx.add_finding(Finding(
                id="PC-PLG-003", remediation_id="REM-PLG-003",
                title=f"Plugin closed on WordPress.org: {slug}",
                severity=Severity.HIGH if "security" in reason.lower() else Severity.MEDIUM,
                description=f"Plugin '{slug}' was closed on WordPress.org on {closed_date or 'an unknown date'}"
                            f" (reason: {reason or 'not stated'}); it no longer receives updates.",
                evidence={"slug": slug, "closed_date": closed_date, "reason": reason},
                remediation="Remove the plugin or replace it with a maintained alternative.",
                references=[], cvss_score=None, module=self.name,
                component=slug, component_type="plugin", installed_version=version,
            ))

    async def _check_wporg(
        self, ctx: ScanContext, slugs: list[str],
    ) -> dict[str, tuple[str, dict[str, object]]]:
        opts = ctx.opts
        if str(opts.module_options.get("plugins", {}).get("wporg_check", "true")).lower() == "false":
            return {}
        slugs = [s for s in slugs if _SLUG_RE.match(s)]  # slugs come from the target's HTML
        if not slugs:
            return {}
        if len(slugs) > _MAX_WPORG_CHECKS:
            ctx.add_error(self.name, "wordpress.org", f"{len(slugs) - _MAX_WPORG_CHECKS} slugs beyond the cap of "
                          f"{_MAX_WPORG_CHECKS} not checked against WordPress.org", "exception")
            slugs = slugs[:_MAX_WPORG_CHECKS]
        failed = 0
        statuses: dict[str, tuple[str, dict[str, object]]] = {}
        async with httpx.AsyncClient(timeout=opts.timeout, proxy=opts.proxy,
                                     headers={"User-Agent": opts.user_agent}) as client:
            async def check(slug: str) -> None:
                nonlocal failed
                try:
                    statuses[slug] = await _wporg_status(client, slug)
                except Exception as exc:
                    failed += 1
                    if failed > _MAX_WPORG_ERRORS:
                        return  # counted, not stored
                    kind = "timeout" if isinstance(exc, httpx.TimeoutException) else (
                        "network" if isinstance(exc, httpx.TransportError) else "exception")
                    ctx.add_error(self.name, f"wordpress.org:{slug}", f"{type(exc).__name__}: {exc}", kind)

            await run_pool(slugs, opts.concurrency, check)
        return statuses
