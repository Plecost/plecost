from __future__ import annotations

import re
from typing import TYPE_CHECKING

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, Plugin, Severity
from plecost.modules._wordlist import Tally, is_abandoned, is_outdated, load_meta, run_pool
from plecost.modules.base import ScanModule

if TYPE_CHECKING:
    from plecost.database.store import CVEStore

_PLUGIN_PATH_RE = re.compile(r'/wp-content/plugins/([a-z0-9_-]+)/', re.IGNORECASE)
_VER_RE = re.compile(r'[Ss]table\s+tag:\s*([\d.]+)')
_QVER_RE = re.compile(r'\?ver=([\d.]+)')
# Patterns that only appear in a real WordPress plugin readme.txt
_README_VALID_RE = re.compile(r'(===\s+\S|Stable\s+tag:|Contributors:|Plugin\s+Name:)', re.IGNORECASE)


class PluginsModule(ScanModule):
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
            for m in _PLUGIN_PATH_RE.finditer(r.text):
                slug = m.group(1)
                # Try to get version from ?ver= near this path
                surrounding = r.text[max(0, m.start()-5):m.end()+200]
                ver_m = _QVER_RE.search(surrounding)
                ver = ver_m.group(1) if ver_m else None
                # Keep the best version seen: don't overwrite a known version with None
                if slug not in found or (ver and found[slug] is None):
                    found[slug] = ver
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

        await self._finish(ctx, found, active, tally)

    async def _finish(
        self, ctx: ScanContext, found: dict[str, str | None], active: set[str], tally: Tally,
    ) -> None:
        tally.done()
        meta = await load_meta(ctx, self._store, "plugins", list(found))
        for slug, version in found.items():
            latest, updated = meta.get(slug, ("", ""))
            ctx.add_plugin(Plugin(
                slug=slug, version=version, latest_version=latest or None,
                url=f"{ctx.url}/wp-content/plugins/{slug}/",
                outdated=is_outdated(version, latest), abandoned=is_abandoned(updated)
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
