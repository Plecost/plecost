from __future__ import annotations

import re
from typing import TYPE_CHECKING

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, Severity, Theme
from plecost.modules._wordlist import Tally, is_abandoned, is_outdated, load_meta, run_pool
from plecost.modules.base import ScanModule
from plecost.modules.fingerprint import _ASSET_VER_RE

if TYPE_CHECKING:
    from plecost.database.store import CVEStore

# The whole URL token, so a ?ver= is only ever taken from the URL of the theme itself.
_THEME_PATH_RE = re.compile(r'/wp-content/themes/([a-z0-9_-]{1,200})/[^"\'\s<>]*', re.IGNORECASE)
_CSS_VER_RE = re.compile(r'Version:\s*([\d.]{1,32})', re.IGNORECASE)
# Dotted numeric versions only: a hash cache-buster such as ?ver=1a2b3c must not yield "1".
_QVER_RE = re.compile(r'\?ver=(\d{1,6}(?:\.\d{1,6}){0,4})(?![\w.])')
# Patterns that only appear in a real WordPress theme style.css
_STYLE_VALID_RE = re.compile(r'(Theme\s+Name:|Version:|Author:|Text\s+Domain:)', re.IGNORECASE)


_MAX_HTML_SLUGS = 50  # the target controls its HTML; also bounds the style.css version fetches


class ThemesModule(ScanModule):
    name = "themes"
    depends_on = ["fingerprint"]

    def __init__(self, wordlist: list[str] | None = None, store: CVEStore | None = None) -> None:
        self._wordlist = wordlist or []
        self._store = store

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return

        # Passive: scan homepage for theme paths
        found: dict[str, str | None] = {}  # slug -> version
        active: set[str] = set()  # slugs confirmed by an active style.css probe
        active_theme: str | None = None
        tally = Tally(ctx, self.name)
        try:
            r = await http.get(ctx.url + "/")
            # ?ver= equal to the core version is WordPress's default for unversioned assets
            core_ver = ctx.wordpress_version or (am.group(1) if (am := _ASSET_VER_RE.search(r.text)) else None)
            ignored = 0
            for m in _THEME_PATH_RE.finditer(r.text):
                slug = m.group(1)
                if slug not in found and len(found) >= _MAX_HTML_SLUGS:
                    ignored += 1
                    continue
                ver_m = _QVER_RE.search(m.group(0))
                ver = ver_m.group(1) if ver_m and ver_m.group(1) != core_ver else None
                # Keep the best version seen: don't overwrite a known version with None
                if slug not in found or (ver and found[slug] is None):
                    found[slug] = ver
                if active_theme is None:
                    active_theme = slug
            if ignored:
                ctx.add_error(self.name, ctx.url + "/", f"{ignored} theme paths beyond the cap of "
                              f"{_MAX_HTML_SLUGS} ignored", "exception")
        except Exception as exc:
            tally.fail(ctx.url + "/", exc)

        # Active: brute-force wordlist via style.css
        # Probe a nonexistent theme first to establish the 404 baseline.
        # Some servers return non-404 for nonexistent paths (WAF blanket block or WordPress
        # routing through index.php). In those cases we validate response content instead.
        baseline_is_404 = True
        baseline_is_soft_200 = False  # server returns 200 for non-existent paths
        if ctx.opts.passive_only:
            await self._finish(ctx, found, active_theme, active, tally)
            return
        try:
            probe = await http.get(f"{ctx.url}/wp-content/themes/__plecost_probe__/style.css")
            baseline_is_404 = probe.status_code == 404
            if not baseline_is_404 and probe.status_code == 200:
                # Server returns 200 for everything (e.g. WordPress routing to index.php).
                # A real style.css must pass content validation; fake ones won't.
                baseline_is_soft_200 = True
        except Exception as exc:
            tally.fail(f"{ctx.url}/wp-content/themes/__plecost_probe__/style.css", exc)

        total = len(self._wordlist)

        async def check_theme(slug: str) -> None:
            url = f"{ctx.url}/wp-content/themes/{slug}/style.css"
            try:
                r = await http.get(url)
                if baseline_is_soft_200:
                    # Server returns 200 for everything; only trust a real style.css
                    exists = r.status_code == 200 and bool(_STYLE_VALID_RE.search(r.text[:2000]))
                else:
                    exists = r.status_code == 200 or (baseline_is_404 and r.status_code == 403)
                if exists:
                    active.add(slug)
                    ver = None
                    if r.status_code == 200 and (m := _CSS_VER_RE.search(r.text)):
                        ver = m.group(1)
                    if slug not in found:
                        found[slug] = ver
                    elif ver:
                        # style.css "Version:" is authoritative; always prefer it
                        # over the ?ver= picked up from passive HTML scanning
                        found[slug] = ver
            except Exception as exc:
                tally.fail(url, exc)
            finally:
                tally.checked += 1
                ctx.report_progress("themes", tally.checked, total)

        await run_pool(self._wordlist, ctx.opts.concurrency, check_theme)

        # Active check for themes found passively but not in the wordlist:
        # they have no version yet, so try to fetch their style.css directly.
        wordlist_set = set(self._wordlist)
        no_version = [slug for slug, ver in found.items() if ver is None and slug not in wordlist_set]
        if no_version:
            async def fetch_passive_version(slug: str) -> None:
                url = f"{ctx.url}/wp-content/themes/{slug}/style.css"
                try:
                    r = await http.get(url)
                    if r.status_code == 200:
                        if baseline_is_soft_200 and not _STYLE_VALID_RE.search(r.text[:2000]):
                            # Fake 200 — style.css not readable, but the theme was
                            # found in the HTML so installation is confirmed; keep it
                            # with version=None rather than discarding it entirely.
                            return
                        if m := _CSS_VER_RE.search(r.text):
                            found[slug] = m.group(1)
                            active.add(slug)
                except Exception as exc:
                    tally.fail(url, exc)

            await run_pool(no_version, ctx.opts.concurrency, fetch_passive_version)

        await self._finish(ctx, found, active_theme, active, tally)

    async def _finish(
        self, ctx: ScanContext, found: dict[str, str | None], active_theme: str | None,
        active: set[str], tally: Tally,
    ) -> None:
        tally.done()
        meta = await load_meta(ctx, self._store, "themes", list(found))
        for i, (slug, version) in enumerate(found.items()):
            is_active = (slug == active_theme) or (active_theme is None and i == 0)
            latest, updated = meta.get(slug, ("", ""))
            ctx.add_theme(Theme(
                slug=slug, version=version, latest_version=latest or None,
                url=f"{ctx.url}/wp-content/themes/{slug}/",
                outdated=is_outdated(version, latest), active=is_active
            ))
            if is_outdated(version, latest):
                ctx.add_finding(Finding(
                    id="PC-THM-002", remediation_id="REM-THM-002",
                    title=f"Outdated theme: {slug} {version} (latest {latest})",
                    severity=Severity.LOW,
                    description=f"Theme '{slug}' is at version {version}; the latest release is {latest}.",
                    evidence={"slug": slug, "installed_version": str(version), "latest_version": latest,
                              "method": "active" if slug in active else "passive"},
                    remediation="Update the theme to the latest version.",
                    references=[], cvss_score=None, module=self.name,
                    component=slug, component_type="theme", installed_version=version,
                ))
            if is_abandoned(updated):
                ctx.add_finding(Finding(
                    id="PC-THM-003", remediation_id="REM-THM-003",
                    title=f"Theme appears abandoned: {slug}",
                    severity=Severity.MEDIUM,
                    description=f"Theme '{slug}' has not been updated since {updated[:10]} (more than 2 years).",
                    evidence={"slug": slug, "last_updated": updated[:10],
                              "method": "active" if slug in active else "passive"},
                    remediation="Replace the theme with a maintained alternative.",
                    references=[], cvss_score=None, module=self.name,
                    component=slug, component_type="theme", installed_version=version,
                ))
            if version:
                ctx.add_finding(Finding(
                    id="PC-THM-001", remediation_id="REM-THM-001",
                    title=f"Theme version disclosed: {slug} v{version}",
                    severity=Severity.INFO,
                    description=f"Theme '{slug}' version {version} found via style.css.",
                    evidence={"slug": slug, "version": version},
                    remediation="Keep themes updated. Remove unused themes.",
                    references=[], cvss_score=None, module=self.name
                ))
