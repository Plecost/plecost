from __future__ import annotations

import asyncio
import json
import re
from functools import lru_cache
from importlib import resources
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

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
_README_NAMES = ("readme.txt", "README.txt", "Readme.txt")  # Linux is case-sensitive and some plugins ship another case
_REDIRECTS = (301, 302, 303, 307, 308)
_CONTROL_SLUGS = 3  # passively seen plugins whose directory proves the server answers directories honestly
_README_VALID_RE = re.compile(r'(===\s+\S|Stable\s+tag:|Contributors:|Plugin\s+Name:)', re.IGNORECASE)


_CHANGELOG_BLOCK_RE = re.compile(r'==\s*Changelog\s*==(.{0,20000})', re.IGNORECASE | re.DOTALL)
_CHANGELOG_ENTRY_RE = re.compile(r'^=\s*v?(\d+(?:\.\d+){1,3})[^\n=]*=\s*$', re.MULTILINE)
# A changelog.txt / CHANGELOG.md heading line: "= x.y.z =", "== x.y.z ==", "## x.y.z", "### [x.y.z] - date",
# "vX.Y.Z" or "x.y.z (date)". A bare line such as "2.5 million installs" is prose, not a heading.
_CVER = r'\d+\.\d+(?:\.\d+){0,3}'
_CHANGELOG_FILE_RE = re.compile(
    rf'^[ \t]*(?:(?:#{{1,6}}|={{1,2}})[ \t]*\[?v?(?P<h>{_CVER})\]?(?:[ \t]*(?:[=\]\-–:(][^\n]*)?)?'
    rf'|v(?P<v>{_CVER})[ \t]*|(?P<d>{_CVER})[ \t]*\([^)\n]*\)[ \t]*)$',
    re.MULTILINE,
)
_NS_RE = re.compile(r'"([a-z0-9][a-z0-9._-]*/v?\d[^"/]*)"')
_MAX_REST_BYTES = 2_000_000
_MAX_CHANGELOG_FILES = 50  # plugins without a version that get changelog.txt / CHANGELOG.md probes
_REST_PATHS = ("/wp-json/?_fields=namespaces", "/?rest_route=/&_fields=namespaces")

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")
_WPORG_API = "https://api.wordpress.org/plugins/info/1.2/"
_MAX_WPORG_BYTES = 1_048_576


@lru_cache(maxsize=1)
def _rest_namespaces() -> dict[str, str]:
    """namespace -> slug from plecost/data/rest_namespaces.json ({} when the file is missing)."""
    try:
        raw = resources.files("plecost.data").joinpath("rest_namespaces.json").read_text(encoding="utf-8")
        ns = json.loads(raw).get("namespaces", {})
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in ns.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(ns, dict) else {}


def _bare_host(h: str | None) -> str:
    return (h or "").lower().removeprefix("www.")


def _same_site_redirect(url: str, location: str | None) -> str | None:
    """Absolute target of a redirect worth following, or None for a miss (trailing slash, homepage, other host)."""
    if not location:
        return None
    src, dst = urlsplit(url), urlsplit(urljoin(url, location))
    if _bare_host(src.hostname) != _bare_host(dst.hostname) or dst.path in ("", "/", src.path + "/"):
        return None
    return dst.geturl()


def _readme_version(text: str) -> str | None:
    """Stable tag, else the first "= x.y.z =" entry under "== Changelog ==" (trunk tags land here)."""
    if m := _VER_RE.search(text):
        return m.group(1)
    if (b := _CHANGELOG_BLOCK_RE.search(text)) and (e := _CHANGELOG_ENTRY_RE.search(b.group(1))):
        return e.group(1)
    return None


def _changelog_file_version(text: str) -> str | None:
    head = text[:20000]
    if "<" in head[:200] or "<html" in head.lower():
        return None  # an HTML error/soft-404 page, not a changelog
    return (m.group('h') or m.group('v') or m.group('d')) if (m := _CHANGELOG_FILE_RE.search(head)) else None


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
        premium = set(compromised_slugs())  # version only from their oracle file, never from ?ver=
        try:
            r = await http.get(ctx.url + "/")
            # ?ver= equal to the core version is WordPress's default for unversioned assets
            core_ver = ctx.wordpress_version or (am.group(1) if (am := _ASSET_VER_RE.search(r.text)) else None)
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

        # Stealth plugins: one GET to the REST index (also in passive mode) maps namespaces to slugs.
        rest: set[str] = set()
        known = _rest_namespaces()
        if known:
            for slug in await self._rest_slugs(ctx, http, tally, known):
                rest.add(slug)
                found.setdefault(slug, None)

        # Active: brute-force wordlist
        if ctx.opts.passive_only:
            await self._finish(ctx, found, active, tally, rest)
            return
        plugins_url = f"{ctx.url}/wp-content/plugins"

        # Directory-first: an absent plugin directory answers 404, a present one 200 (index.php) or 403
        # (no index): one request per absent slug instead of three readme probes. Plain-permalink / rewrite
        # WordPress answers every absent directory with the same 200 homepage (measured on WP 6.6 and 7.2); there
        # a present directory is any 403 or a 200 that differs from that baseline, which needs two random
        # directories to agree. Only trusted when (when the HTML already showed plugins) one of them is a hit.
        # Otherwise (WAF / unstable catch-all / a server that 404s every directory) fall back to readme probes.
        # shortcut: a site that 404s directories and shows no plugin in its HTML is not detected; accept it.
        dir_mode = False
        dir_baseline: tuple[int, bytes] | None = None  # (status, body) every absent directory returns, None on 404

        def dir_hit(r: httpx.Response) -> bool:
            return r.status_code in (200, 403) and (r.status_code, r.content) != dir_baseline

        try:
            d0 = await http.get(f"{plugins_url}/__plecost_probe__/", follow_redirects=False)
            if d0.status_code == 404:
                dir_mode = True
            elif d0.status_code in (200, 403):
                d1 = await http.get(f"{plugins_url}/__plecost_probe_2__/", follow_redirects=False)
                if (d1.status_code, d1.content) == (d0.status_code, d0.content):
                    dir_mode, dir_baseline = True, (d0.status_code, d0.content)
            control = [s for s in found if _SLUG_RE.match(s)][:_CONTROL_SLUGS]
            if dir_mode and control:
                dir_mode = False
                for s in control:
                    if dir_hit(await http.get(f"{plugins_url}/{s}/", follow_redirects=False)):
                        dir_mode = True
                        break
        except Exception as exc:
            dir_mode = False
            tally.fail(f"{plugins_url}/__plecost_probe__/", exc)

        # Readme baseline (fallback mode): some servers return non-404 for nonexistent paths (WAF blanket
        # block or WordPress routing through index.php). In those cases we validate response content instead.
        baseline_is_404 = True
        baseline_is_soft_200 = False  # server returns 200 for non-existent paths
        baseline_redirects = False  # a missing readme.txt is redirected to "<path>/" (plain permalinks)
        if not dir_mode:
            try:
                probe_url = f"{plugins_url}/__plecost_probe__/readme.txt"
                probe = await http.get(probe_url, follow_redirects=False)
                if probe.status_code in _REDIRECTS:
                    if (target := _same_site_redirect(probe_url, probe.headers.get("location"))) is None:
                        baseline_redirects = True  # a miss: nothing to follow
                    else:
                        probe = await http.get(target)
                baseline_is_404 = probe.status_code == 404
                if baseline_redirects or (not baseline_is_404 and probe.status_code == 200):
                    # Server returns 200 for everything (e.g. WordPress routing to index.php).
                    # A real readme.txt must pass content validation; fake ones won't.
                    baseline_is_soft_200 = True
                    baseline_is_404 = False
            except Exception as exc:
                tally.fail(f"{plugins_url}/__plecost_probe__/readme.txt", exc)

        # In catch-all directory mode a missing readme.txt is the 200 homepage too: validate content.
        validate_content = baseline_is_soft_200 or (dir_baseline is not None and dir_baseline[0] == 200)

        total = len(self._wordlist)

        def is_hit(r: httpx.Response) -> bool:
            if validate_content:
                # Server returns 200 for everything; only trust a real readme.txt
                return r.status_code == 200 and bool(_README_VALID_RE.search(r.text[:2000]))
            return r.status_code == 200 or (baseline_is_404 and r.status_code == 403)

        async def probe_readme(slug: str, known: bool = True) -> httpx.Response | None:
            """First readme answer that is a hit, trying each case variant (extra requests only on misses).

            known=False (fallback scan of a wordlist slug): when the server redirects a missing readme.txt like
            it did for a random slug, the variants would redirect the same way, so stop after the first one.
            """
            for name in _README_NAMES:
                url = f"{plugins_url}/{slug}/{name}"
                r = await http.get(url, follow_redirects=False)
                if r.status_code in _REDIRECTS:
                    # A plain-permalink WordPress redirects every miss to "<path>/" then to the homepage:
                    # that chain is a miss. Any other same-host redirect (http->https, www) is followed once.
                    target = _same_site_redirect(url, r.headers.get("location"))
                    if target is None:
                        if baseline_redirects and not known:
                            return None
                        continue
                    r = await http.get(target, follow_redirects=False)
                if is_hit(r):
                    return r
            return None

        async def check_plugin(slug: str) -> None:
            url = f"{plugins_url}/{slug}/" if dir_mode else f"{plugins_url}/{slug}/readme.txt"
            try:
                if dir_mode:
                    exists = dir_hit(await http.get(url, follow_redirects=False))
                    r = await probe_readme(slug) if exists else None
                else:
                    r = await probe_readme(slug, known=False)
                    exists = r is not None
                if exists:
                    active.add(slug)
                    ver = _readme_version(r.text) if r is not None and r.status_code == 200 else None
                    if slug not in found:
                        found[slug] = ver
                    elif ver:
                        # readme.txt "Stable tag" is authoritative; always prefer it
                        # over the ?ver= picked up from passive HTML scanning
                        found[slug] = ver
                elif baseline_is_soft_200 and slug in found and slug not in rest:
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
        no_version = [slug for slug, ver in found.items()
                      if ver is None and (slug not in wordlist_set or slug in rest)]
        if no_version:
            async def fetch_passive_version(slug: str) -> None:
                url = f"{plugins_url}/{slug}/readme.txt"
                try:
                    # In a soft-200 environment a fake 200 is not a hit: the plugin was found in the
                    # HTML so installation is confirmed; keep it with version=None.
                    r = await probe_readme(slug)
                    if r is not None and r.status_code == 200 and (ver := _readme_version(r.text)):
                        found[slug] = ver
                        active.add(slug)
                except Exception as exc:
                    tally.fail(url, exc)

            await run_pool(no_version, ctx.opts.concurrency, fetch_passive_version)

        # Still no version: changelog.txt, then CHANGELOG.md (capped; the ?ver= from the HTML is already in found).
        async def fetch_changelog(slug: str) -> None:
            for file in ("changelog.txt", "CHANGELOG.md"):
                url = f"{ctx.url}/wp-content/plugins/{slug}/{file}"
                try:
                    r = await http.get(url)
                except Exception as exc:
                    tally.fail(url, exc)
                    continue
                if r.status_code == 200 and (ver := _changelog_file_version(r.text)):
                    found[slug] = ver
                    return

        still = [s for s, v in found.items() if v is None and s not in premium and _SLUG_RE.match(s)]
        await run_pool(still[:_MAX_CHANGELOG_FILES], ctx.opts.concurrency, fetch_changelog)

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

        await self._finish(ctx, found, active, tally, rest)

    async def _rest_slugs(
        self, ctx: ScanContext, http: PlecostHTTPClient, tally: Tally, known: dict[str, str],
    ) -> list[str]:
        """Slugs whose REST namespace is advertised by the target (pretty URL first, then ?rest_route=)."""
        for path in _REST_PATHS:
            url = ctx.url + path
            try:
                r = await http.get(url)
            except Exception as exc:
                tally.fail(url, exc)
                continue
            if r.status_code != 200 or len(r.content) > _MAX_REST_BYTES:
                continue
            try:
                data = json.loads(r.text)
                names = [n for n in data["namespaces"] if isinstance(n, str)]
            except (ValueError, KeyError, TypeError):
                names = _NS_RE.findall(r.text)  # truncated or wrapped JSON: take the namespace-shaped strings
            slugs = sorted({known[n] for n in names if n in known and _SLUG_RE.match(known[n])})
            if slugs or names:
                return slugs
        return []

    async def _finish(
        self, ctx: ScanContext, found: dict[str, str | None], active: set[str], tally: Tally,
        rest: set[str] | None = None,
    ) -> None:
        rest = rest or set()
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
            method = "active" if slug in active else ("rest" if slug in rest else "passive")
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
