"""Backup and config-copy exposure (PC-BKP-001..003).

Existence GETs only. Every hit is confirmed by content (config markers, SQL text, gzip/zip magic
bytes, a directory index naming archives), so a soft-404 site that answers 200 everywhere yields
nothing. Redirects are never followed. Paths and sources: tools/research/backup-paths-2026-12.md.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from html import unescape
from urllib.parse import unquote, urlsplit

import httpx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.i18n import t
from plecost.models import Finding, Severity
from plecost.modules.base import ScanModule

# wp-config copies not already covered by misconfigs (.bak .old .orig .save ~ _bak on wp-config.php).
CONFIG_VARIANTS = [
    "/wp-config.php.swp", "/.wp-config.php.swp", "/wp-config.php.swo", "/.wp-config.php.swo",
    "/wp-config.php.tmp", "/wp-config.txt", "/wp-config.bak", "/wp-config.old", "/wp-config.orig",
    "/wp-config.save", "/wp-config.original", "/wp-config.php.original", "/wp-config.php_orig",
    "/wp-config.php.1", "/wp-config.php.2", "/wp-config.php.copy", "/wp-config.php.backup",
    "/%23wp-config.php%23",
]

DUMP_NAMES = ["wordpress", "wp", "db", "dump", "mysql", "data", "site"]
DUMP_DIRS_FAST = ["/", "/wp-content/"]
DUMP_DIRS_DEEP = DUMP_DIRS_FAST + ["/wp-content/uploads/", "/backup/", "/backups/"]

# Only folders with a public source (tools/research/backup-paths-2026-12.md).
BACKUP_FOLDERS = [
    "/wp-content/updraft/", "/wp-content/ai1wm-backups/", "/wp-content/backups-dup-pro/",
    "/wp-content/backups-dup-lite/", "/wp-snapshots/", "/wp-content/backups/",
    "/wp-content/wp-clone/", "/wp-content/wpvividbackups/", "/wp-content/managewp/backups/",
    "/wp-content/wpbackitup_backups/",
]

_ARCHIVE_EXT = (".zip", ".gz", ".tgz", ".tar", ".bz2", ".7z", ".sql", ".wpress", ".daf", ".bak")
_HREF_RE = re.compile(r'href\s*=\s*["\']([^"\'?#]+)["\']', re.IGNORECASE)
_SQL_RE = re.compile(r"\b(CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|MySQL dump|LOCK\s+TABLES)\b", re.IGNORECASE)
_MAX_ARCHIVES = 20


def _ctype(r: httpx.Response) -> str:
    ctype: str = r.headers.get("content-type", "")
    return ctype.split(";")[0].strip().lower()


def vhost(ctx: ScanContext) -> str:
    """Host name used for `{host}` backup names: the --vhost / Host header when set, else the URL host."""
    for name, value in ctx.opts.headers.items():
        if name.lower() == "host" and value:
            return value.split(":")[0].lower()
    return (urlsplit(ctx.url).hostname or "").lower()


def dump_names(host: str) -> list[str]:
    names = [host] if host else []
    labels = host.split(".")
    if len(labels) > 1:
        names.append(".".join(labels[:-1]))
    return list(dict.fromkeys(names + DUMP_NAMES))


def archive_names(body: str) -> list[str]:
    seen: dict[str, None] = {}
    for href in _HREF_RE.findall(body):
        name = unquote(unescape(href)).rstrip("/").rsplit("/", 1)[-1]
        if name.lower().endswith(_ARCHIVE_EXT):
            seen[name] = None
    return list(seen)[:_MAX_ARCHIVES]


class BackupsModule(ScanModule):
    name = "backups"
    depends_on = ["fingerprint"]

    def _finding(self, fid: str, severity: Severity, url: str, r: httpx.Response, **extra: str) -> Finding:
        key = fid.lower().replace("-", "_")
        return Finding(
            id=fid, remediation_id="REM-" + fid[3:], title=t(f"findings.{key}.title"),
            severity=severity, description=t(f"findings.{key}.description"),
            evidence={"method": "active", "url": url, "status_code": str(r.status_code),
                      "content_type": _ctype(r), **extra},
            remediation=t(f"findings.{key}.remediation"), references=[], cvss_score=None,
            module=self.name,
        )

    @staticmethod
    def _config(r: httpx.Response) -> bool:
        body = r.text
        return (("DB_PASSWORD" in body or "DB_NAME" in body) and "database_name_here" not in body
                and _ctype(r) != "text/html")

    @staticmethod
    def _dump(path: str, r: httpx.Response) -> bool:
        if _ctype(r) == "text/html":
            return False
        if path.endswith(".sql.gz"):
            return r.content[:2] == b"\x1f\x8b"
        if path.endswith(".sql.zip"):
            return r.content[:4] == b"PK\x03\x04"
        return bool(_SQL_RE.search(r.text[:4096]))

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return
        deep = ctx.opts.deep
        exts = [".sql", ".sql.gz"] + ([".sql.zip"] if deep else [])
        dirs = DUMP_DIRS_DEEP if deep else DUMP_DIRS_FAST
        dumps = [f"{d}{n}{e}" for d in dirs for n in dump_names(vhost(ctx)) for e in exts]
        sem = asyncio.Semaphore(ctx.opts.concurrency)
        total = len(CONFIG_VARIANTS) + len(dumps) + len(BACKUP_FOLDERS)
        done = [0]

        async def probe(path: str, check: Callable[[str, httpx.Response], Awaitable[None] | None],
                        **kw: object) -> None:
            async with sem:
                try:
                    r = await http.get(ctx.url + path, follow_redirects=False, **kw)
                    if r.status_code in (200, 206):
                        res = check(path, r)
                        if res is not None:
                            await res
                except Exception as e:
                    ctx.add_error(self.name, path, str(e), "network")
                finally:
                    done[0] += 1
                    ctx.report_progress(self.name, done[0], total)

        def config(path: str, r: httpx.Response) -> None:
            if r.status_code == 200 and self._config(r):
                ctx.add_finding(self._finding("PC-BKP-001", Severity.CRITICAL, ctx.url + path, r,
                                              detail="wp-config copy with database settings"))

        def dump(path: str, r: httpx.Response) -> None:
            if self._dump(path, r):
                ctx.add_finding(self._finding("PC-BKP-002", Severity.HIGH, ctx.url + path, r,
                                              detail="database export confirmed by content"))

        def folder(path: str, r: httpx.Response) -> None:
            if r.status_code != 200 or _ctype(r) not in ("text/html", ""):
                return
            names = archive_names(r.text)
            if names:
                ctx.add_finding(self._finding("PC-BKP-003", Severity.HIGH, ctx.url + path, r,
                                              archives="\n".join(f"  - {n}" for n in names)))

        await asyncio.gather(
            *[probe(p, config) for p in CONFIG_VARIANTS],
            *[probe(p, dump, headers={"Range": "bytes=0-4095"}) for p in dumps],
            *[probe(p, folder) for p in BACKUP_FOLDERS],
        )
