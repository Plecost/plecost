"""Build plecost/data/rest_namespaces.json: REST namespace -> plugin slug.

Downloads the most popular plugins from api.wordpress.org plus the core zip,
one zip at a time, reads PHP members straight from the zip (never extracts) and
deletes each zip after use. Keeps only namespaces that exactly one plugin
registers and that WordPress core does not register.

    .venv/bin/python tools/rest_namespaces.py --workdir /tmp/restns --top 1000
"""
from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import re
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

API_PLUGINS = "https://api.wordpress.org/plugins/info/1.2/"
API_CORE = "https://api.wordpress.org/core/version-check/1.7/"
CORE_ZIP = "https://wordpress.org/latest.zip"
DOWNLOAD_HOST = "downloads.wordpress.org"
MEMBER_CAP = 1_048_576  # per PHP file; larger members are skipped
ZIP_CAP = 200 * 1024 * 1024  # per download
PAGE_SIZE = 100
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "plecost" / "data" / "rest_namespaces.json"

_ROUTE_RE = re.compile(rb"""register_rest_route\(\s*['"]([^'"$]+)""")
_NS_RE = re.compile(rb"""\$?namespace\s*=\s*['"]([a-z0-9._-]+/v?\d[^'"]*)""")
_VALID_NS = re.compile(r"^[a-z0-9._-]+/[a-z0-9._/-]*[a-z0-9]$")

_retry = retry(
    retry=retry_if_exception_type((httpx.TransportError, httpx.HTTPStatusError)),
    stop=stop_after_attempt(4),
    wait=wait_exponential(multiplier=1, max=20),
    reraise=True,
)


def scan_zip(path: Path, prefix: str = "") -> set[str]:
    """Namespaces found in the .php members (under `prefix`) of a zip."""
    found: set[str] = set()
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".php"):
                continue
            if prefix and not info.filename.startswith(prefix):
                continue
            with zf.open(info) as member:
                data = member.read(MEMBER_CAP + 1)  # do not trust the header size
            if len(data) > MEMBER_CAP:
                continue
            for rx in (_ROUTE_RE, _NS_RE):
                for m in rx.findall(data):
                    ns = m.decode("utf-8", "replace").strip().strip("/").lower()
                    if _VALID_NS.match(ns):
                        found.add(ns)
    return found


@_retry
async def _get_json(client: httpx.AsyncClient, url: str, params: dict[str, str]) -> object:
    r = await client.get(url, params=params)
    r.raise_for_status()
    result: object = r.json()
    return result


@_retry
async def _download(client: httpx.AsyncClient, url: str, dest: Path) -> None:
    size = 0
    async with client.stream("GET", url, follow_redirects=True) as r:
        r.raise_for_status()
        with dest.open("wb") as fh:
            async for chunk in r.aiter_bytes():
                size += len(chunk)
                if size > ZIP_CAP:
                    raise ValueError("download exceeds cap: " + url)
                fh.write(chunk)


async def popular_plugins(client: httpx.AsyncClient, top: int) -> list[tuple[str, str, str]]:
    """(slug, version, download_link) for the top N popular plugins."""
    out: list[tuple[str, str, str]] = []
    page = 1
    while len(out) < top:
        params = {
            "action": "query_plugins",
            "request[browse]": "popular",
            "request[per_page]": str(PAGE_SIZE),
            "request[page]": str(page),
        }
        data = await _get_json(client, API_PLUGINS, params)
        items = data.get("plugins") if isinstance(data, dict) else None
        if not isinstance(items, list) or not items:
            break
        for p in items:
            if not isinstance(p, dict):
                continue
            slug, ver, link = p.get("slug"), p.get("version"), p.get("download_link")
            if (isinstance(slug, str) and isinstance(ver, str) and isinstance(link, str)
                    and urlparse(link).hostname == DOWNLOAD_HOST and urlparse(link).scheme == "https"):
                out.append((slug, ver, link))
        page += 1
    return out[:top]


async def core_version(client: httpx.AsyncClient) -> str:
    data = await _get_json(client, API_CORE, {})
    offers = data.get("offers") if isinstance(data, dict) else None
    if isinstance(offers, list) and offers and isinstance(offers[0], dict):
        v = offers[0].get("version")
        if isinstance(v, str):
            return v
    raise RuntimeError("cannot read core version")


async def build(top: int, workdir: Path, generated: str, client: httpx.AsyncClient) -> tuple[dict[str, object], dict[str, int]]:
    workdir.mkdir(parents=True, exist_ok=True)
    version = await core_version(client)
    zpath = workdir / "current.zip"
    await _download(client, CORE_ZIP, zpath)
    try:
        # wp-content/ holds bundled plugins (akismet): not core, so excluded
        core_ns = scan_zip(zpath, "wordpress/wp-includes/") | scan_zip(zpath, "wordpress/wp-admin/")
    finally:
        zpath.unlink(missing_ok=True)

    owners: dict[str, set[str]] = {}
    manifest: dict[str, str] = {}
    failed = 0
    plugins = await popular_plugins(client, top)
    for slug, ver, link in plugins:
        try:
            await _download(client, link, zpath)
            namespaces = scan_zip(zpath)
        except (httpx.HTTPError, ValueError, zipfile.BadZipFile, OSError) as exc:
            failed += 1
            print("skip " + slug + ": " + repr(exc), file=sys.stderr)
            continue
        finally:
            zpath.unlink(missing_ok=True)
        manifest[slug] = ver
        for ns in namespaces:
            owners.setdefault(ns, set()).add(slug)

    kept = {ns: next(iter(s)) for ns, s in owners.items() if len(s) == 1 and ns not in core_ns}
    stats = {
        "plugins_processed": len(manifest),
        "plugins_failed": failed,
        "namespaces_seen": len(owners),
        "kept": len(kept),
        "dropped_shared": sum(1 for ns, s in owners.items() if len(s) > 1 and ns not in core_ns),
        "dropped_core": sum(1 for ns in owners if ns in core_ns),
        "core_namespaces": len(core_ns),
    }
    doc: dict[str, object] = {
        "schema": 1,
        "generated": generated,
        "core_version": version,
        "top": top,
        "plugins": manifest,
        "namespaces": kept,
    }
    return doc, stats


def write_json(doc: dict[str, object], out: Path) -> None:
    out.write_text(json.dumps(doc, sort_keys=True, indent=1) + "\n", encoding="utf-8")


async def _run(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
        doc, stats = await build(args.top, Path(args.workdir), args.generated, client)
    write_json(doc, Path(args.out))
    stats["runtime_s"] = int(time.monotonic() - t0)
    print(json.dumps(stats, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--top", type=int, default=1000)
    ap.add_argument("--workdir", required=True, help="scratch dir for one zip at a time")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--generated", default=datetime.date.today().isoformat())
    return asyncio.run(_run(ap.parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
