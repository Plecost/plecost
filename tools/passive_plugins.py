"""Measure which passive sources reveal plugins that the fast wordlist misses.

    .venv/bin/python tools/passive_plugins.py URL --out DIR

Runs `plecost scan` (plugins only) fast and deep, then reads each passive source itself.
Only for targets you are authorized to scan.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from plecost.database.engine import make_engine, make_session_factory
from plecost.database.store import CVEStore

_PATH = re.compile(r"/wp-content/plugins/([a-z0-9_-]{1,200})/", re.IGNORECASE)
_COMMENT = re.compile(r"<!--(.{0,300}?)-->", re.DOTALL)
_GENERATOR = re.compile(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']{1,200})', re.IGNORECASE)
_BODY = re.compile(r'<body[^>]{0,200}class=["\']([^"\']{0,2000})', re.IGNORECASE)


async def scan(url: str, out: Path, deep: bool) -> list[str]:
    cmd = [sys.executable, "-m", "plecost", "scan", url, "--modules", "fingerprint,plugins",
           "-o", str(out), *(["--deep"] if deep else [])]
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.DEVNULL)
    await proc.wait()
    return sorted(p["slug"] for p in json.loads(out.read_text())["plugins"])


async def fast_wordlist() -> set[str]:
    engine = make_engine(f"sqlite+aiosqlite:///{Path.home()}/.plecost/db/plecost.db")
    try:
        return set(await CVEStore(make_session_factory(engine)).get_plugins_wordlist(250))
    finally:
        await engine.dispose()


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("url")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    url = args.url.rstrip("/")
    args.out.mkdir(parents=True, exist_ok=True)
    host = urlsplit(url).netloc
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        home = (await client.get(url + "/")).text
        links = [u for u in re.findall(r'href=["\'](' + re.escape(url) + r'/[^"\'#]{1,200})', home)
                 if "/wp-" not in u and "/feed" not in u and u.rstrip("/") != url]
        post = [u for u in links if "?p=" in u or re.search(r"/\d{4}/\d\d/", u)]
        inner_url = (post or links or [url + "/"])[0]
        inner = (await client.get(inner_url)).text
        feed = (await client.get(url + "/feed/")).text
        rest_r = await client.get(url + "/wp-json/")
        if "json" not in rest_r.headers.get("content-type", ""):
            rest_r = await client.get(url + "/?rest_route=/")
        rest = rest_r.json()
    table = json.loads(Path(__file__).resolve().parent.parent.joinpath(
        "plecost/data/rest_namespaces.json").read_text())["namespaces"]
    namespaces = rest["namespaces"]
    report = {
        "fast": await scan(url, args.out / f"{host}-fast.json", False),
        "deep": await scan(url, args.out / f"{host}-deep.json", True),
        "src_home_assets": sorted(set(_PATH.findall(home))),
        "src_inner_assets": sorted(set(_PATH.findall(inner))),
        "src_feed_assets": sorted(set(_PATH.findall(feed))),
        "src_namespaces": sorted({table[n] for n in namespaces if n in table}),
        "namespaces_unmapped": [n for n in namespaces if n not in table],
        "routes_asset_slugs": sorted(set(_PATH.findall(json.dumps(rest.get("routes", {})).replace("\\/", "/")))),
        "comments": sorted({c.strip() for c in _COMMENT.findall(home + inner) if "plugin" in c.lower()}),
        "generators": sorted(set(_GENERATOR.findall(home + inner) + re.findall(r"<generator>(.*?)</generator>", feed))),
        "body_classes": sorted({c for m in _BODY.findall(home + inner) for c in m.split()}),
        "inner_url": inner_url,
    }
    top = await fast_wordlist()
    report["outside_top250"] = sorted(set(report["deep"]) - top)
    (args.out / f"{host}-sources.json").write_text(json.dumps(report, indent=1))
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
