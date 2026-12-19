"""Peak-RSS benchmark: Scanner against a respx-mocked WordPress with N fake plugin/theme slugs.

Usage: .venv/bin/python tools/bench_rss.py            # table: fast vs deep sizes
       .venv/bin/python tools/bench_rss.py --single --plugins 2000 --themes 0 [--deep]
Each case runs in its own subprocess so ru_maxrss is not polluted by the previous one.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

CASES = [("fast", 150, 50, False), ("deep", 5000, 900, True)]


def maxrss_mb() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return raw / (1024 * 1024) if sys.platform == "darwin" else raw / 1024  # bytes on macOS, KB on Linux


async def run_case(plugins: int, themes: int, deep: bool) -> dict[str, float]:
    import httpx
    import respx
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from plecost.database.models import Base, DbMetadata, PluginsWordlist, ThemesWordlist
    from plecost.models import ScanOptions
    from plecost.scanner import Scanner

    with tempfile.TemporaryDirectory() as tmp:
        url = f"sqlite+aiosqlite:///{Path(tmp) / 'bench.db'}"
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add_all([PluginsWordlist(slug=f"fake-plugin-{i}", active_installs=plugins - i) for i in range(plugins)])
            s.add_all([ThemesWordlist(slug=f"fake-theme-{i}", active_installs=themes - i) for i in range(themes)])
            s.add(DbMetadata(key="last_patch_date", value="2026-01-01"))
            await s.commit()
        await engine.dispose()

        baseline = maxrss_mb()
        opts = ScanOptions(url="https://bench.example", deep=deep, db_url=url,
                           modules=["fingerprint", "plugins", "themes"])
        home = '<html><meta name="generator" content="WordPress 6.4.2"/></html>'
        async with respx.mock:
            respx.get("https://bench.example/").mock(return_value=httpx.Response(200, text=home))
            respx.route(url__regex=r".*").mock(return_value=httpx.Response(404, text="nf"))
            result = await Scanner(opts).run()
            probed = sum(c.checked for c in result.coverage.values())
        return {"baseline_mb": baseline, "peak_mb": maxrss_mb(), "probed": probed}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--single", action="store_true")
    ap.add_argument("--plugins", type=int, default=150)
    ap.add_argument("--themes", type=int, default=50)
    ap.add_argument("--deep", action="store_true")
    a = ap.parse_args()
    if a.single:
        print(json.dumps(asyncio.run(run_case(a.plugins, a.themes, a.deep))))
        return
    print(f"{'mode':<6}{'plugins':>9}{'themes':>8}{'baseline MB':>13}{'peak MB':>9}{'growth MB':>11}")
    for name, p, t, deep in CASES:
        cmd = [sys.executable, __file__, "--single", "--plugins", str(p), "--themes", str(t)] + (["--deep"] if deep else [])
        r = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1])
        print(f"{name:<6}{p:>9}{t:>8}{r['baseline_mb']:>13.1f}{r['peak_mb']:>9.1f}{r['peak_mb'] - r['baseline_mb']:>11.1f}")


if __name__ == "__main__":
    main()
