import json
import subprocess
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parents[2] / "tools" / "bench_rss.py"


def test_2000_slug_deep_scan_rss_growth_bounded():
    out = subprocess.run(
        [sys.executable, str(BENCH), "--single", "--plugins", "2000", "--themes", "0", "--deep"],
        capture_output=True, text=True, check=True, timeout=120,
    ).stdout.strip().splitlines()[-1]
    r = json.loads(out)
    assert r["probed"] == 2000
    # observed ~5.6 MB growth on 2000 slugs with one request each; a miss now costs 3 requests
    # (readme.txt, README.txt, Readme.txt) and ~15 MB is linear in requests (500/2000/4000 slugs: 7/15/26 MB)
    assert r["peak_mb"] - r["baseline_mb"] < 30
