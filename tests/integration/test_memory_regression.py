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
    # observed ~5.6 MB growth on 2000 slugs (bench_rss.py, 2026-12); bound is ~2.5x that
    assert r["peak_mb"] - r["baseline_mb"] < 15
