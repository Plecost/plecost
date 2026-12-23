# tools

Helper scripts that are not part of the shipped package.

- `bench_rss.py` - peak RSS of a full scan against a respx-mocked WordPress with N fake plugin/theme slugs (fast vs deep sizes). Also used by `tests/integration/test_memory_regression.py`.
- `bench-results/rss-real-wordpress-2026-12-19.md` - peak RSS of fast/deep/library scans against a real local DVWP WordPress (about 80 MB, 61 MB of it import baseline).

- `passive_plugins.py` - which passive sources reveal plugins on an authorized target, against fast and deep scans. Result: `bench-results/passive-plugins-2026-12-23.md`.

## research

- `research/wordpress-compromises-2025-2026.md` - raw notes (with URLs and verification marks) on WordPress compromise campaigns, mass-exploited plugin vulns and supply-chain incidents, mid-2025 to Dec 2026, with proposed external detections for Plecost.
- `research/cve-sources-2026-12-19.md` - raw notes (URLs, verification marks) on how to keep the WP vulnerability DB current: current plecost-db NVD/CPE method and why it yields 0 upserts, NVD enrichment backlog, CVE List V5, Wordfence v3 feed licence, Patchstack/WPScan, KEV/EPSS, GitHub 60-day schedule disabling.
