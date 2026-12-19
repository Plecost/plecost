# tools

Helper scripts that are not part of the shipped package.

- `bench_rss.py` - peak RSS of a full scan against a respx-mocked WordPress with N fake plugin/theme slugs (fast vs deep sizes). Also used by `tests/integration/test_memory_regression.py`.
- `bench-results/rss-real-wordpress-2026-12-19.md` - peak RSS of fast/deep/library scans against a real local DVWP WordPress (about 80 MB, 61 MB of it import baseline).
