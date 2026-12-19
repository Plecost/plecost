# WP-G0 baseline (2026-12-19)

Reference for "no regressions" in later WPs. Scan target: DVWP (WordPress 6.6) with the CURRENT seeds, no new seeds (WP-F adds them later).

## Fixed inputs

- CVE DB: copy of `~/.plecost/db/plecost.db` at `/private/tmp/claude-501/s/208766506192/scratchpad/e2e/e2e.db` (kept for later WPs; `~/.plecost` untouched).
  sha256: `52d98c11ca54e37a2312ea827421c3db0a3b25e27f60e24fd1a86a0ed51b9a5c` (re-checked unchanged after all four scans).
- Seed set: git tree hash of `tests/dvwp/` at `79e3e44` = `98d000c9f7ac9b34c440488b280160ad3225bf25` (`git rev-parse 79e3e44:tests/dvwp`); the working tree had no changes under `tests/dvwp/`.
- Versions: `v4.8.0` = `5dc64ad`; `79e3e44` = 4.9 work before the current WPs. Each in a scratch git worktree with its own `uv venv` + `uv pip install -e`.
- DVWP: compose copy WITHOUT `container_name` (amendment 5), project `plecost-g0`, host port 18765, lighter context. The `wpcli` service was dropped from the copy and `tests/dvwp/setup.sh` (URL changed to port 18765) was piped over stdin to a `wordpress:cli` container on the project network. Images were already present locally.

## Commands

```
DB=sqlite+aiosqlite:///<scratch>/e2e/e2e.db      # four slashes in total: absolute path
/usr/bin/time -l <venv>/bin/plecost scan http://localhost:18765 --force [--deep] --db-url $DB --output <name>.json
```

Exit code is 1 on every run (findings present). Files per run: `<ver>-<mode>.json` (report), `.stdout.txt`, `.time.txt` (raw `time -l`).

## Timings and RSS (n=1 each)

| Run | Wall | Peak RSS | Findings | Plugins | cve_status |
|---|---|---|---|---|---|
| v4.8.0 fast | 4.07 s | 99.0 MB | 149 | 12 | n/a (field absent in 4.8.0) |
| v4.8.0 deep | 35.57 s | 105.4 MB | 158 | 13 | n/a |
| 79e3e44 fast | 4.20 s | 104.6 MB | 149 | 12 | ok |
| 79e3e44 deep | 34.94 s | 109.7 MB | 158 | 13 | ok |

Note: peak RSS here (99-110 MB) is higher than the 81-84 MB in `rss-real-wordpress-2026-12-19.md`. Cause not investigated (different venvs and resolved dependency versions are possible). The plan's RSS gate (<= 90 MB) was set from the earlier number: gate against these baseline values instead, or re-measure both in the same venv.

## Findings by id

| Finding id | v4.8.0-fast | v4.8.0-deep | 79e3e44-fast | 79e3e44-deep |
|---|---|---|---|---|
| PC-CVE-CVE-2021-24312 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-24315 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-24329 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-24524 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-24737 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2021-24806 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2021-24889 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-25056 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-25066 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-25099 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-25100 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-34647 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-34648 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2021-36827 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-0252 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-0706 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-0707 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-0775 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2099 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2117 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2215 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2260 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2387 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-23984 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2022-2439 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2551 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2552 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-28700 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-2903 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-31475 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-33900 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-3600 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2022-4448 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-0224 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-0380 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-1835 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-2229 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-2296 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-23489 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-3124 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-35909 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-3869 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2023-3998 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2023-4109 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-4246 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-4247 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-4248 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-5530 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-6114 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2023-6449 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-0659 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-0685 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-10097 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-11052 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-11921 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-12238 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-12875 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-12877 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-1310 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-13470 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-13517 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-1364 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-1424 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-1521 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-1957 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2108 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2113 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2121 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2242 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2302 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-2477 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2024-2781 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-3714 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-3866 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-4704 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-5932 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-5939 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-5940 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-5941 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-5977 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-6551 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-6691 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-6692 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-6704 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2024-8353 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-9130 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-9488 | 0 | 1 | 0 | 1 |
| PC-CVE-CVE-2024-9634 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2024-9944 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-0912 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-10498 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-10499 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-11227 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-11228 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-11924 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-13206 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-14072 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2025 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2252 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2331 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2524 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2560 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-2561 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-3076 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-3247 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-4571 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-4670 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-5062 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-5398 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-7205 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-7221 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-8620 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2025-9083 | 1 | 1 | 1 | 1 |
| PC-CVE-CVE-2026-22210 | 0 | 1 | 0 | 1 |
| PC-HDR-001 | 1 | 1 | 1 | 1 |
| PC-HDR-002 | 1 | 1 | 1 | 1 |
| PC-HDR-003 | 1 | 1 | 1 | 1 |
| PC-HDR-004 | 1 | 1 | 1 | 1 |
| PC-HDR-005 | 1 | 1 | 1 | 1 |
| PC-HDR-006 | 1 | 1 | 1 | 1 |
| PC-HDR-007 | 1 | 1 | 1 | 1 |
| PC-HDR-008 | 1 | 1 | 1 | 1 |
| PC-MCFG-009 | 1 | 1 | 1 | 1 |
| PC-MCFG-010 | 1 | 1 | 1 | 1 |
| PC-MGC-000 | 1 | 1 | 1 | 1 |
| PC-REST-001 | 1 | 1 | 1 | 1 |
| PC-THM-001 | 1 | 1 | 1 | 1 |
| PC-WC-000 | 1 | 1 | 1 | 1 |
| PC-WC-001 | 1 | 1 | 1 | 1 |
| PC-WC-002 | 1 | 1 | 1 | 1 |
| PC-WC-004 | 1 | 1 | 1 | 1 |
| PC-WC-005 | 1 | 1 | 1 | 1 |
| PC-WC-006 | 1 | 1 | 1 | 1 |
| PC-WC-007 | 1 | 1 | 1 | 1 |
| PC-WC-010 | 1 | 1 | 1 | 1 |
| PC-WC-011 | 1 | 1 | 1 | 1 |
| PC-WP-001 | 1 | 1 | 1 | 1 |
| PC-WPEC-000 | 1 | 1 | 1 | 1 |
| PC-WPEC-001 | 1 | 1 | 1 | 1 |
| PC-WPEC-003 | 1 | 1 | 1 | 1 |
| PC-WPEC-004 | 1 | 1 | 1 | 1 |
| PC-WPEC-006 | 1 | 1 | 1 | 1 |
| PC-WPEC-007 | 1 | 1 | 1 | 1 |
| PC-WPEC-008 | 1 | 1 | 1 | 1 |
| PC-WPEC-009 | 1 | 1 | 1 | 1 |
| PC-WPEC-010 | 1 | 1 | 1 | 1 |
| PC-WPH-001 | 1 | 1 | 1 | 1 |
| PC-WSH-100 | 5 | 5 | 5 | 5 |
| PC-XMLRPC-001 | 1 | 1 | 1 | 1 |
| PC-XMLRPC-002 | 1 | 1 | 1 | 1 |
| PC-XMLRPC-003 | 1 | 1 | 1 | 1 |
| PC-XMLRPC-004 | 1 | 1 | 1 | 1 |
| PC-XMLRPC-005 | 1 | 1 | 1 | 1 |
| PC-XMLRPC-007 | 1 | 1 | 1 | 1 |
| TOTAL | 149 | 158 | 149 | 158 |


## Comparison notes

- The set of finding ids is identical between v4.8.0 and 79e3e44 in both fast and deep; counts per id identical.
- Fast vs deep: deep adds 9 findings, none removed (same in both versions).
- 79e3e44 adds the `component`, `component_type`, `cve_status`, `cve_db_date`, `cve_error` and `errors` fields to the JSON; compare by (id, component) only within 79e3e44 runs, and by id across versions.
- Mistake worth knowing: a first attempt used `sqlite+aiosqlite://` + absolute path (three slashes = relative path), the DB was "not found" and CVE findings were missing (44 findings). Those outputs were discarded; the numbers above are from the corrected re-run.
