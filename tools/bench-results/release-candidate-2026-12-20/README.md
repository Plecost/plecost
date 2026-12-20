# Release candidate (2026-12-20): first release as it will be built, then Plecost validated against it

Measure-only. No product code changed. plecost-db branch `feat/feed-sync-hardening` HEAD `c9fac31`, plecost `main` HEAD `decb2eb` (fast mode probes the top 250 plugins). Raw output in `raw/` (no DB files). Scratch kept: `/private/tmp/claude-501/s/208766506192/scratchpad/release-final/` (release, rel1, state, patches, `db/consumer.db`; the throwaway private key was deleted, only the public key is there).

## Step 1: the first release as a two-day bootstrap (plecost-db)

Plan after the act dry run: a single release with backfill plus `--full` fails the patch gate (about 59 MB against 47,185,920 B), so the bootstrap is two consecutive builds. Day 1 = NVD backfill (run 1, budget cut) + the normal daily sweep; day 2 = next NVD run + `sync-wpvuln --full` + `build-release --allow-bulk-add` on top of day 1 (previous release as base, day-1 sweep state promoted). The gate was not raised or bypassed. Cold: fresh NVD download, committed `state/` (empty `sync.json`), warm `wporg.json` copied from `backfill4/state` (the committed one is empty; a truly cold first run adds the wordpress.org slug lookups, not measured). Throwaway ed25519 key, nothing uploaded. Commands: `raw/build-two-day.txt`.

| Step | Wall | Peak RSS | Requests | Result |
|---|---|---|---|---|
| Day 1 sync-feed `--backfill-since 2002-01-01` (budget cut) | 52.8 s | 447 MB | NVD feeds | patch 41,795,920 B; 450,203 newer, 39,234 WordPress; mapped 33,619, unmapped 5,923; rejected deleted 18,157 |
| Day 1 sync-wpvuln (daily slice, real API) | 8.9 s | 99 MB | 1,328 (all www.wpvulnerability.net, HTTP 200) | due 3,351, swept 1,280, failed 0, rows 2,944, candidate 4.2 MB, capped |
| Day 1 build-release (+ `--extra`) | 1.2 s | 824 MB | local | merge: added 803, skipped_nvd 2,141; sign + `verify-release` OK |
| Day 2 sync-feed (done) | 40.4 s | 200 MB | NVD feeds | patch 6,054,963 B; mapped 4,751, unmapped 902; rejected deleted 1,392 |
| Day 2 `sync-wpvuln --full` (real API, once) | 1,020 s (17.0 min) | 404 MB | 36,357: 29,213 www.wpvulnerability.net + 7,144 api.wordpress.org, all HTTP 200 | due 23,452, swept 23,452, failed 0, capped False; 50,081 rows; candidate 70,941,081 B (68.6 MiB), 6,309 recovery attempts, 3,254 recovered (52%) |
| Day 2 build-release (`--extra`, `--allow-bulk-add`) | 2.0 s | 1,088 MB | local | merge: added 7,709, unchanged 668, kept 285, skipped_nvd 41,704, changed 0, deleted 0; sign + `verify-release` OK |

Reuse note: the `--full` sweep was run before the day-1 daily sweep (first attempt: single chain), against a state with nothing promoted, and its candidate was reused for day 2. Equivalent to running it on day 2 with day-1 state promoted, since `--full` ignores the rotation (the real API data was fetched at one moment, so day 2 differs from a fresh run by at most a few advisories; the day-1 rows show up as `unchanged 668`). Requests counted by `raw/counted.py.txt` (wrapper around the real CLI counting httpx responses; the tool's politeness untouched: 4 at a time, no extra concurrency). It took real API time, so it is not repeated.

Gates (workflow: patch 45 MiB = 47,185,920 B, full 140 MiB):

| Artifact | Bytes | MiB | Gate | Result |
|---|---|---|---|---|
| day 1 patch-2026-12-20 (NVD backfill + daily sweep) | 42,867,148 | 40.88 | 45 | pass (margin 4.1 MiB) |
| day 2 patch-2026-12-21 (NVD run 2 + full sweep) | 15,927,428 | 15.19 | 45 | pass |
| day 2 full.json | 58,029,774 | 55.34 | 140 | pass |
| day 1 full.json | 42,567,677 | 40.59 | 140 | pass |

Day 1 passes with only 4.1 MiB to spare: a bigger NVD month would hit the gate. Merging everything into one patch (day 1 NVD + full sweep) is what fails (derived: 41.8 MB + about 19 MB).

Final release (after day 2): rows 46,598 (core 364, plugin 43,859+, theme 2,367+); 45,825 distinct CVE ids; 16,174 slugs; wpvulnerability rows 8,227 (2,594 `WPV-*` ids without CVE); has_exploit 10 (live KEV). Versus the earlier backfill4 release (38,871 rows, 511 wpvulnerability rows): +7,727 rows, +514 slugs.

## Step 2: consumer DB and validation

DB built through the real `update_db` with `../final-validation-2-2026-12-19/raw/apply_release_real.py` (release assets served via respx at the GitHub URLs, throwaway key trusted; wordlists, KEV and EPSS from the real network): full load of the day-2 release, 46,598 upserts, `plugins_wordlist` 4,999, `themes_wordlist` 1,000, last patch 2026-12-21, 95 s, 971 MB RSS. A fresh copy of the DB per scan. The validation was run twice, on the single-chain release (46,590 rows) and on this final two-day release (46,598 rows, +8): every number below was identical on both except wall time and 1 to 6 request-count jitter.

Targets (docker context `lighter`, serial, scan wall from `/usr/bin/time -l`, requests = access-log lines of the target, `-H "X-Plecost-Test: 1"` on every scan): DVWP (`tests/dvwp/setup.sh`, WordPress 6.6.2, 14 vulnerable plugins) on :18766; clean WordPress 7.2 on :18767 with akismet 5.7.2, classic-editor 1.7.0, contact-form-7 6.2.6, wordpress-seo 29.1.

| Metric | DVWP fast | DVWP deep | Clean fast | Clean deep |
|---|---|---|---|---|
| Wall | 7.0 s | 45.1 s | 7.2 s | 55.4 s |
| Requests (access log) | 763 | 8,097 | 1,129 | 10,950 |
| Requests in `requests_by_module` | 762 | 8,092 | 1,129 | 10,944 |
| With `-H` header | 762 of 763 | 8,092 of 8,097 | 1,129 of 1,129 | 10,944 of 10,950 |
| Peak RSS | 96 MB | 104 MB | 97 MB | 108 MB |
| Plugins found (with exact version) | 14 + akismet (no version); wpdiscuz absent | 15 incl. wpdiscuz 7.0.4 | 4 (akismet no version) | 4 |
| Users | 0 | 0 | 1 (`admin`, rest_api) | 1 |
| Findings | 403 | 446 | 23 | 23 |
| PC-CVE findings | 352 (14 components) | 394 (15 components) | 0 | 0 |
| Exit | 1 | 1 | 1 (3 HIGH xmlrpc facts) | 1 |

Top modules by requests: DVWP fast webshells 278, plugins 275, backups 60, themes 52; deep plugins 5,027, webshells 1,817, themes 1,002, backups 148; clean deep plugins 5,020, webshells 3,688, themes 2,001 (full dict in each JSON `requests_by_module`). The 5 to 4 requests without the header are Apache's `OPTIONS *` dummy connection and the container healthcheck, as in the earlier run: every Plecost request carried the header.

- Clean site: 0 PC-CVE, 0 false HIGH/CRITICAL (the 3 HIGH are PC-XMLRPC-002/004/005, true configuration facts), 23 findings identical in fast and deep, WC/WPEC false findings 0. The new bulk WPVulnerability rows (akismet 3, contact-form-7 13, wordpress-seo 24 rows in the DB) produce no false positive at the latest versions.
- DVWP webshell fixtures: 5 x PC-WSH-100 in fast and deep (unchanged).
- SARIF: valid against `tests/fixtures/sarif-schema-2.1.0.json` in all 4 files (results 403 / 446 / 23 / 23 = JSON findings); CSV (fast) rows 403 and 23 match.
- Headline CVEs (the 17 of competitors-2): fast 8, deep 9 (adds CVE-2020-24186), same as competitors-2. The other 8 are not misses: the installed versions are outside the cited ranges (e.g. CVE-2023-28121 is `4.8.0` to `< 5.5.2`, installed payments 3.9.0).

## CVE scoring on DVWP (committed `truth.json`, same rule as `../cve-scoring-2026-12-19/raw/score.py`: 382 true, 6 disputed, 110 false)

Scorer: `raw/score_rc.py.txt` (reads each report's PC-CVE findings; output `raw/cve-scoring-rc.json`). A finding is TP if its (component, CVE) is true in the truth set, FN if a true pair is not reported. Findings with no CVE id (`WPV-*` entries from WPVulnerability) are not in the truth set, which only holds CVE ids, so they count as FP in the strict row and are shown separately.

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| Plecost deep, this release | 378 | 16 (all `WPV-*`, no CVE id; 0 with a CVE id) | 4 | 0.959 (1.000 excluding the 16) | 0.990 |
| Plecost fast, this release | 337 | 15 (all `WPV-*`) | 45 | 0.957 (1.000 excluding the 15) | 0.882 |
| Plecost deep, competitors-2 DB (backfill3) | 333 | 1 | 49 | 0.997 | 0.872 |
| Plecost fast, competitors-2 DB | 297 | 1 | 85 | 0.997 | 0.777 |
| WPProbe | 219 | 1 | 163 | 0.995 | 0.573 |
| Nuclei | 4 | 0 | 378 | 1.000 | 0.010 |

The 4 deep FN are the ones predicted in `../cve-scoring-2026-12-19/README.md`: give CVE-2025-47444 and yith CVE-2022-44630 (truth set inherits a WPVulnerability wrong-plugin listing), ninja-forms CVE-2026-65048 (VulnCheck range 3.10.4 to 3.14.9, installed 3.4.34.2 correctly not affected) and core CVE-2026-64638 (no version in the source). Fast loses 41 more: all of wpdiscuz (outside the top-250 list, deep only). The elementor CVE-2026-62062 false positive of the old DB is gone (the lower bound is now taken from WPVulnerability). Truth.json was not edited.

## Versus competitors-2 (`../competitors-2-2026-12-19/`)

| Target / mode | competitors-2 Plecost | This release | Change |
|---|---|---|---|
| DVWP fast | 4.8 s, 663 requests, 298 PC-CVE, 8/17 headline | 7.0 s, 763, 352, 8/17 | +100 requests (top 250 plugins instead of 150), +54 PC-CVE (WPVulnerability rows) |
| DVWP deep | 45.5 s, 8,093, 334, 9/17 | 45.1 s, 8,097, 394, 9/17 | same requests, +60 PC-CVE |
| Clean fast | 5.9 s, 1,029, 0 CVE, 23 findings | 7.2 s, 1,129, 0, 23 | +100 requests |
| Clean deep | 52.6 s, 10,946, 0 CVE, 23 findings | 55.4 s, 10,950, 0, 23 | same |

Other tools on DVWP (competitors-2): WPScan without token 0 CVEs; Nuclei `wordpress` 4 CVE templates, 2,252 requests; WPProbe stealthy 13 requests / 115 CVEs, bruteforce 21,807 requests / 222 CVEs. On the clean site every other tool reported 0 CVEs too; WPProbe added 2 invented plugin names (stealthy), WPScan enum 7 non-installed plugins behind the WAF.

## What to watch before the real first run

1. Patch gate: day 1 (NVD backfill + daily sweep) is 40.88 MiB of 45, day 2 (full sweep) 15.19 MiB. A single release with both fails (about 59 MB), hence the two-day plan. Day 1 has 4.1 MiB of margin only.
2. Sweep cost is 36k requests and 17 min (not the 70k and 1 h estimated in the README); 7,144 of them go to api.wordpress.org (recovery searches), so with a cold `wporg.json` expect additional wordpress.org lookups during `sync-feed`.
3. 2,594 rows carry `WPV-*` ids (no CVE): they are what drives the strict precision of 0.96; they are advisories without a CVE, not wrong ranges as far as the truth set can tell, since it has no entry for them.
4. DVWP users 0 and akismet without version are the same as before (mu-plugin fixture; akismet readme 403).

## Teardown

`compose down -v` for `plecost-rc-vuln` and `plecost-rc-clean` (containers, networks, volumes: 0 left, checked), `wordpress:latest` removed (the only image I pulled; `wordpress:6.6`, `wordpress:cli`, `mysql:8.0` already existed and stay), local http servers on 18991/18992 stopped (own PIDs, 0 left), throwaway private key deleted, per-scan DB copies deleted. Both validation rounds were torn down the same way. Not touched: the other session's `act-Update-CVE-Patches-*` container.
