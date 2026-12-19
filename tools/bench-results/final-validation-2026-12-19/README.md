# Plecost final validation (2026-12-19, HEAD 1232be0)

Same two targets and method as `../competitors-2026-12-19/` (DVWP WordPress 6.6.2 on :18766, clean WordPress 7.2 + akismet 5.7.2, classic-editor 1.7.0, contact-form-7 6.2.6, wordpress-seo 29.1 on :18767; docker context `lighter`, scratch `DOCKER_CONFIG`/`DOCKER_HOST`; requests = access-log lines; RSS/wall from `/usr/bin/time -l`). No product code changed. Raw outputs: `raw/` (CVE DB with wordlists, see below), `raw-db-as-given/` (the DB exactly as handed over). `raw/run.sh` is the runner. Per mode: `.json`, `.sarif`, `.csv` (one scan each), exit code is `--fail-on high` (default).

## Blocking finding about the CVE DB

`e2e-new2.db` as given has `plugins_wordlist` = 0 rows and `themes_wordlist` = 0 rows (`normalized_vulns` = 38,816). Plecost reports `cve_status: empty ("CVE database has no plugin data")` and detects only 4 of 14 plugins on DVWP (2 on clean) in fast AND deep (`raw-db-as-given/`; 442 / 2,070 requests, deep never walks a wordlist; woocommerce is even reported as 4.0.0 instead of 5.0.0). The old `e2e.db` has 4,755 plugins + 900 themes. For the comparable run I copied `e2e-new2.db` to scratch and inserted the wordlist rows from `e2e.db` (`insert or ignore`, nothing else changed): all numbers below are from that merged copy (`raw/`). A real consumer needs an `update-db` that ships the wordlists; if the published patch DB is built like new2, fast/deep detection is crippled (plugins 14 -> 4).

## Results, before/after

Before = earlier benchmark (HEAD 416c28a, `e2e.db`). After = HEAD 1232be0, new2 + wordlists. Wall times are inflated: vuln and clean scan chains ran in parallel on the same host.

| Metric | Before | After |
|---|---|---|
| DVWP fast: wall / req / RSS | 3.9 s / 583 / n.m. | 8.8 s / 650 / 89 MB |
| DVWP deep: wall / req / RSS | 36.6 s / 7,579 / n.m. | 75.3 s / 7,738 / 93 MB |
| Clean fast: wall / req / RSS | 13.7 s / 1,157 / n.m. | 11.7 s / 1,219 / 99 MB |
| Clean deep: wall / req / RSS | 141.8 s / 15,143 / n.m. | 160.8 s / 15,300 / 105 MB |
| Users DVWP / clean | 0 / 0 | 0 / 1 (`admin`, rest_api via `?rest_route=`) |
| Plugins DVWP fast / deep (of 14) | 12 / 13 | 12 / 13 (same set, 12/12 and 13/13 versions exact; theme twentytwenty 1.6) |
| Plugins clean | 3 + classic-editor, versions ok | 4, versions ok except akismet (no version, was also unknown in WPProbe) |
| PC-CVE findings DVWP fast / deep | 105 / 114 | 281 / 317 (13 components incl. core 7) |
| Headline CVEs on DVWP deep | 27615, 35489, 24186, 11738, 24891, 29455 all absent; 28121 and 25099 present | all six present, each TP (installed version inside the cited range); 28121 and 25099 absent |
| PC-CVE on clean | 1 FP (CVE-2022-2654 mapped to classic-editor) | 1 FP (CVE-2023-39999 "WordPress Core 4.1 - 38", range `4.1-38` vs installed 7.2) |
| `plugins[].vulns` on clean | 97 entries (cf7 48, seo 48) | akismet 3, others 0 (not applicable-range entries gone) |
| HIGH/CRITICAL on clean | 12 (PC-WC-004/5/6/7/9, PC-WPEC-003/6/7/8, PC-XMLRPC-002/4/5) | 12, identical set |
| Webshell fixtures DVWP | 5 x PC-WSH-100 | 5 x PC-WSH-100 (same: image.php, c99, wso, shell, 1.php); mu-plugins/cache.php (fixture) not reported as PC-WSH-150 |
| SARIF 2.1.0 schema (`tests/fixtures/sarif-schema-2.1.0.json`, jsonschema) | n/a | valid in all 4 files (clean 41 results, DVWP 325 fast / 361 deep, 1 run each); CSV rows match finding counts |
| Exit `--fail-on high` | n/a | 1 on both targets (clean site has HIGH/CRITICAL findings, see FPs) |

## Findings on the clean site (41, list with judgement)

LOW PC-WP-001 generator meta (true fact). MEDIUM PC-XMLRPC-001, LOW PC-XMLRPC-003/007 (true: xmlrpc enabled). HIGH PC-XMLRPC-002/004/005 (true configuration facts, severity debatable on a default install). MEDIUM PC-HDR-001/002/004, LOW PC-HDR-003/005/006/007/008 (true). INFO PC-REST-001 (true), MEDIUM PC-USR-001 (true, REST user listing: admin). LOW PC-MCFG-009 readme.html, PC-MCFG-010 license.txt (true). INFO PC-THM-001 ipsum 1.0, PC-MGC-000 (true).
False positives (WooCommerce and WP eCommerce are NOT installed): INFO PC-WC-000/001/010/011, PC-WPEC-000/001/004; LOW PC-WC-002; HIGH PC-WC-006/007/009, PC-WPEC-003/006/008; CRITICAL PC-WC-004/005, PC-WPEC-007; MEDIUM PC-WPEC-009/010. Root cause: the clean site answers every unknown path with `301 -> path/` then `200` and the 86 KB home page (plain permalinks, Yoast); the WC and WPEC modules follow that redirect and accept status 200 without content validation (e.g. `/wp-json/wc/v3/orders` -> 301 -> 200 home page). The same 19 findings existed in the earlier benchmark JSON (`../competitors-2026-12-19/raw/clean-plecost-fast.json`) but the earlier README did not list them. Plus the one MEDIUM PC-CVE-CVE-2023-39999 FP (DB range `4.1-38`).
Target "zero PC-CVE and zero false HIGH/CRITICAL" is NOT met: 1 PC-CVE FP and 9 false HIGH/CRITICAL (6 HIGH + 3 CRITICAL, all WC/WPEC); the other 3 of the 12 HIGH/CRITICAL are real xmlrpc facts.

## Rate limit and custom header (clean, fast, `-H "X-Plecost-Test: 1" --rate-limit 5`)

245.9 s, 1,219 requests (Apache `LogFormat` with `%{X-Plecost-Test}i` added to my own container; `raw/clean-plecost-fast-ratelimit.accesslog-hdr.txt`). Pacing: mean 4.96 req/s, 5 req/s in 215 of 246 one-second buckets, max 6 in 12 buckets (log timestamps have 1 s resolution). Header: only 612 of 1,221 logged requests carry it; 609 do not. The missing ones are the anonymous probes (`http.get(..., anonymous=True)` in `plecost/modules/webshells/detectors/known_paths.py:62`, `uploads_php.py:45`, ~556 `/wp-content/uploads/...` plus mu-plugins/upgrade/languages and the `plecost-probe-nonexistent.php` baseline): `_shape(..., anonymous)` in `plecost/engine/http_client.py:229` drops ALL user headers for them, not just credentials. Likely design (avoid sending Authorization/cookies to probes), but a tagging header like `X-Plecost-Test` disappears from half the traffic, so a WAF/log allowlist keyed on it would miss them.

## New findings (backups / media / REST)

Zero on both stock targets (nothing planted; coverage counters for these modules read `checked: 0` in every run, including the runs that did find things, so the coverage figure does not count them). After planting fixtures on the clean site (`wp-config.bak` with DB_PASSWORD, `wordpress.sql`, one media attachment; `raw/clean-plecost-fast-fixtures.json`): CRITICAL PC-BKP-001 (wp-config.bak), HIGH PC-BKP-002 (wordpress.sql, via a 206 range response), INFO PC-MED-001 (media listing through `?rest_route=`), PC-USR-001 / PC-REST-001. All detected, no false positives from backups/media on the soft-404 site.

## yith-woocommerce-wishlist 2.2.9 on DVWP: installed, not detected

Installed (`wp plugin list`: inactive; directory present). Root cause: the plugin ships `README.txt` (uppercase) and its main file `init.php` (not `yith-woocommerce-wishlist.php`). `plugins.py:182` probes only `/wp-content/plugins/<slug>/readme.txt` (lowercase) and validates content with `_README_VALID_RE`; Apache on Linux is case-sensitive, so `readme.txt` returns the DVWP soft-404 (200, 23 bytes, the mu-plugin fixture output) and fails validation. `curl .../yith-woocommerce-wishlist/README.txt` -> 200, 23,184 bytes, `Stable tag: 2.2.9`. There is no main-file header probe, no REST namespace (inactive plugin) and no HTML reference (inactive), so nothing else can find it. Same cause for any plugin with `README.txt`/`Readme.txt`. (`setup.sh` says "Plecost detects them via file headers"; the code does not.) wpdiscuz is found only in `--deep` (it ships a lowercase readme but is outside the top-150 wordlist), as before.

## Remaining losses vs competitors

1. yith-woocommerce-wishlist missed (WPProbe bruteforce finds it); wpdiscuz only in deep.
2. DVWP users 0 (Nuclei finds `admin`): there the mu-plugin fixture prints text before every response, so `?rest_route=` JSON and the `?author=N` redirect (returns 200 instead of 302) are both corrupted. On the clean site users now work.
3. 19 false WC/WPEC findings (3 CRITICAL, 6 HIGH) on a clean soft-404 site; competitors report 0 vulns there.
4. New false PC-CVE on clean (core CVE-2023-39999 with range `4.1-38`).
5. Request volume unchanged: deep 7.7k (DVWP) and 15.3k (clean) requests against 13-34 for WPProbe stealthy and WPScan default; fast 650 / 1,219.
6. CVE DB new2 without wordlists makes fast/deep detect 4 of 14 plugins (see top); WPScan-like enumeration depth depends on shipping them.

## Teardown

`compose down -v` for `plecost-fv-vuln` and `plecost-fv-clean` (containers, networks, volumes gone), image `wordpress:latest` removed (the only one I pulled; `wordpress:6.6`, `wordpress:cli`, `mysql:8.0` were already present and left alone). Checked: no container, volume, network or image of mine remains; no background process left. Scratch DB copies deleted.
