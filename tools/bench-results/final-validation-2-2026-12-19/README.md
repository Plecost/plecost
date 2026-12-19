# Plecost final validation 2 (2026-12-19, plecost HEAD 9d9c5c2, plecost-db feat/feed-sync-hardening 93cfef7)

Same targets and method as `../final-validation-2026-12-19/` (DVWP WordPress 6.6.2 on :18766 from `tests/dvwp/` compose + setup.sh, clean WordPress 7.2 on :18767 with akismet, classic-editor, contact-form-7, wordpress-seo; docker context `lighter`; requests = access-log lines; wall/RSS from `/usr/bin/time -l`). The two targets ran one after the other, nothing in parallel (wall times are not inflated this time). No product code changed. Raw: `raw/` (`run.sh` is the runner, `apply_release_real.py` builds the consumer DB).

## Step 1: backfill from 2002 (plecost-db, scratch `backfill3/`, throwaway key, nothing uploaded)

`sync-feed --backfill-since 2002-01-01` x2, `sync-wpvuln` x1, 2 chained `build-release` (previous base = local http server: empty for #1, release 1 for #2; second with `--extra` and `--allow-bulk-add`), `sign-index` + `verify-release` OK with the throwaway key (deleted).

| Step | Wall | Peak RSS | Result |
|---|---|---|---|
| sync-feed run 1 (budget cut) | 54.0 s | 447 MB | patch 41,782,712 B; 450,203 newer, 39,234 WordPress; mapped 33,609, unmapped 5,933; rejected deleted 18,157 |
| sync-feed run 2 (done) | 42.1 s | 193 MB | patch 6,054,941 B; mapped 4,751, unmapped 902; rejected deleted 1,392 |
| sync-wpvuln (recovery included) | 19.2 s | 89 MB | due 3,351, swept 1,280, failed 0, rows 2,944, candidate 4.2 MB, capped |
| build-release 1 / 2 | 2.7 s / 2.6 s | 649 MB / 746 MB | merge: added 511, skipped_nvd 2,433, changed 0, deleted 0 |

Unmapped by reason, run 1: premium-unresolved 5,452, bad-version 27, no-version 21, not-wp-component 433 (derived: 5,933 - 5,500). Run 2: premium-unresolved 872, not-wp-component 30. Recovery (`sync-wpvuln`): 100 CVEs tried, 1 recovered (CVE-2013-2011 -> wp-super-cache; it is the oldest-attempt-first slice, so mostly pre-2010 CVEs; the 72/100 pilot was a hand-picked sample, not this slice).

Release: full.json 48,157,664 B (45.9 MiB, gate 140), patch-2026-12-20 41,782,712 B (39.8 MiB, gate 45), patch-2026-12-21 6,698,425 B (6.4 MiB, gate 45). Rows 38,871 (plugin 36,597, theme 1,918, core 356), slugs 15,660, wpvulnerability rows 511.

Diff vs backfill2002b `full.json` (38,815 rows, 15,649 slugs): +84 keys, -28 keys, 2 changed ranges.

| Check | backfill2002b | backfill3 |
|---|---|---|
| CVE-2023-39999 core range | `4.1` to `<= 38` (bogus) | `4.1` to `< 6.3.2` (fixed) |
| CVE-2021-25099 | absent | present, slug `give`, `< 2.17.3` |
| rows with hyphen-digit versions | 2 | 0 |
| bogus `wordpress` plugin-slug rows (CVE-2024-31111, CVE-2024-32111) | present | gone |

## Step 2: consumer DB through the real `update_db`

`raw/apply_release_real.py` serves only the five release assets at the GitHub URLs through respx (throwaway key trusted by overriding `signing.TRUSTED_INDEX_KEYS`, as the e2e tests do); everything else passes through to the real network (api.wordpress.org, CISA KEV, EPSS). Result: full load, 38,871 upserts, rows 38,872 in `normalized_vulns`, 38,531 CVE ids, 15,661 slugs, `plugins_wordlist` 4,998 and `themes_wordlist` 997 from the real wordpress.org sync, 8 `has_exploit`, EPSS date 2026-12-19. No hand-inserted rows. (The first validation's blocking issue, empty wordlists, is gone.)

## Results, before / after

Before = `../final-validation-2026-12-19/` (new2 + wordlists copied by hand from the old DB). After = this run.

| Metric | Before | After |
|---|---|---|
| DVWP fast: wall / requests / RSS | 8.8 s / 650 / 89 MB | 10.2 s / 923 / 96 MB |
| DVWP deep | 75.3 s / 7,738 / 93 MB | 128 s / 18,045 / 99 MB |
| Clean fast | 11.7 s / 1,219 / 99 MB | 6.3 s / 1,316 / 93 MB |
| Clean deep | 160.8 s / 15,300 / 105 MB | 62.7 s / 20,925 / 102 MB |
| Plugins DVWP fast / deep (of 14) | 12 / 13 | 13 / 14 (yith-woocommerce-wishlist now in fast; wpdiscuz 7.0.4 deep only); all versions exact |
| Users DVWP / clean | 0 / 1 | 0 / 1 (`admin`, rest_api) |
| PC-CVE DVWP fast / deep | 281 / 317 | 298 / 334 (15 components incl. core 6; wpdiscuz 36) |
| Headline CVEs DVWP deep | 6 of 8 present | 27615, 35489, 24186, 11738, 24891, 29455, 25099 present; 28121 absent (see below) |
| PC-CVE on clean | 1 FP (CVE-2023-39999) | 0 |
| Findings on clean | 41 | 23 (fast = deep) |
| HIGH/CRITICAL on clean | 12 (9 false WC/WPEC) | 3, all real xmlrpc facts (PC-XMLRPC-002/004/005) |
| WC/WPEC findings on clean | 19 false | 0 |
| Webshell fixtures DVWP | 5 x PC-WSH-100 | 5 x PC-WSH-100 (same) |
| SARIF 2.1.0 schema + CSV | valid, rows match | valid in 4 files (clean 23 results, DVWP 349 fast / 386 deep), CSV rows match |
| Exit `--fail-on high` | 1 / 1 | 1 / 1 (clean exits 1 because of the 3 xmlrpc HIGH) |

CVE-2023-28121: DB row is woocommerce-payments `4.8.0` to `< 5.5.2`; installed 3.9.0 is outside it, so the absence is correct. The "affects < 4.8.2" comment in `tests/dvwp/setup.sh` is wrong, not the scanner.

## Clean site scoring

All 23 findings are true facts of a default install: LOW PC-WP-001, MEDIUM PC-XMLRPC-001, LOW PC-XMLRPC-003/007, HIGH PC-XMLRPC-002/004/005 (true configuration facts, severity debatable on a default install), PC-HDR-001..008, INFO PC-REST-001, MEDIUM PC-USR-001 (admin via REST), LOW PC-MCFG-009/010, INFO PC-THM-001 x4. HIGH/CRITICAL: 3, all true, none false. PC-CVE: 0, none false (CVE-2023-39999 and CVE-2022-2654 both gone).

## Planted backup / media checks (clean, fast, `raw/clean-plecost-fast-fixtures.json`)

wp-config.bak (DB_PASSWORD), wordpress.sql, one media attachment: CRITICAL PC-BKP-001, HIGH PC-BKP-002, INFO PC-MED-001 (media via REST), plus PC-USR-001 / PC-REST-001. All found, no false positive from the soft-404 site.

## Rate limit and -H header (clean, fast, `-H "X-Plecost-Test: 1" --rate-limit 5`)

265 s. Pacing from the combined access log (1 s resolution, first seconds of the run clipped by my cut-off, 1,179 lines): 5 req/s in 215 one-second buckets, 6 in 8, 4 in 14 (`raw/clean-plecost-fast-ratelimit.accesslog-times.txt`). Header reach NOT measured: the Apache `LogFormat` with `%{X-Plecost-Test}i` did not take effect (a vhost-level `CustomLog` overrides the global one), so the run logged no header. Not re-run for lack of turns. Code check only: since commit cb86961 `_shape(..., anonymous=True)` in `plecost/engine/http_client.py:217` drops session credentials only, which should fix the first validation's gap (guess until measured).

## Remaining false positives and misses

False positives: none found on the clean site (0 PC-CVE, 0 false HIGH/CRITICAL). Not scored one by one: the 334 PC-CVE on DVWP (each installed version is inside its cited range by construction; ranges were spot-checked only for the six headline CVEs plus CVE-2023-28121).
Misses and regressions:
1. Request volume rose a lot in deep: DVWP 7.7k -> 18.0k, clean 15.3k -> 20.9k (fast +40% DVWP, +8% clean). Access log of the clean site: every absent plugin slug gets 3 probes (`readme.txt`, `Readme.txt`, `README.txt`, all 301) and themes 2. Guess: on a soft-404 site (plain permalinks, 301 -> path/) the directory-first probe cannot tell present from absent, so the case variants always run; the early wins of cb86961/a09f40f do not show here.
2. DVWP users 0 (Nuclei finds `admin`). Guess: the mu-plugin fixture prints text before every response, corrupting `?rest_route=` JSON and the `?author=N` redirect (same as the first validation).
3. wpdiscuz 7.0.4 only in deep (outside the top-150 popular list; inactive plugin, no REST namespace or HTML reference).
4. akismet on clean has no version (also unknown before). Guess: its readme/header is not probed on this path.
5. Header reach through anonymous probes: unmeasured (see above).
6. PC-WSH-150 for `mu-plugins/cache.php` fixture still not reported (same as before; the fixture prints text rather than 0 bytes, so not the China Chopper signature).
7. Recovery of premium-unresolved CVEs recovered 1 of 100 in this slice; 5,452 + 872 stay unmapped (premium-unresolved), as expected from oldest-first ordering.

## Teardown

`compose down -v` for `plecost-fv2-vuln` and `plecost-fv2-clean` (containers, networks, volumes gone, checked), `wordpress:latest` removed (the only image I pulled; `wordpress:6.6`, `wordpress:cli`, `mysql:8.0` already existed and were left), throwaway signing key and temporary DB copies deleted, no background process left, local http servers stopped. Scratch kept: `/private/tmp/claude-501/s/208766506192/scratchpad/backfill3/` (release, state, patches, logs) and `/private/tmp/claude-501/s/208766506192/scratchpad/fv2/new.db`.

## After request fix (2026-12-19, plugins.py: catch-all directory mode)

Same Apache/WordPress images as above (DVWP `tests/dvwp/` compose + setup.sh on WP 6.6, clean WP 7.2 with akismet, classic-editor, contact-form-7, wordpress-seo), rebuilt for this run (docker context `lighter`, all torn down afterwards). Runner `raw/request-fix-run.sh`, per-run numbers `raw/request-fix-{before,after}/summary.txt`. "before" = HEAD 1567c78 run from a git worktree in the same containers (reproduces the validator: 924 vs 923 on DVWP fast); "after" = the fix. Requests = Apache access-log lines.

### Root cause (curl on both containers)

| Request | DVWP (6.6, plain permalinks + mu-plugin) | Clean (7.2) |
|---|---|---|
| `/wp-content/plugins/<random>/` | 200, homepage (47,709 B), identical for every random slug | 200, homepage (86,286 B), identical |
| `/wp-content/plugins/<random>/readme.txt` | 200, body `DVWP mu-plugins fixture...` (soft 200) | 301 to `<path>/readme.txt/` (then 200 homepage) |
| present dir without index (akismet, contact-form-7, yith) | 403, 277 B | 403, 317 B |
| present dir with index.php (wpdiscuz, wordfence / wordpress-seo) | 200, 0 B | 200, 0 B |
| yith `readme.txt` / `README.txt` | 200, 23 B soft text / 200, 23,184 B real | not installed |

Neither target 404s a random plugin directory: the rewrite to index.php answers every absent directory with the homepage. `plugins.py` required `status == 404` for the random directory (`dir_mode = ... == 404`), so directory mode was never entered and every absent slug fell to readme probes: three case variants (DVWP: three soft 200s; clean: three 301s, because `_same_site_redirect` treats the trailing-slash redirect as a miss and `continue`d to the next variant). The vault table already listed this case ("Apache, permalinks simples: 200 portada") but the code treated it as "not usable".

### Fix

1. Directory mode also in catch-all servers: two random directories must answer the same (status, body); a slug directory is present when it is 403 or a 200 whose body differs from that baseline. Unstable bodies (nonce) or a control slug from the HTML that is not distinguishable fall back to readme probes as before. In this mode a missing `readme.txt` is the 200 homepage, so readme answers are content-validated (yith `readme.txt` soft 200 is rejected, `README.txt` accepted).
2. Fallback mode: when the random-slug `readme.txt` is answered with a miss-shaped redirect (trailing slash/homepage), a wordlist slug whose `readme.txt` is redirected the same way does not try `README.txt`/`Readme.txt` (they redirect identically; data above). Trade-off: in that fallback, a plugin that ships only `README.txt` is not found; with fix 1 the fallback is reached only when directories are unusable. Slugs already known to exist (directory hit, HTML) still try all variants.

### Results

| Metric | Validator (HEAD) | Before (HEAD, this env) | After fix |
|---|---|---|---|
| DVWP fast, requests | 923 | 924 | 661 |
| DVWP deep, requests | 18,045 | 18,053 | 8,093 |
| Clean fast, requests | 1,316 | 1,318 | 1,028 |
| Clean deep, requests | 20,925 | 20,921 | 10,939 |
| Wall (DVWP fast / deep, clean fast / deep) | 10.2 / 128 / 6.3 / 62.7 s | 14 / 174 / 8 / 90 s | 6 / 54 / 7 / 76 s |
| Plugins DVWP fast / deep (with version) | 13 / 14 | 13 / 14 | 13 / 14 with exact versions (yith 2.2.9 in fast and deep, wpdiscuz 7.0.4 deep only) |
| Plugins clean | 4 | 4 (3 versioned) | 4 (3 versioned; akismet has no readme: 403) |

Plugin sets before and after are identical except one gain: `akismet` (bundled, directory 403) is now reported on DVWP without version (it was missed before because its `readme.txt` is 403 and the fallback validates content). Versions of all other plugins are identical in the four runs. The rest of the deep volume is the other modules (themes still probe per slug with the old logic: outside `plugins.py`, not touched).

### `-H "X-Plecost-Test: 1"` reach (Apache `LogFormat` fixed)

The earlier attempt did not log the header because the vhost `CustomLog` uses the `combined` nickname defined in `apache2.conf`; the working fix is to redefine that same nickname in `conf-enabled/xpt.conf` (`raw/request-fix-xpt.conf`; copied in with `docker cp` + `apache2ctl graceful`, since lighter bind mounts of single files become empty directories). Every scan ran with `-H "X-Plecost-Test: 1"`:

| Run | Requests | With header |
|---|---|---|
| DVWP fast | 661 | 661 |
| DVWP deep | 8,093 | 8,087 |
| Clean fast | 1,028 | 1,028 |
| Clean deep | 10,939 | 10,936 |

The 6 and 3 lines without the header are not plecost: Apache's own `OPTIONS * (internal dummy connection)` lines and one `GET /` from the container healthcheck (`Go-http-client`); every request from plecost (including the anonymous probes since cb86961) carried the header.

### Tests and gates

`tests/integration/test_plugins_catch_all_dirs.py` (real `Scanner.run()` + respx with the answers above): DVWP-shaped and clean-shaped servers cost exactly one request per absent slug and yield yith 2.2.9 / wpdiscuz 7.0.4 / wordpress-seo 29.1; an unstable catch-all falls back with no case variants. Two of the three fail on HEAD (50 extra readme variants; akismet missing). Suite (unit, integration, contract, property): 1075 passed, 20 skipped; ruff clean; `mypy --strict plecost/` clean. `make typecheck` fails on HEAD and after on 3 errors in `tools/bench-results/final-validation-2-2026-12-19/raw/apply_release_real.py` (the validator's script; not part of this change).
