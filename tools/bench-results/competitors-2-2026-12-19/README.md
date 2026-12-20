# Plecost vs other WordPress scanners, round 2 (2026-12-19): DVWP, clean WordPress, clean WordPress behind a WAF + cache

Measure-only run, no product code changed. Raw output of every run is in `raw/` (`<target>-<tool>-<mode>.*`: report, `.stdout.txt`, `.time.txt` = `/usr/bin/time -l` plus a last line `exit_code=.. requests=.. http403=.. backend_requests=..`). Targets: `vuln` = DVWP, `clean` = clean WordPress, `waf` = clean WordPress behind the WAF. Ground truth: `../competitors-2026-12-19/ground-truth.md` (unchanged, same targets, same plugin set; written before round 1).

## Method (same as `../competitors-2026-12-19/README.md`, differences marked)

- Docker context `lighter` (no Docker Desktop). Scratch `DOCKER_CONFIG` (`{}` plus the compose plugin) and `DOCKER_HOST=unix:///Users/cr0hn/.lighter/docker.sock`; anonymous pulls.
- Serial: one tool at a time, one target at a time (DVWP finished and was destroyed before the clean site was created). Wall times are not inflated by overlap this time.
- DVWP: `tests/dvwp` compose without `container_name` and without the `wpcli` service, project `plecost-cmp-vuln`, port 18766, `setup.sh` (URL changed to 18766) piped over stdin to `wordpress:cli`. WordPress 6.6.2, same 16 plugins / 4 themes as round 1.
- Clean: project `plecost-cmp-clean`, port 18767, `wordpress:latest` (WordPress 7.2) + `mysql:8.0`, wp-cli. Plugins akismet 5.7.2, classic-editor 1.7.0, contact-form-7 6.2.6, wordpress-seo 29.1 (all active), hello 1.7.2 inactive, theme `ipsum` 1.0. Identical to round 1 (`raw/clean-setup.log`).
- WAF target (new): same project, same volumes and database (siteurl `http://localhost:18767`), WordPress container loses its published port and `owasp/modsecurity-crs:nginx` (nginx 1.30.9 + ModSecurity v3 + OWASP CRS, image pulled today) takes `localhost:18767` and proxies to `wordpress:80`. Paranoia level 1 (`PARANOIA=1`, `BLOCKING_PARANOIA=1`), default CRS anomaly thresholds (5 inbound), engine On. Cache: `proxy_buffering on`, `proxy_cache` zone, `proxy_cache_valid 200 301 302 404 60s`, upstream Cache-Control replaced by `Cache-Control: public, max-age=60` and `X-Cache-Status` added (see `raw/waf-*` and the compose in the README of the run, section "WAF setup"). Host header passed through (`$http_host`), so WordPress sees the same host as in the clean run. Access log to stdout; ModSecurity audit log (JSON) to a file inside the container, sliced per run into `raw/waf-<tool>-<mode>.waf-audit.jsonl`.
- Reachability: host tools use `http://localhost:<port>`; WPScan (container) uses `--add-host host.docker.internal:host-gateway` and `http://host.docker.internal:<port>/`.
- Requests: lines with `HTTP/1` of `docker logs` of the WordPress container (DVWP, clean) or of the WAF container, access-log lines only (WAF target), before/after each run. WAF target: `requests` = what the tool sent to the proxy, `http403` = proxy responses with status 403 during the run (blocked by ModSecurity), `backend_requests` = lines reaching the WordPress access log (difference = blocked + served from cache). DVWP/clean `http403` counts every 403 the Apache returned (directory probes etc.), not WAF blocks.
- Versions: Plecost HEAD `49544bc` when the task started; another session committed `7b01132`, `6d34f9b`, `6220e9b` (version 4.10.0) at 22:35-22:37, during the first DVWP runs. The `.venv` is an editable install of the working tree; the only change under `plecost/` in that range is one `supply_chain` description string in the locale files (`git diff 49544bc HEAD -- plecost`), so scan behavior is the same for every run. Plecost runs; consumer DB built by the real `update_db` from the latest backfill release (`/private/tmp/.../backfill3`, five release assets served through respx at the GitHub URLs, throwaway key trusted by overriding `TRUSTED_INDEX_KEYS`, recipe `../final-validation-2-2026-12-19/raw/apply_release_real.py`; the signed index from that run was reused, its throwaway private key was already gone, so no re-signing was needed). Result: full load, 38,871 upserts, last patch 2026-12-21, wordlists synced from wordpress.org. A fresh copy of that DB per Plecost run. WPScan 4.2.1 (`wpscanteam/wpscan`, DB 2026-11-19, `--no-update`, no API token); Nuclei v3.11.1, templates v10.5.4 (14,965 templates) downloaded to a scratch dir with `-ud <dir> -ut`; WPProbe v0.13.0 (`go install`, Wordfence data via `wpprobe update-db`, no API key).
- WPScan has NO API token (Dani's decision): it returns no vulnerability data by construction, so its "CVEs reported" is 0 in every table and says nothing about its detection.
- No brute force for any tool (`wpprobe -m bruteforce` is WPProbe's plugin-path bruteforce mode, not a credential attack; Plecost's `brute_force` module is off).
- Commands (`$DB=sqlite+aiosqlite:////abs/path/copy-of-consumer.db`):
  - `plecost scan URL --force [--deep] --db-url $DB --output f.json`
  - `wpscan --no-update --random-user-agent --force --disable-tls-checks --url URL/ -f json` (default) and `... -f cli-no-color --enumerate ap,at,u --plugins-detection mixed` (cli format instead of json on purpose: JSON is written only at the end, so a capped run would leave nothing; `cb,dbe` dropped as asked)
  - `nuclei -ud <dir> -u URL -tags wordpress -jsonl -duc -nc` and `-tags wp-plugin`
  - `wpprobe scan -u URL -o f.json` (stealthy, default) and `-m bruteforce`
- Cap: 20 minutes per run (watchdog kills the process and, for WPScan, `docker kill`s its container); applied to all tools, hit only by WPScan enum.
- Headline CVE set = the ground-truth list: CVE-2020-24186 (wpdiscuz), 2020-35489 (cf7), 2021-32790 (woocommerce), 2021-34648 (ninja-forms), 2020-11738 (duplicator), 2020-27615 (loginizer), 2021-33203 (wp-super-cache), 2022-1329 (elementor), 2021-24875 (wordfence), 2023-28121 (woocommerce-payments), 2021-39351 (edd), 2021-34634 (give), 2021-24987 (yith), 2019-15826 (wc-stripe), plus 2021-25099 (give), 2021-24891 and 2022-29455 (elementor) that tools reported in round 1. The seed comments name some CVEs whose version range does not cover the installed version, so absence is not always a miss (the DB row of CVE-2023-28121 is `4.8.0` to `< 5.5.2`; installed 3.9.0 is outside it).

## Results: target 1, DVWP (WordPress 6.6.2, 14 vulnerable-by-design plugins + akismet/hello, theme twentytwenty 1.6)

Vuln-set = the 14 plugins of `ground-truth.md`. "Vulns" = components with at least one CVE reported. Users: ground truth has 4 (admin, editor, author1, subscriber1).

| Tool / mode | Wall | Requests | Plugins (of 14) | Versions | Themes | Core | CVE components / headline CVEs (of 17) | Users | Misconfig / exposure | Webshells | Exit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Plecost fast | 4.8 s | 663 | 13 (misses wpdiscuz) + akismet (no version) | 13/13 exact | 4 (twentytwenty active 1.6 + 3 bundled) | 6.6.2 | 14 components incl. core, 298 PC-CVE; 8 of 17 (35489, 32790, 34648, 11738, 27615, 25099, 24891, 29455) | 0 | 51 non-CVE findings: headers 8, xmlrpc 6, WC/WPEC 5, readme/license, REST link, outdated-plugin 13, theme 8 | 5 x PC-WSH-100 | 1 |
| Plecost deep | 45.5 s | 8,093 | 14 + akismet (no version) | 14/14 exact | 4 | 6.6.2 | 15 components incl. core (wpdiscuz 36), 334 PC-CVE; 9 of 17 (adds 24186) | 0 | 52 non-CVE | 5 x PC-WSH-100 | 1 |
| WPScan default (no token) | 2.0 s | 35 | 0 | n/a | 0 (main theme not resolved) | 6.6.2 | 0 (no token) | 0 (not enumerated) | headers, xmlrpc, readme, wp-cron, mu-plugins dir, "multisite" (wrong) | 0 | 0 |
| WPScan enum `ap,at,u` mixed (no token) | 1200 s, killed by the cap | 64,522 | 9 + akismet (no version); misses elementor, loginizer, woocommerce-payments, wc-stripe, wpdiscuz | 9/9 exact | not reached | 6.6.2 (insecure) | 0 (no token) | not reached | same as default | 0 | 143 (killed) |
| Nuclei `-tags wordpress` | 30.0 s | 2,252 | 12 (11 plugin-detect templates + edd from passive detection; misses wpdiscuz, yith) | versions on the 11 | twentytwenty | 6.6.2 (EOL flagged) | 4 CVE templates: 27615, 24891, 25099, 29455 = 4 of 17; `wordpress-click2shell` high (not verified) | 0 | xmlrpc listmethods/detect, pingback, login, readme, license | 0 | 0 |
| Nuclei `-tags wp-plugin` | 24.5 s | 1,929 | 11 (no edd) | versions on all 11 | 0 | 0 | 2 CVEs: 24891, 25099 | 0 | none | 0 | 0 |
| WPProbe stealthy | 0.9 s | 13 | 4 (cf7, edd, give, woocommerce) | 3/4 (edd unknown) | n/a | n/a | 3 components, 115 CVEs; headline 35489, 32790, 25099 | 0 | none | 0 | 0 |
| WPProbe bruteforce | 434 s | 21,807 | 13 of 14 (misses yith only) + akismet + 19 names that are not installed (all `discount`/`pricing`/`coupon` plugin slugs, version unknown) | 12/13 exact (edd unknown) | n/a | n/a | 222 CVEs; 8 headline (24186, 35489, 32790, 11738, 27615, 25099, 24891, 29455) | 0 | none | 0 | 0 |

## Results: target 2, clean WordPress 7.2 (4 active plugins at latest, expected vulnerabilities = 0, 1 user: admin)

Every vulnerability reported here would be a false positive.

| Tool / mode | Wall | Requests | Plugins (of 4) | Themes | Core | CVEs reported (FP) | Users | Misconfig / exposure | Webshells | Exit |
|---|---|---|---|---|---|---|---|---|---|---|
| Plecost fast | 5.9 s | 1,029 | 4, versions exact except akismet (none) | ipsum 1.0 active + 3 bundled | 7.2 | 0 | 1 (`admin`, REST) | 23 findings, all true facts: xmlrpc 6 (3 HIGH), headers 8, readme/WP-version, MCFG 2, REST, user | 0 | 1 (3 HIGH xmlrpc facts) |
| Plecost deep | 52.6 s | 10,946 | same | same | 7.2 | 0 | 1 | same 23 | 0 | 1 |
| WPScan default (no token) | 5.2 s | 1,300 | 0 | 0 | not identified | 0 (no token) | not enumerated | headers, xmlrpc, readme, wp-cron | 0 | 0 |
| WPScan enum `ap,at,u` mixed (no token) | 1200 s, killed by the cap | 78,117 | 3 (wordpress-seo 29.1, contact-form-7 6.2.6, akismet no version); misses classic-editor | not reached | not identified | 0 (no token) | not reached | same as default | 0 | 143 (killed) |
| Nuclei `-tags wordpress` | 33.8 s | 2,259 | 3 (classic-editor, cf7, seo; versions exact) | ipsum (passive) | 7.2 | 0 | 1 (`wp-user-enum` admin, low) | xmlrpc x2, pingback, login, readme, license, links-opml | 0 | 0 |
| Nuclei `-tags wp-plugin` | 24.8 s | 1,935 | 3 | 0 | 0 | 0 | 0 | none | 0 | 0 |
| WPProbe stealthy | 1.2 s | 24 | 2 real (cf7, seo; akismet unknown) + 2 names that do not exist: `cc-auto-activate-plugins`, `must-use-plugin-handle` | n/a | n/a | 0 | 0 | none | 0 | 0 |
| WPProbe bruteforce | 433.8 s | 21,806 | 4 (akismet unknown; others exact) | n/a | n/a | 0 | 0 | none | 0 | 0 |

Plecost fast and deep give the same 23 findings on this site (deep only adds requests). All 23 are real configuration facts of a default install; none is a false vulnerability. The classic-editor FP of round 1 (CVE-2022-2654) is gone.

## Results: target 3, clean WordPress 7.2 behind ModSecurity (CRS 4.31.0, paranoia 1) + proxy cache

Same site and database as target 2, now reached only through the proxy. Columns: `Req` = requests the tool sent to the proxy; `403` = 403 responses in that run; `Blocked` = of those, the ones ModSecurity denied (rule 949110, from the audit log slice); the rest of the 403s are Apache's own (e.g. akismet directory, 4 to 14 per run); `Backend` = requests that reached WordPress (the gap to `Req` is blocked requests plus cache hits and 400/405 replies).

| Tool / mode | Wall | Req | 403 | Blocked | Backend | Plugins (of 4) | Core | CVEs (FP) | Users | Findings / FPs vs the unprotected clean run | Exit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Plecost fast | 5.5 s | 1,013 | 97 | 83 | 917 | 4 (same, akismet no version) | 7.2 | 0 | 1 (admin) | 22 findings: same as clean minus PC-HDR-007 (nginx hides the Apache version); `waf_detected` null, errors 0 | 1 |
| Plecost deep | 51.5 s | 10,850 | 258 | 244 | 9,729 | 4 (same) | 7.2 | 0 | 1 | same 22 | 1 |
| WPScan default (no token) | 5.3 s | 1,297 | 8 | 7 | 736 | 0 | not identified | 0 (no token) | n/a | same 4 interesting findings | 0 |
| WPScan enum `ap,at,u` mixed (no token) | 1200 s, killed by the cap | 290,806 | 61 | 52 | 144,907 | 4 real (seo, cf7, classic-editor, akismet no version) + 7 plugins that are not installed (`dx-localhost`, `image-source-fix-for-localhost`, `protect-wp-config-from-phishing-attacks`, `wp-config-constants`, `wp-config-file-editor`, `mobile-localhost`, `woocommerce-gateway-placetopay`), each "found" by a 403 on its directory | "version could not be detected" | 0 (no token) | not reached | 7 FP components (new, not in the unprotected run) | 143 (killed) |
| Nuclei `-tags wordpress` | 31.8 s | 2,230 | 534 | 529 | 1,403 | 3 | 7.2 | 0 | 1 (admin) | 15 hits (was 17): xmlrpc listmethods and pingback checks lost | 0 |
| Nuclei `-tags wp-plugin` | 25.5 s | 1,905 | 431 | 428 | 218 | 3 | n/a | 0 | 0 | none | 0 |
| WPProbe stealthy | 1.3 s | 23 | 4 | 0 | 18 | 2 real + the same 2 invented names (`cc-auto-activate-plugins`, `must-use-plugin-handle`) | n/a | 0 | 0 | none | 0 |
| WPProbe bruteforce | 434 s | 21,719 | 5 | 1 | 21,516 | 4 + 1 invented (`wp-sitemaps-config`, new) | n/a | 0 | 0 | 1 new FP | 0 |

Audit-log rules behind the blocks (top, `raw/waf-*.waf-audit.jsonl`): Plecost 930130 restricted file access and 920440 restricted extension; Nuclei 930110 path traversal, 941390/941160 XSS, 942100 SQLi (its payload templates), 930120 OS file access; WPScan 930130, 934190, 920440.

Cache: responses carry `Cache-Control: public, max-age=60` and `X-Cache-Status` (checked with curl, MISS then HIT). Cached 200/301/302/404 replies explain part of the Backend gap (Plecost deep: 10,850 sent, 244 blocked, 9,729 reached WordPress, about 880 answered from cache or by 400/405).

### WAF setup (for reproduction)

`waf/docker-compose.yml` equivalent: the clean compose with the WordPress `ports` removed plus `owasp/modsecurity-crs:nginx` (`PORT=8080`, `BACKEND=http://wordpress:80`, `SERVER_NAME=localhost`, `PARANOIA=1`, `BLOCKING_PARANOIA=1`, `ACCESSLOG=/dev/stdout`, `MODSEC_AUDIT_LOG=/tmp/audit.log`), published on 18767. Two files copied in with `docker cp` (bind-mounting single files does not work on this runtime): `includes/proxy_backend.conf.template` replaced with a version that sets `Host $http_host`, `proxy_buffering on`, `proxy_cache wafcache`, `proxy_cache_key $scheme$host$request_uri`, `proxy_cache_valid 200 301 302 404 60s`, `proxy_ignore_headers Cache-Control Expires`, `Cache-Control: public, max-age=60`, `X-Cache-Status`; and `conf.d/cache.conf` with `proxy_cache_path /tmp/wafcache keys_zone=wafcache:10m`. Sanity: `GET /?x=<script>alert(1)</script>` returned 403 (rule 949110), `GET /` returned 200 with the cache headers.

## Where Plecost loses

1. Users on DVWP: 0 found, ground truth has 4. No other tool found any either (WPScan enum was killed before its user phase; Nuclei `wp-user-enum` did not fire), so it is a miss, not a gap against the field. On the clean site Plecost and Nuclei both find `admin`.
2. Headline CVEs missing on DVWP in both modes: 33203 (wp-super-cache), 1329 (elementor), 24875 (wordfence), 39351 (edd), 34634 (give), 24987 (yith), 2019-15826 (wc-stripe). Plecost deep has 9 of 17, WPProbe bruteforce 8, Nuclei 4, WPScan 0 (no token), so it is ahead, but the seed comments name CVEs the databases do not map to the installed versions; I did not verify each range. CVE-2023-28121 is absent in every tool and the DB range excludes 3.9.0.
3. Silent coverage loss behind a WAF: ModSecurity denied 83 requests in fast and 244 in deep, yet the report has `waf_detected: null`, `errors: 0` and no finding or warning; a reader cannot tell that probes were blocked. Results held (same 4 plugins, core, user, 0 CVE), but webshell/backup probes (rule 930130 blocks restricted-file paths) are exactly what a WAF denies, so a compromised site behind a WAF would look clean. Not tested with planted fixtures in this run.
4. Request volume: deep is 8,093 requests on DVWP and 10,946 on the clean site (10,850 behind the WAF) against 13 to 35 for WPProbe stealthy/WPScan default; fast (663 / 1,029) is mid-range, close to Nuclei (2.2k). WPScan enum sent 64,522 (DVWP), 78,117 (clean), 290,806 (WAF) in 20 minutes without finishing.
5. Plecost exits 1 on the clean site because of 3 HIGH xmlrpc facts of a default install (severity is debatable); every other tool exits 0.
6. akismet version unknown in Plecost (also unknown in WPProbe and WPScan; Nuclei has no template).
7. Report size: 298 (fast) / 334 (deep) PC-CVE findings on DVWP, 97 of them for give alone (its Wordfence-style list covers every historical advisory); WPProbe gives 222 CVEs in total. Noise for a human, correct per range.

## Where Plecost wins

1. Webshell fixtures: 5 x PC-WSH-100 on DVWP in fast and deep; no other tool reports any (WPScan only lists the mu-plugins dir).
2. Component coverage per request on DVWP: fast 13 of 14 vuln-set plugins with exact versions in 4.8 s / 663 requests, deep 14 of 14 (WPProbe bruteforce 13 in 434 s / 21.8k; Nuclei 12 without wpdiscuz/yith; WPScan enum 9 after 20 min / 64.5k; WPProbe stealthy 4; WPScan default 0).
3. No invented components: Plecost lists none that are not installed on any target. WPProbe bruteforce lists 19 uninstalled plugin slugs on DVWP and 1 behind the WAF; WPProbe stealthy 2 on clean and WAF; WPScan enum 7 behind the WAF (403 on a directory is read as "exists", and CRS answers 403 for paths containing `config` or `localhost`).
4. Zero vulnerability false positives on the clean site, with and without WAF (the round 1 FP CVE-2022-2654 is gone), and all 23 non-CVE findings are real facts.
5. Core version on every target (6.6.2, 7.2, 7.2 behind the WAF); WPScan identifies the core only on DVWP (none on clean or behind the WAF).
6. Stable behind the WAF: same plugins, versions, user and 0 CVE as unprotected; the only finding that changed is the Server header (nginx instead of Apache), which is a true difference. Nuclei lost two xmlrpc checks and found the same plugins; WPScan enum gained false plugins.
7. Non-CVE checks without a token: 51-52 findings on DVWP (headers, xmlrpc, WooCommerce/WPEC, readme/license, REST, theme, outdated plugins), 23 on clean; no other tool reports more than about a dozen.

## Caveats

- n=1 per run, serial, one machine; wall times of tools that are I/O bound on a VM-hosted Apache are indicative only.
- WPScan has no token, so its CVE column is 0 by construction. WPScan enum used `-f cli-no-color` (so a capped run still shows the finished phases); every WPScan enum run hit the 20-minute cap and was killed: DVWP printed the plugin phase (10 plugins) and died in themes/users; clean printed 3 plugins; WAF printed the plugin phase (11 names) and died in themes. Themes and users were not obtained from WPScan on any target.
- Headline CVE scoring is by presence of the CVE id in the tool output; per-CVE correctness against installed version is not verified beyond the ids listed, and the ground-truth list is not exhaustive.
- WAF block counts come from the ModSecurity audit log, which only records 4xx (except 404) and 5xx transactions; "Blocked" = transactions with rule 949110, the remaining 403s are Apache's. Requests are access-log lines, so 400/405 replies from the proxy count as requests. The proxy cache (60 s) can serve one tool's probes from another tool's run; tools ran back to back, so a few Backend counts are lower than they would be cold.
- Paranoia level 1 and the default CRS thresholds only; higher paranoia or a tuned WP rule exclusions pack (CRS has a WordPress exclusion plugin, not enabled here) would change the numbers. Plecost sends no WAF-evasion headers; I did not test with `--user-agent`/`-H` variations.
- Repository HEAD moved from `49544bc` to `6220e9b` during the first runs (docs, a locale string, version bump); scan code unchanged.
- Nuclei regenerates `~/Library/Application Support/nuclei/.templates-config.json` when pointed at a template dir; I deleted and let it rewrite it (it now points at the scratch dir). `wpprobe` (v0.13.0) was installed with `go install` into `~/go/bin` and its Wordfence data downloaded; both stay.
- Cleanup: containers, networks and volumes of the three targets were removed, plus the three images pulled today (`wordpress:latest`, `wpscanteam/wpscan`, `owasp/modsecurity-crs:nginx`); `wordpress:6.6`, `wordpress:cli`, `mysql:8.0` were already present and stay.

## WAF block counting, verified

Commit `82d64e7` counted 403 responses with an nginx-looking page as WAF blocks, from an inferred page. Verified against real targets (WordPress latest installed with wp-cli, core only, no extra plugins; `owasp/modsecurity-crs:nginx` paranoia 1 with the same proxy template and cache as "WAF setup"; Plecost fast, throwaway DB):

- Real CRS 403 (rule 949110): `Server: nginx`, `Content-Length: 146`, body `<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n`. The inferred regex matches it, so detection itself was right.
- Behind CRS: `waf_blocked_requests` 83 in the first run against 83 transactions with rule 949110 in the ModSecurity audit log (84 proxy 403s: the extra one is the Apache origin's own directory 403, correctly not counted); a second run gave 93 against 93.
- nginx 1.30.9 origin + php-fpm, no WAF (plain `try_files` WordPress config): the old code counted 1 false block (`/wp-content/uploads/`, a directory without index: `Server: nginx/1.30.9`, same page with `<center>nginx/1.30.9</center>`, 153 bytes) and raised PC-WAF-002.
- Fix: the pattern now needs the bare `<center>nginx</center>` (CRS sends no version; an origin with `server_tokens on` does), and at scan start Plecost requests `/wp-content/uploads/`; if the origin answers 403 there, that exact body is never counted. This covers an origin with `server_tokens off`, whose page equals the CRS page byte for byte.
- After the fix: nginx origin with tokens on 0, tokens off 0, behind CRS 93 of 93 in the audit log.
- Limit: a tokens-off nginx origin whose baseline path does not answer 403 (directory missing or with an index) and that denies other paths with its default page can still be over-counted; a CRS page is indistinguishable from it by content alone.
- Cleanup: compose project, volumes and network removed; images pulled for this check (`owasp/modsecurity-crs:nginx`, `wordpress:latest`, `wordpress:fpm`, `nginx:stable`) removed.
