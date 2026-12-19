# Plecost vs other WordPress scanners (2026-12-19)

Raw output of every run is in `raw/` (`<target>-<tool>-<mode>.*`: report, `.stdout.txt`, `.time.txt` = `/usr/bin/time -l` plus exit code and request count). Ground truth: `ground-truth.md` (written before reading tool output).

## Method

- Docker context `lighter` (no Docker Desktop). The default `~/.docker/config.json` has `credsStore: desktop`, which hangs on image pulls without Docker Desktop; pulls and `docker run` used a scratch `DOCKER_CONFIG` with `{}` plus `DOCKER_HOST=unix:///Users/cr0hn/.lighter/docker.sock` (anonymous pulls).
- Vulnerable target: DVWP (`tests/dvwp`, WordPress 6.6.2), compose copy without `container_name` and without the `wpcli` service, project `plecost-cmp-vuln`, port 18766, `setup.sh` (URL changed to 18766) piped over stdin to `wordpress:cli`.
- Clean target: project `plecost-cmp-clean`, port 18767, `wordpress:latest` (WordPress 7.2) + `mysql:8.0`, installed with wp-cli. Plugins (all latest from wordpress.org, active): akismet 5.7.2, classic-editor 1.7.0, contact-form-7 6.2.6, wordpress-seo 29.1; hello 1.7.2 bundled but inactive. Active theme `ipsum` 1.0 (default theme of 7.2). No debug, no listing.
- Reachability: host tools use `http://localhost:<port>`; WPScan (container) uses `--add-host host.docker.internal:host-gateway` and `http://host.docker.internal:<port>/` (works; resolves to 192.168.127.254).
- Requests: lines `HTTP/1.x"` of `docker logs <wordpress container>` before/after each run (runs were serial per target, except where noted).
- Versions: Plecost at HEAD `416c28a` (`.venv`), DB copy `e2e.db` (cve_db_date 2026-09-16) read-only; WPScan 4.2.1 (image `wpscanteam/wpscan`, DB dated 2026-11-19, `--no-update`, no API token); Nuclei v3.11.1 (installed before this task, not by me), templates downloaded to a scratch dir with `-ud`; WPProbe v0.13.0 (`go install`, Wordfence data via `wpprobe update-db`, no API key).
- Commands (`$DB=sqlite+aiosqlite:////abs/path/e2e.db`):
  - `plecost scan URL --force [--deep] --db-url $DB --output f.json`
  - `wpscan --no-update --random-user-agent -f json --force --disable-tls-checks --url URL/` (default) and `... --enumerate ap,at,u,cb,dbe --plugins-detection mixed`
  - `nuclei -ud <dir> -u URL -tags wordpress -jsonl -duc -nc` and `-tags wp-plugin`
  - `wpprobe scan -u URL -o f.json` (stealthy, default) and `-m bruteforce`
- Without an API token WPScan returns no vulnerability data at all (its DB is token-gated); a free token (limited daily API requests) would add plugin/theme/core vulnerabilities. I did not create an account, so WPScan's vulnerability numbers below are 0 by construction, not a measure of its detection.

## Results (vulnerable target, DVWP; 14 vulnerable-by-design plugins + theme twentytwenty 1.6)

| Tool / mode | Wall | Requests | Plugins found (of 14 vuln-set) | Version correct | Components with vulns reported | Users | Misconfig / exposure |
|---|---|---|---|---|---|---|---|
| Plecost fast | 3.9 s | 583 | 12 (misses wpdiscuz, yith-wishlist) + theme twentytwenty 1.6 | 12/12 | 11 (105 PC-CVE findings; 207 entries in `plugins[].vulns`) | 0 | 44 non-CVE findings: headers 8, xmlrpc 6, webshells 5, WC/WPEC checks, readme/license, REST link |
| Plecost deep | 36.6 s | 7,579 | 13 (misses yith-wishlist) + theme | 13/13 | 12 (114 PC-CVE) | 0 | same, 158 findings total |
| WPScan default | 2.6 s | 34 | 0 | n/a | 0 (no token) | 0 (not enumerated) | xmlrpc, readme, wp-cron, headers, mu-plugins dir listed, "multisite" (wrong) |
| WPScan enum (`ap,at,u,cb,dbe`, mixed) | killed at 52 min | ~101,000 | no output (JSON is written only at the end) | n/a | n/a | n/a | not completed, see below |
| Nuclei `-tags wordpress` | 34.7 s | 2,252 | 7 plugin-detect templates + theme + core 6.6.2 | versions only for elementor (3.1.2) | 4 CVEs confirmed: CVE-2020-27615, CVE-2021-24891, CVE-2021-25099, CVE-2022-29455 (+ `wordpress-click2shell` high, not verified) | 1 (admin, via `?rest_route=`) | xmlrpc, pingback, login |
| Nuclei `-tags wp-plugin` | 27.3 s | 1,928 | 7 | partial | 2 CVEs | 0 | none |
| WPProbe stealthy | 1.1 s | 13 | 4 (cf7, give, woocommerce, edd) | 3/4 (edd "unknown") | 3 comps, 115 CVEs | 0 | none |
| WPProbe bruteforce | 435 s | 21,852 (includes ~180 stray from a concurrent WPScan run) | 13 (yith not found) + akismet | 11/13 versions (edd, akismet unknown) | 11 comps, 222 CVEs | 0 | none |

Plecost fast found 12 and deep 13 of the 14 versions exactly as installed; only yith-woocommerce-wishlist (inactive, PHP-8-broken) is missed in both modes. Ground-truth headline CVEs in Plecost deep: CVE-2023-28121 and CVE-2021-25099 present; CVE-2020-27615, CVE-2020-35489, CVE-2020-24186, CVE-2020-11738, CVE-2021-24891, CVE-2022-29455 absent (WPProbe bruteforce lists all six). Not present in any tool: CVE-2022-1329, CVE-2021-34634, CVE-2021-39351, CVE-2019-15826, CVE-2021-24987 (the seed comments may name CVEs whose version range does not cover the installed version; I did not verify each range).

## Results (clean target, expected vulnerabilities = 0)

| Tool / mode | Wall | Requests | Components found | Vulns reported (all FP unless noted) | Info findings |
|---|---|---|---|---|---|
| Plecost fast | 13.7 s | 1,157 | 3 plugins + classic-editor + theme, versions correct, WP 7.2 | 1 PC-CVE finding (FP): CVE-2022-2654 on classic-editor 1.7.0; `plugins[].vulns` holds 97 entries (cf7 48, wordpress-seo 48, classic-editor 1) with ranges that do not cover the installed versions | 39 other (headers, xmlrpc, readme, license, generator) |
| Plecost deep | 141.8 s | 15,143 | same | same | same |
| WPScan default | 13.1 s | 1,312 | 0 plugins, no WP version, no theme | 0 | xmlrpc, readme, wp-cron, headers |
| Nuclei wordpress | 38.5 s | 2,272 | cf7, classic-editor, wordpress-seo, core 7.2 | 0 | `wp-user-enum` low (admin), xmlrpc |
| Nuclei wp-plugin | 26.1 s | 1,932 | 3 | 0 | none |
| WPProbe stealthy | 1.5 s | 25 | cf7 6.2.6, seo 29.1, akismet (version unknown) | 0 | none |
| WPProbe bruteforce | 434 s | 21,741 | 4, versions correct except akismet | 0 | none |

Not run: WPScan enum on the clean site (the vulnerable-site run did not finish in 52 min, so a clean run was skipped). Clean-site Plecost/Nuclei/WPScan timings overlapped with the WPScan enum run on the other target (shared VM CPU), so those wall times are an upper bound; request counts are unaffected (separate containers).

## Where Plecost loses

1. User enumeration returns 0 users on both sites; Nuclei found `admin` via `/?rest_route=/wp/v2/users/` (`raw/clean-nuclei-wordpress.jsonl`, `raw/vuln-nuclei-wordpress.jsonl`; confirmed with curl). The site has plain permalinks, so `/wp-json/...` is 404 on clean and corrupted by the mu-plugin fixture output on DVWP. `grep rest_route plecost/` finds nothing.
2. False positive on the clean site: `PC-CVE-CVE-2022-2654` on classic-editor 1.7.0 (`raw/clean-plecost-fast.json`). The CVE is the Classima theme; the DB mapped it to `classic-editor`. WPProbe, Nuclei and WPScan report 0.
3. `plugins[].vulns` in the JSON report holds 97 entries for the clean plugins (cf7 6.2.6 has 48, with ranges like `*-5.1.20`, `*-6.0.6`) that do not apply to the installed version; only 1 became a finding. Consumers of the JSON see 97 "vulns" on a clean site.
4. Missing headline CVEs on DVWP (WPProbe bruteforce has them; `raw/vuln-wpprobe-bruteforce.json`): CVE-2020-27615 loginizer (Nuclei also confirms it actively), CVE-2020-35489 cf7, CVE-2020-24186 wpdiscuz, CVE-2020-11738 duplicator. Nuclei also reports CVE-2021-24891 and CVE-2022-29455 (elementor) that Plecost lacks. `woocommerce-gateway-stripe` 4.3.0 is detected but has no vulnerability (WPProbe lists 5).
5. Component gap: yith-woocommerce-wishlist 2.2.9 is not detected in fast or deep; wpdiscuz is only found in `--deep` (WPProbe bruteforce finds both).
6. Request volume and time: Plecost deep is 7,579 requests (36.6 s) on DVWP and 15,143 (141.8 s) on the clean site, against 13 requests/1 s for WPProbe stealthy and 34/2.6 s for WPScan default; Plecost fast (583/3.9 s) is mid-range. WPProbe stealthy finds 4 of 14 plugins, so the cheap tools trade coverage for noise.

## Where Plecost wins

1. Webshell/backdoor fixtures: 5 `PC-WSH-100` findings on DVWP (uploads PHP, mu-plugins); no other tool reports them (WPScan only lists the mu-plugins directory).
2. Component coverage per request: 12-13 plugins with exact versions in fast/deep including inactive ones; WPScan default finds 0 plugins on DVWP and 0 on the clean site (passive only, inactive or unlinked plugins invisible), Nuclei finds 7 without versions, WPProbe stealthy 4.
3. Breadth of non-CVE checks without a token: 44 hardening/exposure findings (headers, xmlrpc methods, readme/license, WooCommerce/WPEC checks, REST link). Nuclei and WPProbe report a handful; WPScan reports 4-6 but no vulnerability data without its token.
4. Clean-site noise is low at the finding level: 1 FP finding vs 0 for the others, but 40 info findings that are real configuration facts; WPScan wrongly flags "multisite" on DVWP.
5. WordPress core detected on both sites (6.6.2, 7.2); WPScan default reported the core only on DVWP and nothing on the clean site (7.2 not recognised from passive data); WPProbe does not scan core or themes.

## Caveats

- Ground truth for CVEs is non-exhaustive; per-CVE TP/FP is not scored beyond the listed headline CVEs and the clean site (all fixed-version, so any report there is an FP).
- n=1 per run. WPProbe bruteforce request count includes about 180 requests from a WPScan run that overlapped the first minute.
- WPScan enum was killed by me (container) after 52 min and about 101k requests; no result from it.
