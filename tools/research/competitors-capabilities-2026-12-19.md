# WordPress scanners vs Plecost: capability matrix (2026-12-19)

Scope: research only. Plecost = v4.9.0 (local checkout). Every competitor claim carries a source tag [Sn]; URLs are in the Sources section. "n/v" = not verified (the page did not say, or the fetch failed). Facts and judgement are separated: sections 1-4 are facts, section 5 is judgement.

Verification limits: competitor data comes from WebFetch/WebSearch summaries (a small model summarises each page), plus GitHub raw/API calls made directly (releases, file trees, source files). Vendor claims (wpsecscan, Patchstack, Sucuri) are self-described. Nothing was run against a live target.

## 1. Tools covered

| Tag | Tool | Type | Latest seen | License / price | Maintained |
|---|---|---|---|---|---|
| PC | Plecost | Python CLI + library, remote | 4.9.0 (local) | PolyForm Noncommercial (repo CLAUDE.md) | Yes |
| WPS | WPScan CLI | Ruby CLI, remote | 4.2.1, 2026-11-19 [S1] | Dual: free for non-commercial; commercial needs licence [S2]. API: Researcher free 25 calls/day non-commercial; Enterprise by quote [S3] | Yes (4.0.0 2026-05-19, 4.1.0 2026-07-23, 4.2.0 2026-10-27) [S1] |
| NUC | Nuclei + nuclei-templates (WordPress templates) | Go, template engine | v3.11.1, 2026-08-08 [S4] | OSS; templates MIT (n/v) | Yes |
| WPP | WPProbe | Go CLI, remote | v0.13.0, 2026-12-11 [S5] | MIT [S6] | Yes |
| WFC | Wordfence CLI | Python CLI, server-side (malware + vuln) | v5.0.6, 2026-09-14 [S7] | GPLv3; no new Free/Premium licences; Free EOL 2026-10-14; Premium not renewed [S8] | Winding down |
| WSS | wpsecscan | Python CLI, remote, newcomer | 2.9.1, 2026-10-12 [S9] | AGPLv3+ (changed from MIT at 1.9.0) [S9] | Yes (all claims self-described) |
| WVS | wordpress-vulnerable-scanner | Rust CLI, remote | 1.0.0 (date n/v) [S10] | MIT [S10] | n/v |
| CMK | CMSeeK | Python, 170+ CMS detector | last listed release 1.1.3, 2020-07-25 [S11] | GPLv3 [S11] | Looks stale |
| DRP | droopescan | Python, mainly Drupal/SilverStripe, WP supported | release date n/v [S12] | AGPL-3.0 [S12] | n/v |
| SUC | Sucuri SiteCheck | SaaS, remote, no API mentioned | n/a | Free [S13] | Yes |
| PST | Patchstack | Vulnerability data SaaS/API (not a scanner) | n/a | API upgrade listed at 149 USD/month, 500 calls/day [S14] (docs inconsistent) | Yes |
| WFI | Wordfence Intelligence | Free vuln feed | n/a | Free, personal and commercial; v3 needs free API key; rate limited; terms 2026-01-26 [S15] | Yes |
| WPV | WPVulnerability.net | Free aggregated vuln API | snapshot 2026-12-19 | n/v | Yes |
| WPR | wprecon | Go | n/v | n/v | n/v. The WebFetch result described a YAML-template tool with 25 stars that may not be the original wprecon; treat as unverified and out of the matrix |

## 2. Capability matrix

Legend: Yes / No / Partial / n/v. Columns: PC, WPS, NUC, WPP, WFC, WSS, CMK, DRP, SUC.

### 2.1 Detection and enumeration

| Capability | PC | WPS | NUC | WPP | WFC | WSS | CMK | DRP | SUC |
|---|---|---|---|---|---|---|---|---|---|
| Core version fingerprint | Yes (meta, readme, RSS, wp-login) | Yes | Yes (templates) [S16] | n/v | Yes (file-level) | n/v | Yes [S11] | Yes [S12] | Yes [S13] |
| Passive vs aggressive modes | Partial (`--stealth`, `passive_only` option in lib; no per-feature mode) | Yes: passive/mixed/aggressive, per-feature override (`--plugins-detection`, `--users-detection`, ...) [S17][S18] | n/a | Yes: stealthy/hybrid/bruteforce [S6] | n/a | Yes (passive default, `--aggressive`) [S9] | No | No | Passive only (remote) |
| Plugin enum, passive HTML | Yes | Yes | Yes (`wordpress-passive-detection.yaml` + plugin templates) [S19] | Yes (REST route signatures, 5,000+ plugins without brute force) [S6] | n/a | n/v | Yes [S11] | Yes [S12] | Partial |
| Plugin enum, wordlist brute | Yes (150 fast / 4,750+ deep) | Yes (`-e ap`; since 4.0 not default) [S1][S18] | Partial | Yes (10,000+) [S6] | n/a | n/v | n/v | Yes | No |
| Plugin version sources | Yes (readme.txt Stable tag, `?ver=`) | Yes, multiple locations (`--plugins-version-all`) [S18] | Per template | readme/REST (details n/v) [S6] | file inventory | n/v | n/v | n/v | n/v |
| Theme enum (passive + brute) | Yes (50 fast / 900+ deep) | Yes (`vt/at/t`) [S18] | Yes [S19] | Passive HTML + style.css; no brute [S6] | n/a | n/v | Yes | Yes | n/v |
| User enumeration | Yes (7 techniques: REST, author archive, sitemaps, RSS, Yoast, oEmbed, HTML) | Yes (`-e u1-N`, login error messages, `--users-list`) [S18] | Partial (templates) | No | n/a | n/v | Yes (3 methods) [S11] | n/v | No |
| Media ID enumeration (`m`) | No (not found in code) | Yes [S18] | n/v | No | No | n/v | No | No | No |
| Config backup files | Yes (wp-config .old/.save/.orig/~/_bak: PC-MCFG-002,015-019) | Yes (`cb`, list file) [S18] | Yes (templates) | No | No | n/v | No | No | No |
| DB export files | Partial (`database.sql`, SQL backup: PC-MCFG-006, 020) | Yes (`dbe`, list file) [S18] | Yes | No | No | n/v | No | No | No |
| Backup folder enumeration (`bf`) | No (not found in code) | Yes (added 4.0.0) [S1][S18] | n/v | No | No | n/v | No | No | No |
| TimThumb | Yes (timthumb module) | Yes (`tt`) [S18] | n/v | No | No | n/v | No | No | No |
| xmlrpc checks | Yes (3 findings + 4 more in registry) | Partial (used as attack vector; interesting finding n/v) | Yes (templates) | No | No | n/v | No | No | No |
| REST API disclosure / CORS | Yes (PC-REST) | n/v | Yes | REST used for plugin detect | No | n/v | No | No | No |
| wp-cron, registration, readme, upload dir listing, debug log | Yes | Yes (wp-cron, registration, readme, upload listing, error logs) [S20] | Yes | No | No | n/v | No | No | Partial |
| Security headers, TLS | Yes (8 + 3 checks) | No | Yes (generic templates, n/v for WP) | No | No | Yes (294 checks, self-described) [S9] | No | No | Partial |
| WAF/CDN detection | Yes (7 providers) | Partial (403 abort; random UA as tip) [S20] | Yes (generic) | n/v | No | n/v | No | No | n/a |
| WooCommerce / WP eCommerce dedicated checks | Yes (16 + 13 IDs) | No | Partial (CVE templates) | No | No | n/v | No | No | No |
| Webshell / malware (remote) | Yes (147-523 paths, uploads PHP, mu-plugins, checksums) | No | Partial (templates) | No | No | n/v | No | No | Yes (injected JS/iframes, blocklists; remote only) [S13] |
| Webshell / malware (server-side file scan) | No | No | No | No | Yes (malware-scan + signatures) [S7] | No | No | No | No (needs paid platform) [S13] |
| Known backdoored plugin releases | Yes (PC-SUP-001, data file) | No | n/v | No | Yes (signatures) | n/v | No | No | No |
| Magecart / skimmer content analysis | Yes (PC-MGC, PC-CNT) | No | n/v | No | n/v | n/v | No | No | Partial |

### 2.2 Vulnerability data

| Aspect | PC | WPS | NUC | WPP | WFC | WSS | WVS | PST |
|---|---|---|---|---|---|---|---|---|
| Source | NVD JSON 2.0 feeds via plecost-db (slug/version from references + description) + KEV (repo CLAUDE.md, plecost-db README) | Own WPScan DB; 104,545 vulns claimed [S3] | Template-per-CVE (197 vuln templates with "wordpress" in path, 556 WP-related yaml in 14,866 total) [S21] | Wordfence Intelligence + WPScan (Enterprise token); prebuilt DB refreshed every 2 h by CI [S6] | Wordfence feed [S7] | Merges "up to 8 sources": NVD, GHSA, Mitre, OSV, Wordfence, WPVulnerability, CIRCL, Patchstack RSS; on 2026-10-12 four returned data [S9] | WPVulnerability.net [S10] | Patchstack own DB; claims 48 h early disclosure (vendor claim) [S14] |
| Non-CVE vulns (plugin advisories without CVE) | No (CVE-keyed; README claims <5% FP) | Yes (CNA, "most have CVE") [S3] | Only if a template exists | Yes (Wordfence) | Yes | Yes (claimed) | Yes | Yes |
| Offline use | Yes (SQLite/PostgreSQL, signed index, daily patch) | Partial: local DB only with Enterprise token (4.1.0) [S1] | Yes (templates) | Yes (prebuilt DB) | Yes | Yes (nightly feed) | No (API) | No |
| Freshness | Daily | API real time | Community merge | 2 h | n/v | Nightly | Live API | Live |
| Fixed-version / multi-range handling | Partial (version matching in cves module) | Yes (API v4 handles backported/multi-range fixes, 4.0.1) [S1] | n/a | Yes (range matching) [S6] | n/v | n/v | Yes (version-aware) [S10] | n/v |
| Exploit / PoC data | Partial (`has_exploit` from KEV) | Yes, PoC info in output (4.0.0); PoC API data is Enterprise [S1][S3] | n/a | No | n/v | KEV + EPSS [S9] | No | n/v |
| CVSS | Yes | Enterprise only [S3] | Yes (template metadata) | Yes (score + vector) [S6] | n/v | Yes | Yes (CVSS v3) [S10] | n/v |

### 2.3 Attack, auth, stealth

| Capability | PC | WPS | NUC | WPP | WFC | WSS | CMK | DRP |
|---|---|---|---|---|---|---|---|---|
| Password attack | Yes (wp-login + xmlrpc, explicit opt-in, rate-limit and 2FA detection) | Yes: wp-login, xmlrpc, xmlrpc-multicall; `--login-uri`; `--wordlist-skip` resume; `--max-retries` [S22] | Partial (default-login templates, n/v) | No | No | No (explicitly out of scope; only throttle mapping and offline hash audit) [S9] | Yes (generic brute modules) [S11] | No |
| Resume interrupted attack | No | Yes (`--wordlist-skip`) [S22] | n/a | n/a | n/a | n/a | n/v | n/a |
| Authenticated scan | Partial (user/password; auth module checks login, registration) | Yes: `--wp-auth` Application Password gives authoritative plugin/theme inventory; `--expect-saml`; cookie string/jar; http-auth [S1][S23] | Partial (templates with creds) | No | n/a (local) | Yes (`--auth-user/--auth-pass`) [S9] | No | `.netrc` only [S12] |
| Custom headers | No (CLI) | Yes (`--headers`) [S23] | Yes | Yes (`--header`) [S6] | n/a | n/v | n/v | n/v |
| Cookie / vhost / http basic auth | No | Yes [S23] | Yes | No | n/a | n/v | n/v | `.netrc` |
| Custom user agent | Partial (random only in CLI; `user_agent` exists in `ScanOptions`) | Yes (`--ua`, `--rua`, list) [S23] | Yes | Yes (header) | n/a | n/v | n/v | n/v |
| Throttle / rate limit | Partial (stealth delay; no explicit ms or rps flag) | Yes (`--throttle` ms, forces 1 thread) [S23] | Yes (`-rl`, default 150 rps) [S24] | Yes (`--rate-limit`) [S6] | n/a | Concurrency only [S9] | n/v | Threads/number [S12] |
| Concurrency control | Yes (`--concurrency`, 10 / 50 aggressive) | Yes (`-t`, default 5) [S23] | Yes | Yes (`-t`) | Yes (multi-process) | Yes (default 10) | n/v | Yes |
| Scope control (`--scope`) | No | Yes [S23] | Yes | No | n/a | Allowlist in API mode [S9] | n/v | n/v |
| Max scan duration | Partial (`total_timeout`, `module_timeout` in library; not in CLI) | Yes (`--max-scan-duration`) [S23] | Yes | n/v | n/v | n/v | n/v | n/v |
| Response size cap | Yes (`max_response_bytes` 2 MB) | Yes (`--max-response-size`, 16 MiB, 4.2.0) [S1] | n/v | n/v | n/a | n/v | n/v | n/v |
| Proxy HTTP/SOCKS | Yes | Yes (`--proxy`, `--proxy-auth`, `--proxy-target-only`) [S1][S23] | Yes (`-p`, lists) [S24] | Yes (+ env vars) [S6] | n/a | Yes ("Tor friendly") [S9] | n/v | env vars [S12] |
| Follow redirects | n/v | Yes (`--follow-redirect`, `--ignore-main-redirect`) [S1][S23] | Yes | n/v | n/a | n/v | n/v | n/v |
| SSRF guard on target | Yes (4.9.0 connect-time check) | No (n/v) | n/v | n/v | n/a | n/v | n/v | n/v |
| Bulk targets | Yes (`-T`) | No (n/v; README of Plecost claims No) | Yes | Yes (`-f`) [S6] | n/a | Yes (batch, sites registry) [S9] | n/v | Yes (`-U`) [S12] |

### 2.4 Output, CI, UX

| Capability | PC | WPS | NUC | WPP | WFC | WSS | WVS | CMK | DRP |
|---|---|---|---|---|---|---|---|---|---|
| Terminal (colour) | Yes (Rich) | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| JSON | Yes (stable schema, finding IDs) | Yes | Yes | Yes (array per target) | Yes | Yes | Yes | Yes | Yes (stable between major versions) [S12] |
| JSONL / streaming | No | Yes (4.0.0) [S1] | Yes [S24] | No | n/v | n/v | No | No | one object per line in multi-site |
| SARIF | No | Yes (4.0.0; abort-as-failure handling 4.2.0) [S1] | Yes (`-se`) [S24] | No | n/v | Yes [S9] | No | No | No |
| HTML / PDF report | No | No | Markdown export [S24] | No | n/v | Yes (HTML, DOCX, executive PDF) [S9] | No | No | No |
| CSV | No | No | n/v | Yes [S6] | Yes (csv/tsv, n/v) | Yes [S9] | No | No | No |
| JUnit | No | No | n/v | No | n/v | n/v | No | No | No |
| Exit code for CI | Partial: nonzero only on errors; no `--fail-on severity` seen in `scan --help` | Yes (scan exit codes; n/v exact) | Yes | n/v | n/v | n/v | Yes (exit codes for CI) [S10] | n/a | n/a |
| CI templates | No (Docker image only) | Docker image | Yes (docs, separate guide) [S24] | Docker | n/v | GitHub Actions, GitLab, Jenkins, Azure DevOps [S9] | exit codes | No | No |
| Push to ticketing / chat | No (stable IDs help manual tracking) | No | Yes (GitHub, GitLab, Jira, Elastic, Splunk, Mongo) [S24] | No | n/v | Yes (16 destinations) [S9] | No | No | No |
| Dedup across runs (new findings only) | No | `--exclude-vulns` by UUID [S1] | Yes (`-rdb`) [S24] | No | n/v | n/v | No | No | No |
| Per-finding explain / remediation | Yes (`plecost explain`, REM IDs, 131 registry entries) | Partial (references) | Template metadata | Partial | Partial | Yes (remediation, AI optional) [S9] | No | No | No |
| Audit info in output (cmd line, host) | n/v | Yes (4.0.0) [S1] | n/v | n/v | n/v | n/v | n/v | n/v | n/v |
| Library API | Yes (`Scanner`, `ScanOptions`) | No | Yes (Go SDK, n/v) | No | No | Partial (REST API server) [S9] | No (crate lib n/v) | No | No |
| i18n | Yes (EN, ES) | No | No | No | n/v | n/v | No | No | No |

## 3. Plecost verified facts used above

- 131 registry entries in `plecost/catalog.py` (`_FINDINGS_REGISTRY`), 27 module prefixes. README text still says 120 IDs and 19 modules; counts in README are stale (observation).
- `plecost scan --help` options: targets, user, password, proxy, concurrency, timeout, modules, skip-modules, stealth, aggressive, output, random-user-agent, verify-ssl, force, deep, quiet, verbose, db-url, module-option, lang, brute-force (+defaults, wordlist, combine). No format selector, header, cookie, throttle, scope, fail-on.
- Reporters: `terminal.py`, `json_reporter.py` only.
- No code found for backup-folder or media enumeration (grep on modules).
- `ScanOptions` already carries `passive_only`, `total_timeout`, `module_timeout`, `max_response_bytes`, `allow_private_networks`, `user_agent` that the CLI does not expose (`plecost/models.py:302-338`).
- CVE feed: plecost-db `sync-feed` reads NVD JSON 2.0 feeds; has_exploit/kev come from the feed record (plecost-db README, `plecost_db/mapping.py`).

## 4. Market observations (facts)

- Wordfence CLI is closed to new licences and its Free tier ended 2026-10-14 [S8]. (A web search did not find this notice; the repo README on `main` states it. Treat the README as authoritative.)
- WPScan 4.x added SARIF, JSONL, `--wp-auth`, local DB (Enterprise), backup-folder enumeration, PoC in output, `--exclude-vulns`, resume and retry for password attacks [S1].
- WPProbe's default DB is prebuilt and refreshed every 2 h without any API key; Wordfence v2 API deprecated 2026-03-09 broke `update-db` before v0.10.16 [S6].
- wpsecscan self-reports 294 checks, 12 compliance mappings, 8 merged vuln sources (4 returning data on its own report date), and a PyPI "loss of provenance" warning on 2.9.1 (uploaded without Trusted Publishing) [S9]. Self-described and unverified; treat as a feature-ceiling reference, not as proof.
- WPVulnerability.net exposes counts per source (CVE, EUVD, JVN, Patchstack, WPScan, Wordfence) and a snapshot dated 2026-12-19 [S25].
- Patchstack reports 11,334 new WordPress vulnerabilities in 2025, 91% in plugins [S26].
- Nuclei supports JSONL, Markdown, SARIF and report modules for GitHub/GitLab/Jira/Elastic/Splunk/Mongo [S24].
- CMSeeK's last listed release is from 2020 [S11].

## 5. Gaps in Plecost (judgement), ranked

Ranking = impact for a professional auditor delivering reports, weighted by how much competitor evidence there is and how cheap the fix is. Effort: S = days, M = 1-2 weeks, L = more.

| # | Gap | Impact | Effort | Evidence |
|---|---|---|---|---|
| 1 | Vulnerability data is CVE/NVD-only. Plugin advisories without a CVE (the bulk of plugin issues) are invisible. Add Wordfence Intelligence (free, commercial use allowed, v3 API key) and/or WPVulnerability.net as extra feeds in plecost-db, with the same confidence rules | High: false negatives on the main thing a scanner is for | L (new mapping, dedup vs NVD, terms/attribution review) | WPP uses Wordfence+WPScan [S6]; WSS merges 8 sources [S9]; WPVulnerability aggregates 6 [S25]; Wordfence free for commercial use [S15]; Plecost CLAUDE.md notes NVD stopped CPE enrichment 2026-04-15, so slug mapping is already a weak point |
| 2 | No SARIF/JSONL, no CSV/HTML, and no CI gate (`--fail-on high` exit code). Auditors and pipelines cannot consume or gate on results | High | S for SARIF + `--fail-on` + `--format`; M for HTML report | WPS SARIF+JSONL [S1]; NUC SARIF [S24]; WSS HTML/PDF/CSV/SARIF [S9]; WVS exit codes [S10]; Plecost reporters are JSON only (section 3) |
| 3 | Authenticated inventory via WordPress Application Passwords (authoritative plugin/theme list instead of guessing from the outside). Plecost has `--user/--password` but only for login checks | High for gray-box audits: removes the biggest source of false negatives/positives | M | WPS `--wp-auth` [S1]. (Judgement: the REST `/wp-json/wp/v2/plugins` endpoint with app passwords is the mechanism; not verified in sources) |
| 4 | CLI lacks request-shaping controls: custom headers, cookie, http basic auth, vhost, explicit throttle (ms/rps), scope, follow-redirect, user-agent string, `max-scan-duration`. Some already exist in `ScanOptions` and only need CLI wiring | High for real engagements (WAF, staging behind basic auth, bug-bounty rate limits) | S | WPS options [S23]; WPP/Nuclei [S6][S24]; `models.py:302-338` |
| 5 | Missing enumeration cases: backup folders, config-backup and DB-export wordlists (Plecost checks 6 config names and 2 SQL names), media ID enumeration | Medium: cheap, commonly found in audits | S | WPS `bf`, `cb`, `dbe`, `m` with list files [S18][S1] |
| 6 | No baseline/diff: no way to report only new findings or exclude accepted risks (ticketing flow depends on stable IDs, but there is no suppression file) | Medium-High for recurring audits | M | WPS `--exclude-vulns` [S1]; Nuclei `-rdb` [S24] |
| 7 | Stealth plugin detection without brute force (REST route signatures) and multi-location version checks | Medium: better stealth/precision, fewer requests | M | WPP 5,000+ plugins via REST routes [S6]; WPS `--plugins-version-all` [S18] |
| 8 | Brute-force resilience: resume (`--wordlist-skip`), network retry, xmlrpc multicall flag at CLI level | Medium (only where brute force is in scope) | S | WPS [S22]; Plecost has xmlrpc attacker and `ctx.xmlrpc_multicall_available` |
| 9 | Exploit-likelihood enrichment: EPSS next to KEV for prioritisation; no PoC reference links in output | Medium | S-M | WSS KEV + EPSS [S9]; WPS PoC in output [S1]; Plecost has `has_exploit` only |
| 10 | Server-side file scanning (malware signatures, core/plugin checksums against a local tree). The Free Wordfence CLI is gone, which opens the niche | Medium, but it changes the product from remote scanner to host tool | L | WFC EOL [S8]. Judgement: probably out of scope; remote webshell detection already covers the exposed cases |
| 11 | User-extensible checks (YAML templates) so teams add client-specific checks without forking | Low-Medium | L | Nuclei [S24]; risk: overlaps a framework, ask Dani before building |
| 12 | Push integrations (Jira/GitLab/Slack), daemon/scheduler, compliance mapping (OWASP/ATT&CK tags per finding) | Low for a pure scanner; mapping tags alone are S | S (tags) / L (rest) | WSS [S9]; Nuclei [S24] |

Plecost strengths to keep (no gap): fully local, signed, offline CVE DB; library API; stable finding and remediation IDs; WooCommerce/WP eCommerce modules; supply-chain backdoored-release check; SSRF guard; bulk scanning; i18n; header/TLS/misconfig breadth that WPScan lacks.

README accuracy note (facts): README comparison marks WPScan as no bulk scan, no stealth flag parity etc.; these were not re-verified here and the README still says 120 IDs / 19 modules versus 131 registry entries.

## Sources

- S1 https://api.github.com/repos/wpscanteam/wpscan/releases (v4.0.0, v4.0.1, v4.1.0, v4.2.0, v4.2.1 notes)
- S2 https://github.com/wpscanteam/wpscan (licence, API token, free 25 requests/day)
- S3 https://wpscan.com/pricing/
- S4 https://api.github.com/repos/projectdiscovery/nuclei/releases
- S5 https://api.github.com/repos/Chocapikk/wpprobe/releases
- S6 https://github.com/Chocapikk/wpprobe and https://raw.githubusercontent.com/Chocapikk/wpprobe/main/README.md
- S7 https://github.com/wordfence/wordfence-cli and https://api.github.com/repos/wordfence/wordfence-cli/releases
- S8 https://raw.githubusercontent.com/wordfence/wordfence-cli/main/README.md (lines 4-7: EOL notice)
- S9 https://pypi.org/project/wpsecscan/ (self-described)
- S10 https://docs.rs/crate/wordpress-vulnerable-scanner/1.0.0/source/README.md
- S11 https://github.com/Tuhinshubhra/CMSeeK
- S12 https://github.com/droope/droopescan
- S13 https://sitecheck.sucuri.net/
- S14 https://docs.patchstack.com/patchstack-app/upgrades/vulnerability-database-api (via web search snippet; page fetch returned 404; pricing docs inconsistent)
- S15 https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ and https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ (via web search excerpts)
- S16 https://github.com/projectdiscovery/nuclei-templates/tree/main/http/technologies/wordpress
- S17 https://github.com/wpscanteam/wpscan/wiki/WPScan-User-Documentation (modes: passive, aggressive, mixed)
- S18 https://github.com/wpscanteam/wpscan/blob/master/app/controllers/enumeration/cli_options.rb (read via r.jina.ai)
- S19 https://github.com/projectdiscovery/nuclei-templates/tree/main/http/technologies/wordpress
- S20 https://github.com/wpscanteam/wpscan/wiki/WPScan-User-Documentation (interesting findings, `--random-user-agent` WAF tip)
- S21 https://api.github.com/repos/projectdiscovery/nuclei-templates/git/trees/main?recursive=1 (counted 2026-12-19)
- S22 https://raw.githubusercontent.com/wpscanteam/wpscan/master/app/controllers/password_attack.rb
- S23 https://github.com/wpscanteam/CMSScanner/blob/master/app/controllers/core/cli_options.rb (read via r.jina.ai; project merged into wpscan in 4.0.0 [S1])
- S24 https://docs.projectdiscovery.io/opensource/nuclei/running
- S25 https://www.wpvulnerability.net/ (snapshot response; per-source counts not reproduced because the category labels looked inconsistent)
- S26 https://patchstack.com/whitepaper/state-of-wordpress-security-in-2026/ (via web search snippet)
- WPScan output formatters list (cli, cli_no_color, json, jsonl, sarif): https://api.github.com/repos/wpscanteam/wpscan/contents/app/formatters
