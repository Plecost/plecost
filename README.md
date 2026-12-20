<div align="center">
  <img src="https://avatars.githubusercontent.com/u/275428243?s=200&u=235faecc7c473dc147aa16990cbada030e4703c5&v=4" alt="Plecost" width="120" />

# Plecost

Black-box WordPress security scanner: a CLI and an async Python library that finds exposed files, vulnerable plugins and themes, and signs of compromise, without credentials on the target.

[![CI](https://github.com/Plecost/plecost/actions/workflows/ci.yml/badge.svg)](https://github.com/Plecost/plecost/actions)
[![PyPI](https://img.shields.io/pypi/v/plecost.svg)](https://pypi.org/project/plecost/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://python.org)
[![License: PolyForm Shield](https://img.shields.io/badge/License-PolyForm%20Shield%201.0-lightgrey)](https://polyformproject.org/licenses/shield/1.0.0/)

[Install](#install) · [First run](#first-run) · [CI](#run-it-in-ci) · [Modules](#scan-modules) · [CVE database](#cve-database) · [Library](#use-it-as-a-library) · [Compare](#how-plecost-compares) · [LLMs](#if-you-are-an-llm-start-here) · [Support](#support)

</div>

## What it does, and what it does not

It does:

- Fingerprint WordPress core, plugins and themes, then match what it found against a local CVE database (NVD, WPVulnerability, CISA KEV, EPSS).
- Check for exposed `wp-config.php` copies, database dumps and backup folders, directory listing, debug output, missing security headers, TLS problems, XML-RPC and REST API exposure.
- Enumerate users (REST API, author archives, sitemaps, RSS, oEmbed, HTML links).
- Look for webshells, files dropped by documented malware campaigns, card skimmers and known backdoored plugin releases.
- Emit terminal, JSON, JSONL, SARIF 2.1.0 or CSV, and return exit codes a pipeline can act on.
- Run as a library with progress callbacks. Pure asyncio, no threads.

It does not:

- Exploit anything. Webshell and malware checks are GET existence probes confirmed by content. The one POST probe (a nonce echoed by a PHP file in `mu-plugins`, to confirm China Chopper) only runs with `--deep`, and the CLI prints a warning when you use it.
- Read the server's files. It only sees what the target answers over HTTP, so a clean report is not proof of a clean site.
- Guess passwords unless you ask: brute force needs `--brute-force`; `--aggressive` never turns it on.
- Replace a review of the server itself (file integrity, logs, PHP configuration).

Network access outside the target: `update-db` downloads from GitHub, EPSS and CISA. A scan queries `api.wordpress.org` for the closed-plugin check (plugin slugs only, never the target host) and, in authenticated scans, for core checksums. The closed-plugin check can be turned off with `--module-option plugins:wporg_check=false`.

## Install

Python 3.12 or newer.

```bash
pip install plecost                 # SQLite CVE database
pip install "plecost[postgres]"     # adds asyncpg for a PostgreSQL CVE database
pip install "plecost[fast]"         # adds uvloop (used automatically when installed)
```

From source:

```bash
git clone https://github.com/Plecost/plecost && cd plecost
pip install -e ".[dev]"
```

The CVE database is a separate download, once, then kept current with `plecost update-db` (see [CVE database](#cve-database)).

## First run

```bash
plecost update-db
plecost scan https://target.example -v
```

Fast mode is the default: the 150 most installed plugins and 50 most installed themes are probed. `--deep` probes the whole wordlist (4750+ plugins, 900+ themes) and enables the active webshell confirmation.

The output below is real, from `plecost scan https://example.com --modules fingerprint,misconfigs` against a mocked site that serves a generator tag and a readable `wp-config.php` (header and detail panels trimmed):

```console
      Summary
┏━━━━━━━━━━┳━━━━━━━┓
┃ Severity ┃ Count ┃
┡━━━━━━━━━━╇━━━━━━━┩
│ CRITICAL │     1 │
│ HIGH     │     0 │
│ MEDIUM   │     0 │
│ LOW      │     1 │
│ INFO     │     0 │
└──────────┴───────┘
┏━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┓
┃ ID          ┃ Severity ┃ Title                               ┃ Module      ┃
┡━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━┩
│ PC-MCFG-001 │ CRITICAL │ wp-config.php is publicly           │ misconfigs  │
│             │          │ accessible                          │             │
│ PC-WP-001   │ LOW      │ WordPress version disclosed via     │ fingerprint │
│             │          │ meta generator tag                  │             │
└─────────────┴──────────┴─────────────────────────────────────┴─────────────┘
```

The command exits 1 because of the CRITICAL finding (see [exit codes](#exit-codes)). Ask about any ID:

```bash
plecost explain PC-MCFG-001
```

More examples:

```bash
plecost scan https://target.example --deep -v          # full wordlist
plecost scan https://target.example --force            # scan even if WordPress is not detected
plecost scan -T urls.txt --format json -o report.json  # many targets, one file
plecost scan https://target.example --quiet            # terminal shows only HIGH and CRITICAL
plecost scan https://target.example --modules fingerprint,plugins,cves
plecost scan https://target.example --skip-modules ssl_tls,webshells
```

## Docker

```bash
docker build -t plecost .
docker run --rm -v "$HOME/.plecost:/root/.plecost" plecost update-db
docker run --rm -v "$HOME/.plecost:/root/.plecost" plecost scan https://target.example
```

The entrypoint is `plecost`, so everything after the image name is a normal Plecost command. The volume keeps the CVE database between runs.

## Run it in CI

`--format sarif` plus `--fail-on` is the whole integration. Ready-made GitHub Actions and GitLab jobs are in [docs/ci.md](docs/ci.md).

```bash
plecost update-db
plecost scan https://target.example --format sarif -o plecost.sarif --fail-on high
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan finished; no finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` (default `high`). Wins over 3 |
| 2 | Bad input: no URL, missing or empty targets file, invalid header, more than 20 targets with `--format sarif` |
| 3 | A target was not fully scanned: it answered 403 to the pre-flight probe, was out of scope or blocked, or `--max-duration` expired |
| 130 | Interrupted with Ctrl-C |

`--fail-on` takes `critical`, `high`, `medium`, `low`, `info` or `none` (never exit 1).

## Command reference

| Command | What it does |
|---------|--------------|
| `plecost scan [URL]` | Scan one target, or many with `-T FILE` (one URL per line, `#` comments allowed) |
| `plecost update-db` | Download and apply CVE database patches |
| `plecost db-status` | Show the local database state (`--json` for machines) |
| `plecost explain ID` | Description, severity and remediation of a finding ID |
| `plecost modules list` | List scan modules and their dependencies |

`plecost explain` covers a catalog of 135 finding IDs (`len(plecost.get_catalog())`).

### `scan` options

| Group | Flags |
|-------|-------|
| Target | `URL`, `-T/--targets`, `--force`, `--scope`, `--vhost` |
| Output | `--format terminal\|json\|jsonl\|sarif\|csv`, `-o/--output`, `--quiet`, `-v/--verbose`, `-L/--lang` |
| Exit status | `--fail-on` |
| Depth | `--deep`, `--modules`, `--skip-modules`, `--module-option MODULE:KEY=VALUE`, `--max-duration` |
| Wordlists | `--plugins N`, `--themes N`, `--plugin-list a,b\|@FILE`, `--theme-list a,b\|@FILE` (see [Tuning request volume](#tuning-request-volume)) |
| Pace | `--concurrency` (default 10), `--timeout` (default 10 s), `--rate-limit` (requests per second), `--stealth`, `--aggressive` (concurrency 50) |
| Request shaping | `-H/--header "Name: value"` (repeatable), `--cookie`, `--http-auth USER:PASS`, `--user-agent`, `--random-user-agent`, `--proxy`, `--verify-ssl/--no-verify-ssl`, `--follow-redirects/--no-follow-redirects` |
| Authenticated scan | `-u/--user`, `-p/--password` |
| Brute force | `--brute-force`, `--brute-force-defaults`, `--brute-force-wordlist`, `--brute-force-combine`, `--brute-force-resume`, `--brute-force-multicall` |
| CVE database | `--db-url` |

Request shaping notes:

- `--cookie` is sent only to the target host. `--http-auth` and `user:pass@` in the URL become a Basic `Authorization` header that is kept only on requests to the target; any other `Authorization` header is dropped on anonymous probes.
- `--vhost` sets the `Host` header for the target (to scan by IP behind a virtual host).
- `--scope "*.cdn.example.com,static.example.com"` adds hosts that requests may reach; with it set, a request outside the target and the list is refused.
- `--rate-limit` is a ceiling for the whole scan, all modules combined.
- Headers with CR/LF/NUL, invalid names, `Content-Length`, `Transfer-Encoding` or `Connection` are rejected with exit 2.

### Tuning request volume

Every knob below is a `ScanOptions` field too, so the library and the CLI do the same thing.

| Goal | CLI | Library (`ScanOptions(...)`) |
|------|-----|------------------------------|
| Probe the N most installed plugins / themes (N >= 0, fast and deep) | `--plugins N`, `--themes N` | `plugin_wordlist_size=N`, `theme_wordlist_size=N` |
| Probe exactly these slugs, in this order, instead of the wordlist | `--plugin-list a,b` or `@file`, `--theme-list ...` | `plugin_slugs=["a", "b"]`, `theme_slugs=[...]` |
| Run only some modules | `--modules a,b`, `--skip-modules a,b` | `modules=[...]`, `skip_modules=[...]` |
| Cap the request rate (all modules) | `--rate-limit 5` | `rate_limit=5.0` |
| Parallel requests | `--concurrency N` | `concurrency=N` |
| Stop after N seconds, partial result | `--max-duration N` | `total_timeout=N` |
| Module settings | `--module-option plugins:wporg_check=false` | `module_options={"plugins": {"wporg_check": "false"}}` |

Slugs are validated (letters, digits, `.`, `_`, `-`); a bad slug exits 2 on the CLI and raises `ValueError` in the library. `@file` holds one slug per line, `#` comments allowed. Explicit slugs work even when the CVE database is missing; passive detection still runs.

Worked example, a deep scan of 3 plugins at 5 requests per second:

```bash
plecost scan https://target.example --deep --plugins 3 --rate-limit 5 --modules fingerprint,plugins --format json
```

```python
opts = ScanOptions(url="https://target.example", deep=True, plugin_wordlist_size=3,
                   rate_limit=5.0, modules=["fingerprint", "plugins"])
result = await Scanner(opts).run()
print(result.requests_by_module)   # e.g. {"pre-flight": 1, "fingerprint": 4, "plugins": 12}
```

`requests_by_module` counts every request sent to the target, per module (each redirect hop counts; the `core` key is traffic outside any module). The values add up to the total. It is in the JSON output, and `-v` prints it after the scan. WordPress.org lookups made by the plugins module are not counted, they do not go to the target.

### Environment variables

| Variable | Used by |
|----------|---------|
| `PLECOST_DB_URL` | `scan`, `update-db`, `db-status` |
| `PLECOST_TIMEOUT` | `scan` |
| `PLECOST_OUTPUT` | `scan` |
| `PLECOST_LANG` | all commands (`en`, `es`) |
| `PLECOST_HTTP_AUTH` | `scan` (`USER:PASS`) |
| `GITHUB_TOKEN` | `update-db` (avoids download rate limits) |
| `PLECOST_DB_ALLOW_UNSIGNED` | `update-db` (see [signed index](#signed-index)) |

## Output formats

| Format | Use it for | Stdout when no `-o` |
|--------|-----------|---------------------|
| `terminal` | People (default). With `-o`, also saves JSON | Rich report |
| `json` | Scripts. One object for one target, an array for several | Document |
| `jsonl` | Streams and log pipelines: one compact object per target per line | Document |
| `sarif` | GitHub code scanning and other SARIF viewers (SARIF 2.1.0) | Document |
| `csv` | Spreadsheets: one row per finding | Document |

With a non-terminal format and no `-o`, stdout contains only the document; progress and warnings go to stderr. Field-by-field schemas, a real sample of each format and the SARIF limits are in [docs/output-formats.md](docs/output-formats.md). The full JSON reference is [docs/json-output-format.md](docs/json-output-format.md).

SARIF notes: one run per fully scanned target, at most 20 targets per file (GitHub rejects more; the CLI exits 2 before scanning), and targets that were not fully scanned produce no run so an empty run cannot close their open alerts.

## Scan modules

`plecost modules list` prints this table from the code. A module runs after the ones it depends on; independent modules run concurrently. `--modules a,b` runs only those, `--skip-modules a,b` removes some.

| Module | Depends on | What it does |
|--------|-----------|--------------|
| `fingerprint` | - | WordPress version, 9 methods |
| `waf` | - | WAF/CDN detection |
| `plugins` | fingerprint | Plugin enumeration: passive, wordlist, and REST namespaces (a plugin that hides its directory still advertises its `/wp-json/<namespace>`); flags plugins closed on wordpress.org (`wporg_status`) |
| `themes` | fingerprint | Theme enumeration |
| `users` | fingerprint | User enumeration: REST API, author archives, sitemaps, RSS, oEmbed, HTML |
| `xmlrpc` | fingerprint | XML-RPC exposure (pingback, multicall) |
| `rest_api` | fingerprint | REST API exposure and misconfigurations |
| `misconfigs` | fingerprint | Exposed sensitive files (`wp-config.php` copies, logs, installers) |
| `directory_listing` | fingerprint | Open directory listing |
| `http_headers` | fingerprint | Missing security headers |
| `ssl_tls` | fingerprint | TLS configuration |
| `debug_exposure` | fingerprint | Debug mode and PHP exposure |
| `content_analysis` | fingerprint | Card skimmers and hardcoded secrets in served pages |
| `auth` | fingerprint | Authenticated checks (needs `--user` and `--password`) |
| `cves` | plugins, themes | Match what was found against the CVE database |
| `supply_chain` | - | Known backdoored plugin releases (`PC-SUP-001`), from `plecost/data/compromised_versions.json` |
| `woocommerce` | fingerprint | WooCommerce detection, configuration, API exposure |
| `wp_ecommerce` | fingerprint | WP eCommerce detection and checks |
| `magecart` | fingerprint, woocommerce, wp_ecommerce | Card-skimming scripts on checkout pages |
| `webshells` | - | Webshells and backdoors in `wp-content`; malware-campaign artifacts (`PC-MAL-001`) |
| `brute_force` | users | Login brute force against `wp-login.php` (only with `--brute-force`) |
| `brute` | - | Login brute force over XML-RPC (only with `--brute-force`) |
| `timthumb` | - | TimThumb script (known RCE vector) |
| `emergency_scripts` | - | Emergency admin scripts (authentication bypass risk) |
| `wp_hardening` | - | WordPress version against the latest known release |
| `backups` | fingerprint | Exposed `wp-config` copies, database dumps and backup folders (`PC-BKP-*`) |
| `media` | fingerprint | Media library listed through the REST API (`PC-MED-001`) |

A module that failed, was skipped or timed out is recorded in the result's `coverage` and `errors`, so an empty report is distinguishable from an incomplete scan.

Module options: `--module-option MODULE:KEY=VALUE`, repeatable. Examples used by the code: `plugins:wporg_check=false`, `webshells:wordlist=extended`.

### Webshells and malware

Detectors (`webshells` module): known webshell paths, files dropped by documented malware campaigns, PHP in `wp-content/uploads`, PHP in `wp-content/mu-plugins`, response fingerprints, and fake-plugin REST routes. With `--user`/`--password` it also compares core files with the checksums from `api.wordpress.org`. All of them are GET existence probes confirmed by content. China Chopper answers `200` with an empty body, so a GET cannot prove it; only with `--deep` does Plecost send a POST nonce probe, and it reports only if the nonce comes back from PHP execution. Wordlist sizes: 147 paths in fast mode, 294 with `--deep`, 523 with `--module-option webshells:wordlist=extended`.

### Brute force

Off unless you pass `--brute-force`. It needs usernames found by the `users` module.

```bash
plecost scan https://target.example --brute-force --brute-force-defaults
plecost scan https://target.example --brute-force --brute-force-wordlist passwords.txt --brute-force-combine
plecost scan https://target.example --brute-force --brute-force-defaults --brute-force-resume state.json
```

- `--brute-force-defaults` uses the built-in list, `--brute-force-wordlist` an external file, `--brute-force-combine` both.
- `--brute-force-resume FILE` writes progress to a JSON state file and continues from it on the next run.
- `--brute-force-multicall` uses XML-RPC `system.multicall`, and only takes effect when the detected WordPress version is below 4.4; newer versions reject later logins in the same request.
- Rate limiting by the target is detected and reported as its own finding (`PC-BRU-007`).

Only run it against sites you are authorized to test.

## CVE database

Scans correlate software against a local database. Download it once, then update.

```bash
plecost update-db        # first run: full snapshot; later runs: only the missing daily patches
plecost db-status        # vulnerabilities, last patch date, checksum (--json for machines)
```

- **Sources** (built by the sibling repo [plecost-db](https://github.com/Plecost/plecost-db)): NVD feeds, [WPVulnerability](https://www.wpvulnerability.net/) (CC0), and CISA KEV. `update-db` itself adds EPSS scores from FIRST. Findings carry `cve_id`, `cvss`, `kev`, `epss`, `has_exploit`, `exploit_refs` (public exploit references, at most 5), `affected_range` and `fixed_version`.
- **Storage**: SQLite at `~/.plecost/db/plecost.db`, or PostgreSQL with `--db-url postgresql+asyncpg://...` (install `plecost[postgres]`). The PostgreSQL engine disables prepared statements, so it works through PgBouncer in transaction mode.
- **Database URL**: `--db-url` or `PLECOST_DB_URL` on `scan`, `update-db` and `db-status`.
- **Rate limits**: set `GITHUB_TOKEN` to avoid GitHub download limits.

### Signed index

`update-db` verifies `index.json.sig` (Ed25519, public keys pinned in `plecost/database/signing.py`) and fails closed: an invalid signature always fails the update. A missing signature fails too, unless you pass `--allow-unsigned` (or set `PLECOST_DB_ALLOW_UNSIGNED=1`).

### Scan completeness

If the database is missing or empty, the scan still runs and `cve_status` in the result is `unavailable` or `empty` (with `cve_error`). Library users can set `ScanOptions(require_cve_db=True)` to raise instead. `cve_db_date` records the last patch applied.

## SSRF guard

`ScanOptions(allow_private_networks=False)` refuses private, loopback and link-local destinations at connect time, on every redirect hop; a refusal is recorded as a `pre-flight` error of kind `blocked`. The CLI keeps the default (`True`), because scanning internal sites is a normal use. In this mode environment proxies are ignored. If you expose Plecost to untrusted users (scanning as a service), set it to `False` and read the `allow_private_networks` docstring in `plecost/models.py`.

## Use it as a library

`plecost.__all__` exports nine names: `Scanner`, `ScanOptions`, `ScanResult`, `UpdateResult`, `DbStatus`, `db_status`, `update_db`, `CatalogEntry`, `get_catalog`.

```python
import asyncio
from plecost import Scanner, ScanOptions, update_db

async def main() -> None:
    await update_db("sqlite+aiosqlite:////tmp/plecost.db")
    opts = ScanOptions(
        url="https://target.example",
        db_url="sqlite+aiosqlite:////tmp/plecost.db",
        modules=["fingerprint", "plugins", "cves"],  # None = all
    )
    result = await Scanner(opts).run()
    if result.blocked or result.timed_out:
        print("not fully scanned")
    for f in result.findings:
        print(f.severity.value, f.id, f.title)

asyncio.run(main())
```

Notes:

- `Scanner(opts).run()` returns a `ScanResult`; `Scanner(opts).run_many([urls])` scans several targets in turn.
- Credentials are `ScanOptions(credentials=(user, password))`. Passing `user=`/`password=` raises `TypeError`.
- `ScanOptions` field order is API: new fields are appended with defaults. Library use is silent unless you pass callbacks.
- Tune volume with `plugin_wordlist_size`, `plugin_slugs`, `rate_limit`, `total_timeout` and friends; read `result.requests_by_module`. Table in [Tuning request volume](#tuning-request-volume), full field list in [docs/library.md](docs/library.md).
- `result.to_dict()` and `result.to_json(path)` give the scan result as JSON (the CLI adds `findings_by_category`).
- The library starts no threads. If you use the Rich `VerboseDisplay`, wrap `asyncio.run()` in `try/finally` and call `display.stop()`.

Progress callbacks, all optional:

```python
Scanner(
    opts,
    on_module_start=lambda name: print("start", name),
    on_module_done=lambda name: print("done", name),
    on_finding=lambda f: print(f.id),
    on_module_progress=lambda name, current, total: None,  # wordlist scans
)
```

`get_catalog()` returns the 135 finding IDs with their text, the same data `plecost explain` shows.

## Languages

Output text is available in English and Spanish: `--lang es`, `PLECOST_LANG=es`, or the system locale; English is the fallback. Finding IDs and JSON field names do not change.

## How Plecost compares

Measured on 2026-12-19 against three local lab targets, every tool run serially with default settings and no brute force. Full method, raw output and caveats: [competitors-2-2026-12-19](tools/bench-results/competitors-2-2026-12-19/README.md) and [cve-scoring-2026-12-19](tools/bench-results/cve-scoring-2026-12-19/README.md).

- **DVWP**: WordPress 6.6.2 with 14 deliberately vulnerable plugins and 5 planted webshells.
- **Clean**: WordPress 7.2 with 4 up-to-date plugins. Any vulnerability reported here is a false positive.
- **WAF**: the clean site behind ModSecurity (OWASP CRS 4, paranoia 1) and a proxy cache.

WPScan ran without an API token, so it reports no vulnerabilities by design; its enumeration mode was stopped at 20 minutes on every target.

### Vulnerable site (DVWP)

| | Plecost fast | Plecost deep | WPScan default | WPScan enum (20 min cap) | Nuclei `wordpress` | WPProbe stealthy | WPProbe bruteforce |
|---|---|---|---|---|---|---|---|
| Plugins found (of 14) | 13 | **14** | 0 | 9 | 12 | 4 | 13 |
| Exact versions | 13 | **14** | - | 9 | 11 | 3 | 12 |
| Plugins reported that are not installed | **0** | **0** | 0 | 0 | 0 | 0 | 19 |
| Webshells found (of 5) | **5** | **5** | 0 | 0 | 0 | 0 | 0 |
| Requests | 663 | 8,093 | 35 | 64,522 | 2,252 | 13 | 21,807 |
| Time | 4.8 s | 45.5 s | 2.0 s | 1200 s | 30.0 s | 0.9 s | 434 s |

### CVE accuracy on DVWP

Every reported CVE was checked against the installed version using WPVulnerability and NVD as independent ground truth (382 CVEs truly affect the installed components).

| | Correct | False | Missed | Precision | Recall |
|---|---|---|---|---|---|
| Plecost deep | 333 | 1 | 49 | 99.7% | **87.2%** |
| Plecost fast | 297 | 1 | 85 | 99.7% | 77.7% |
| WPProbe bruteforce | 219 | 1 | 163 | 99.5% | 57.3% |
| Nuclei `wordpress` | 4 | 0 | 378 | 100% | 1.0% |

### Clean site and the same site behind a WAF

| | Plecost fast | Plecost deep | WPScan default | WPScan enum | Nuclei `wordpress` | WPProbe stealthy | WPProbe bruteforce |
|---|---|---|---|---|---|---|---|
| False vulnerabilities (clean) | **0** | **0** | 0 | 0 | 0 | 0 | 0 |
| Plugins found (of 4) | 4 | 4 | 0 | 3 | 3 | 2 | 4 |
| Core version identified | Yes | Yes | No | No | Yes | No | No |
| Plugins reported that are not installed, behind the WAF | **0** | **0** | 0 | 7 | 0 | 2 | 1 |

Behind the WAF, ModSecurity denied 83 Plecost requests in fast mode. Plecost counts those blocks and reports them as `PC-WAF-002`, so a reader knows coverage was reduced (verified against the real CRS 403 page: 93 of 93 counted, and 0 false counts on an nginx origin without a WAF).

### Where Plecost is weaker

- Request volume: deep mode sends about 8,000 to 11,000 requests per site. Fast mode (about 660 to 1,030) is close to Nuclei; WPProbe stealthy and WPScan default send a few dozen but find far less.
- Users: none of the 4 users on DVWP was found by any tool, Plecost included. On the clean site Plecost and Nuclei find `admin`.
- The clean site exits with code 1 under the default `--fail-on` because XML-RPC is open (3 HIGH findings of a default install).


Resource use, measured once (n=1) against a real local WordPress 6.6: peak RSS 81 MB for a fast scan and 84 MB for a deep scan, 61 MB of it import baseline. Details and caveats in [tools/bench-results/rss-real-wordpress-2026-12-19.md](tools/bench-results/rss-real-wordpress-2026-12-19.md).

## If you are an LLM, start here

Read [llms.txt](llms.txt): install, run, read the outputs, use as a library, exit codes, finding IDs and common pitfalls, in one page.

## Development

```bash
pip install -e ".[dev]"
.venv/bin/python -m pytest tests/unit tests/integration tests/contract tests/property -v
make check PYTHON=.venv/bin/python     # mypy --strict plus ruff
```

A local vulnerable WordPress for functional tests lives in `tests/dvwp`; `PLECOST_FUNCTIONAL_TESTS=1 pytest tests/functional/` runs against it. PostgreSQL tests run only when `PLECOST_TEST_PG_URL` points at a throwaway database.

## Support

Need help securing your WordPress sites, or bringing Plecost into your security process? Consulting and professional support: [LinkedIn](https://www.linkedin.com/in/garciagarciadaniel/)

## Who's Using Plecost in Production

Plecost runs inside commercial products, under a commercial license:

<table>
  <tr>
    <td align="center" width="260">
      <a href="https://astropalo.com/">
          <img src="https://raw.githubusercontent.com/Plecost/plecost/main/docs/assets/astropalo-logo.png" alt="Astrópalo" width="200">
      </a>
      <br>
      <sub>Cybersecurity and continuous web compliance<br>monitoring (ENS, LSSI, GDPR, accessibility)</sub>
    </td>
  </tr>
</table>

Companies running Plecost in production are listed here at their own request. Publishing your security stack is a disclosure decision, and many organizations prefer not to make it — so this list is shorter than reality by design.

Running Plecost in production and want your logo here? **daniel@danielalfocea.com**


## License

Plecost is distributed under the [PolyForm Shield License 1.0.0](https://polyformproject.org/licenses/shield/1.0.0/). The [LICENSE](LICENSE) file is the binding text; this is a plain-language summary only.

**Free:**
- personal use;
- internal use by any company, including auditing its own sites;
- security professionals and consultancies using Plecost as a tool in paid audits and pentests for their clients (they sell their work, not Plecost);
- research and education;
- redistribution with the license and notices.

**Needs a commercial license:**
- offering Plecost, or a product built on it, as a scanning product or service (SaaS, managed scanning, hosted API);
- selling it or bundling it into a commercial product;
- using the plecost-db vulnerability data (the published release files: `index.json`, `full.json`, patches) to feed another scanner, API, feed or database.

For commercial licensing: **daniel@danielalfocea.com**

### Commercial Licensees

Organizations currently holding a commercial license for Plecost:

| Organization | Product |
|---|---|
| [Astrópalo](https://astropalo.com/) | Cybersecurity and web compliance monitoring (ENS, LSSI, GDPR, accessibility) |
