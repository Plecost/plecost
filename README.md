<div align="center">
  <img src="https://avatars.githubusercontent.com/u/275428243?s=200&u=235faecc7c473dc147aa16990cbada030e4703c5&v=4" alt="Plecost" width="120" />

# Plecost

Black-box WordPress security scanner for auditors, pentesters, site owners and CI pipelines: a CLI and an async Python library that finds exposed files, vulnerable plugins and themes, and signs of compromise, without credentials on the target.

[![CI](https://github.com/Plecost/plecost/actions/workflows/ci.yml/badge.svg)](https://github.com/Plecost/plecost/actions)
[![PyPI](https://img.shields.io/pypi/v/plecost.svg)](https://pypi.org/project/plecost/)
[![Python 3.12 to 3.15](https://img.shields.io/badge/python-3.12%20to%203.15-blue.svg)](https://python.org)
[![License: PolyForm Shield](https://img.shields.io/badge/License-PolyForm%20Shield%201.0-lightgrey)](https://polyformproject.org/licenses/shield/1.0.0/)

[Try online](#try-plecost-online) · [Why](#why-plecost) · [Install](#install) · [First scan](#first-scan-in-one-minute) · [Guides](#guides) · [CI](#in-ci) · [Library](#as-a-library) · [REST API server](#rest-api-server) · [Compare](#how-it-compares) · [LLMs](#if-you-are-an-llm-start-here) · [Support](#support)

</div>

<img src="docs/assets/demo.gif" alt="Plecost scanning a vulnerable WordPress lab" width="900">

## Try Plecost online

No install, no terminal: [Astrópalo](https://astropalo.com/en/) runs Plecost for you. Enter your site and get a free analysis in about a minute, in plain language. It is built by the author of Plecost and runs Plecost for its WordPress and WooCommerce checks, alongside 97 checks of SSL/TLS, headers, cookies, DNS and email, GDPR and accessibility. It also keeps watching the site and alerts you when something changes.

<a href="https://astropalo.com/en/"><img src="https://raw.githubusercontent.com/Plecost/plecost/main/docs/assets/astropalo-logo.png" alt="Astrópalo" width="200"></a>

## Why Plecost

A WordPress site is mostly other people's code: a core, a theme and a dozen plugins, each with its own history of vulnerabilities. Most break-ins use a known flaw in an outdated plugin, an exposed `wp-config.php` or backup, or a webshell left by an earlier break-in. You can see all of that from the outside, over HTTP, without a login. Plecost does that check and tells you what it found and how to fix it.

- **Auditors and pentesters**: a scan of one site or a list of sites in minutes, with the evidence URL for every finding and reports in JSON, SARIF or CSV.
- **Site owners and agencies**: run it against your own sites, read the findings in order of severity, follow the remediation text of each one.
- **CI and monitoring**: one command, a SARIF report for GitHub code scanning and an exit code a pipeline can gate on.
- **Developers**: an async Python library with the same engine, progress callbacks and typed results.
- **Platforms and internal teams**: `plecost-server`, a REST API with a typed OpenAPI schema and workers you scale out behind Redis, so other programs can queue scans and read the results ([REST API server](#rest-api-server)).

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

Only scan sites you are authorized to test.

## Install

Python 3.12, 3.13, 3.14 or 3.15. The unit and contract suites pass on each of them, and CI runs the same four.

```bash
pip install plecost                 # SQLite CVE database
pip install "plecost[postgres]"     # adds asyncpg for a PostgreSQL CVE database
pip install "plecost[fast]"         # adds uvloop (used automatically when installed)
pip install "plecost[server]"       # adds plecost-server: REST API and workers (needs Redis 7+)
```

From source (this is version 4.13):

```bash
git clone https://github.com/Plecost/plecost && cd plecost
pip install -e ".[dev]"
```

### Docker

The image `ghcr.io/plecost/plecost` is published for every release and for `main`. It has the complete Python package with every optional dependency (uvloop, the PostgreSQL driver and plecost-server); Redis and PostgreSQL run outside it. It is built on `python:3.13-slim`, and `docker build -t plecost .` builds the same image from a checkout.

The CLI: the entrypoint is `plecost`, so everything after the image name is a normal Plecost command. The volume keeps the CVE database between runs.

```bash
docker run --rm -v "$HOME/.plecost:/root/.plecost" ghcr.io/plecost/plecost update-db
docker run --rm -v "$HOME/.plecost:/root/.plecost" ghcr.io/plecost/plecost scan https://target.example
docker run --rm -v "$HOME/.plecost:/root/.plecost" -v "$PWD:/out" ghcr.io/plecost/plecost \
  scan https://target.example -o /out/report.json
```

The REST API server: the same image with `--entrypoint plecost-server`, one container for the api, one or more for workers, and a Redis.

```bash
export PLECOST_API_TOKEN=$(openssl rand -hex 32) PLECOST_SIGNING_SECRET=$(openssl rand -hex 32)
docker network create plecost
docker run -d --name plecost-redis --network plecost redis:7-alpine
docker run --rm --network plecost -v plecost-db:/root/.plecost ghcr.io/plecost/plecost update-db
docker run -d --name plecost-api --network plecost -p 8000:8000 \
  -e PLECOST_REDIS_URL=redis://plecost-redis:6379/0 -e PLECOST_API_TOKEN -e PLECOST_SIGNING_SECRET \
  --entrypoint plecost-server ghcr.io/plecost/plecost api --host 0.0.0.0
docker run -d --name plecost-worker --network plecost -v plecost-db:/root/.plecost \
  -e PLECOST_REDIS_URL=redis://plecost-redis:6379/0 -e PLECOST_SIGNING_SECRET \
  --entrypoint plecost-server ghcr.io/plecost/plecost worker

curl -s -X POST http://127.0.0.1:8000/v1/scans -H "Authorization: Bearer $PLECOST_API_TOKEN" \
  -H 'Content-Type: application/json' -d '{"url": "https://target.example"}'
```

Start more workers with the same command and another `--name`. Workers refuse private and internal addresses; to scan a site on your own network add `-e PLECOST_ALLOW_PRIVATE_NETWORKS=true` to the worker. For production use a Redis with a password, keep the token and secret out of the shell history, and follow [docs/server.md](docs/server.md) (docker-compose with two workers, Kubernetes notes, security).

## First scan in one minute

```bash
plecost update-db                          # once: downloads the CVE database
plecost scan https://target.example        # fast mode (7 s on the lab site below)
```

Fast mode is the default: it probes the 250 most installed plugins and the 50 most installed themes, and runs every other check. A sample of the report, rendered from a real scan of a deliberately vulnerable lab site (WordPress 6.6.2, 14 vulnerable plugins; trimmed, `...` marks the cuts):

```console
╭────────────────────────────────── Plecost v4.10.0 Scan Report ───────────────────────────────────╮
│ URL: http://localhost:18766                                                                      │
│ Scan ID: 5c2ba140-a8ae-4f06-8881-01ab5d442250                                                    │
│ Timestamp: 2026-12-20T15:56:31.873453                                                            │
│ Duration: 5.72s                                                                                  │
│ WordPress: Yes                                                                                   │
│ WP Version: 6.6.2                                                                                │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
      Summary       
┏━━━━━━━━━━┳━━━━━━━┓
┃ Severity ┃ Count ┃
┡━━━━━━━━━━╇━━━━━━━┩
│ CRITICAL │    34 │
│ HIGH     │    84 │
│ MEDIUM   │   241 │
│ LOW      │    34 │
│ INFO     │    10 │
└──────────┴───────┘
                   Detected Plugins                   
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Slug                       ┃ Version  ┃ Known CVEs ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━┩
│ woocommerce                │ 5.0.0    │         28 │
│ contact-form-7             │ 5.3.1    │          7 │
│ easy-digital-downloads     │ 2.11.5   │         39 │
│ give                       │ 2.10.3   │        111 │
│ wordfence                  │ 7.5.0    │          1 │
│ elementor                  │ 3.1.2    │         48 │
...
Findings
  PC-WSH-100        CRITICAL  PHP file executable in wp-content/uploads
  PC-WSH-100        CRITICAL  PHP file executable in wp-content/uploads
  PC-XMLRPC-005     HIGH      XML-RPC Brute-Force Protection Missing
  PC-XMLRPC-002     HIGH      XML-RPC pingback.ping enabled (DoS amplification)
  PC-WPH-001        MEDIUM    WordPress version is outdated
  PC-HDR-001        MEDIUM    Missing Strict-Transport-Security (HSTS) header
  ...
loginizer 1.6.3 - CVEs: 7
  CVE-2020-27615    CRITICAL  CVSS 9.8  n/a < 1.6.4 (CVE-2020-27615)  fixed in 1.6.4
  CVE-2022-45079    HIGH      CVSS 8.8  Loginizer < 1.7.6 - Cross-Site Request Fo...  fixed in 1.7.6
  CVE-2024-10097    HIGH      CVSS 8.1  Loginizer < 1.9.3 (CVE-2024-10097)  fixed in 1.9.3
  ...
Full details: plecost explain <ID>, -v, or --format json
```

How to read it:

- **Summary**: findings per severity. The default report lists every finding on one line; `--quiet` keeps only HIGH and CRITICAL; `-v` adds live progress and the full detail of each finding (see [output levels](docs/usage.md#output-levels)).
- **Detected plugins and themes**: slug, version, and how many known CVEs match that version.
- **Findings**: one line per finding with its ID, severity and title. CVEs are grouped under the component they affect, with the version that fixes them.
- **Exit code**: 1 if any finding is HIGH or CRITICAL, 0 if not, 3 if the site could not be fully scanned (see [exit codes](#exit-codes)).

Ask about any ID, or get the whole report as data:

```bash
plecost explain PC-WSH-100                           # what it is and how to fix it
plecost scan https://target.example --format json -o report.json
```

An empty report is not a clean bill of health. Check `blocked`, `timed_out`, `errors` and `coverage` in the JSON: a module that failed, was skipped or timed out is listed there.

## Guides

Each guide is short here and complete in [docs/usage.md](docs/usage.md).

### Fast or deep, and how many requests

| Mode | Flag | Plugins / themes probed by name | Requests on the lab site |
|------|------|---------------------------------|--------------------------|
| Fast (default) | - | 250 / 50 most installed | 763 |
| Deep | `--deep` | whole wordlist (about 5,000 / 1,000) | 8,097 |

Deep also sends the POST probe for China Chopper. Tune the volume instead of choosing one of the two:

```bash
plecost scan https://target.example --plugins 500 --themes 100     # top 500 plugins, top 100 themes
plecost scan https://target.example --plugin-list woocommerce,elementor     # or @my-slugs.txt, one slug per line
plecost scan https://target.example --modules fingerprint,plugins,cves --rate-limit 5 --concurrency 4
plecost scan https://target.example --max-duration 120             # partial result after 2 minutes
```

`--rate-limit` is requests per second for the whole scan. After a scan, `requests_by_module` (JSON output, or `-v`) says which module sent how many requests, so you know what to skip. See [Tuning request volume](docs/usage.md#tuning-request-volume).

### Staging, logins and virtual hosts

```bash
PLECOST_HTTP_AUTH='user:pass' plecost scan https://staging.example.com        # Basic auth
plecost scan https://staging.example.com --cookie 'session=abc' -H 'X-Token: xyz'
plecost scan https://203.0.113.10 --vhost www.example.com --no-verify-ssl     # by IP, real Host header
plecost scan https://www.example.com --scope '*.cdn.example.com'              # extra hosts a request may reach
plecost scan https://www.example.com -u admin -p 'secret'                     # authenticated checks
```

Cookies and Basic auth go only to the target host. Details in [Authenticated and staging targets](docs/usage.md#authenticated-and-staging-targets).

### Behind a WAF

If a WAF answers 403 to the probes, coverage is reduced and some checks can be false negatives. Plecost counts the WAF block pages it recognizes and reports `PC-WAF-002` with the number (`waf_blocked_requests` in the JSON). Ask the owner to allow-list your IP, pass an accepted header with `-H`, or slow down with `--rate-limit`. See [Behind a WAF](docs/usage.md#behind-a-waf).

### Many sites

```bash
plecost scan -T urls.txt --format json -o report.json    # one URL per line, # comments allowed
```

### In CI

`--format sarif` plus `--fail-on` is the whole integration:

```bash
plecost update-db
plecost scan https://target.example --format sarif -o plecost.sarif --fail-on high
```

Ready-made GitHub Actions and GitLab jobs, caching the database, and the SARIF rules are in [docs/ci.md](docs/ci.md).

#### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan finished; no finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` (default `high`). Wins over 3 |
| 2 | Bad input: no URL, missing or empty targets file, invalid header, more than 20 targets with `--format sarif` |
| 3 | A target was not fully scanned: it answered 403 to the pre-flight probe, was out of scope or blocked, or `--max-duration` expired |
| 130 | Interrupted with Ctrl-C |

`--fail-on` takes `critical`, `high`, `medium`, `low`, `info` or `none` (never exit 1).

### The CVE database

`plecost update-db` downloads a full snapshot the first time and only the missing daily patches afterwards. `plecost db-status` shows what you have (`--json` for machines). The index is signed (Ed25519) and `update-db` fails closed on a bad or missing signature. SQLite by default, PostgreSQL with `--db-url postgresql+asyncpg://...`. Sources, storage and the signed index: [docs/cve-database.md](docs/cve-database.md).

### Output formats

`--format terminal|json|jsonl|sarif|csv`, with `-o FILE`. With a machine format and no `-o`, stdout holds only the document; progress and warnings go to stderr. Schemas and real samples: [docs/output-formats.md](docs/output-formats.md); full JSON reference: [docs/json-output-format.md](docs/json-output-format.md).

### Finding IDs and `explain`

Every finding has a permanent ID, `PC-<MODULE>-<NNN>` (for example `PC-MCFG-001`, `PC-CVE-<CVE-ID>`), and a remediation ID `REM-<MODULE>-<NNN>`. `plecost explain ID` prints the description, severity and remediation of any of the 137 catalogued IDs; `plecost.get_catalog()` returns the same data.

### Modules and brute force

27 modules (`plecost modules list`). `--modules a,b` runs only those, `--skip-modules a,b` removes some. The table, the webshell detectors and their wordlists are in [docs/modules.md](docs/modules.md). Login brute force is off unless you pass `--brute-force` ([guide](docs/usage.md#brute-force)).

### As a library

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
    result = await Scanner(opts, on_finding=lambda f: print(f.id)).run()
    if result.blocked or result.timed_out:
        print("not fully scanned")
    for f in result.findings:
        print(f.severity.value, f.id, f.title)

asyncio.run(main())
```

`plecost.__all__` exports nine names: `Scanner`, `ScanOptions`, `ScanResult`, `UpdateResult`, `DbStatus`, `db_status`, `update_db`, `CatalogEntry`, `get_catalog`. Everything the CLI can tune is a `ScanOptions` field. Callbacks, credentials, the SSRF guard for scanning as a service and `requests_by_module`: [docs/library.md](docs/library.md); the field table with the CLI flag of each is in [llms.txt](llms.txt).

## Command reference

| Command | What it does |
|---------|--------------|
| `plecost scan [URL]` | Scan one target, or many with `-T FILE` |
| `plecost update-db` | Download and apply CVE database patches |
| `plecost db-status` | Show the local database state (`--json` for machines) |
| `plecost explain ID` | Description, severity and remediation of a finding ID |
| `plecost modules list` | List scan modules and their dependencies |

The `scan` flags, grouped, and the environment variables (`PLECOST_DB_URL`, `PLECOST_HTTP_AUTH`, `GITHUB_TOKEN`, ...): [docs/usage.md](docs/usage.md#scan-options). `plecost scan --help` is always the final word.

## REST API server

`plecost-server` puts Plecost behind an HTTP API for programs that need to ask for scans: you POST a request, poll the scan id, then read the JSON report or a SARIF 2.1.0 document. Scans run on workers pulling from a Redis queue, so you add workers to scan more sites at once. Results are kept for 24 hours by default (`--result-ttl`). It needs Redis 7 or newer (or Valkey).

```bash
pip install "plecost[server]"            # or: docker run --entrypoint plecost-server ghcr.io/plecost/plecost ...
export PLECOST_REDIS_URL=redis://localhost:6379
export PLECOST_SIGNING_SECRET=$(openssl rand -hex 32)   # same on api and workers
export PLECOST_API_TOKEN=$(openssl rand -hex 32)        # at least 32 characters
plecost-server api &                     # http://127.0.0.1:8000
plecost-server worker &                  # run as many as you want
ID=$(curl -s -X POST localhost:8000/v1/scans -H "Authorization: Bearer $PLECOST_API_TOKEN" \
  -H "Content-Type: application/json" -d '{"url": "https://target.example"}' | jq -r .id)
curl -s -H "Authorization: Bearer $PLECOST_API_TOKEN" localhost:8000/v1/scans/$ID | jq .status
curl -s -H "Authorization: Bearer $PLECOST_API_TOKEN" localhost:8000/v1/scans/$ID/sarif -o plecost.sarif
```

Endpoints: `POST /v1/scans`, `GET /v1/scans/{id}`, `GET /v1/scans/{id}/sarif`, `DELETE /v1/scans/{id}` (cancel), `DELETE /v1/scans/{id}/result` (purge a finished scan's stored result; `--result-ttl` sets how long results stay in Redis), `GET /v1/stats` and `GET /healthz` (no token). Full guide with every flag, request field, status, a docker-compose file with two workers, Kubernetes notes and security advice: [docs/server.md](docs/server.md).

License note: the server has its own license ([plecost/server/LICENSE](plecost/server/LICENSE)). It is free only for an organization running it on its own infrastructure, with its own staff, to scan its own sites. A consultancy installing it at a client, or running it for its clients, needs a commercial license even if it charges nothing; for audits, use the CLI.

## How it compares

Plecost against WPScan, Nuclei and WPProbe on three local lab sites, measured on 2026-12-19 and 2026-12-20 with every tool run serially at its default settings and no brute force. WPScan ran without an API token. The lab has a WordPress with 14 deliberately vulnerable plugins and 5 planted webshells (DVWP), and a clean WordPress 7.2.

| | Plecost fast / deep | WPScan (no token) | Nuclei `wordpress` | WPProbe stealthy / bruteforce |
|---|---|---|---|---|
| Vulnerable plugins found, of 14 | 13 / 14 | 0 (9 in enum mode, stopped at 20 min) | 12 | 4 / 13 |
| Plugins with exact version | 13 / 14 | 0 (9 in enum mode) | 11 | 3 / 12 |
| CVE recall, of 382 confirmed | 88.2% / 99.0% | none, needs an API token | 1.0% | not scored / 57.3% |
| CVE precision | 100% (a) | none | 100% | not scored / 99.5% |
| Webshells found, of 5 planted (b) | 5 / 5 | 0 | 0 | 0 / 0 |
| False vulnerabilities on the clean site | 0 / 0 | 0 | 0 | 0 / 0 |
| Plugins reported that are not installed | 0 / 0 | 0 | 0 | 0 / 19 |
| Requests on the vulnerable site | 763 / 8,097 | 35 (64,522 in enum mode) | 2,252 | 13 / 21,807 |
| Needs an API token for vulnerability data | No | Yes | No | No |
| Output formats (from each tool's help) | terminal, JSON, JSONL, SARIF, CSV | CLI, JSON | JSONL, SARIF, Markdown | CSV, JSON |

(a) On CVE ids. Plecost also reports 15 to 16 WPVulnerability advisories that have no CVE id yet; counting them as errors gives 96%.

(b) After the benchmark, the lab's sixth fixture, a backdoor in `mu-plugins`, was made a working one: Plecost deep finds it by proving code execution (PC-WSH-150, 6 of 6); fast mode does not probe `mu-plugins` (5 of 6). The other tools were not re-run against it.

Plecost sends more requests than WPProbe stealthy and WPScan default, finds no users on the vulnerable site (no tool does), and exits 1 on a default WordPress because XML-RPC is open. Method, raw output and caveats: [competitors-2-2026-12-19](tools/bench-results/competitors-2-2026-12-19/README.md), [cve-scoring-2026-12-19](tools/bench-results/cve-scoring-2026-12-19/README.md) and [release-candidate-2026-12-20](tools/bench-results/release-candidate-2026-12-20/README.md). Memory use, measured once: peak RSS 81 MB for a fast scan and 84 MB for a deep scan against a real local WordPress ([details](tools/bench-results/rss-real-wordpress-2026-12-19.md)).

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

## Contributors

- Daniel Alfocea: author and maintainer.
- Fran: collaborator (ffranz@mrlooquer.com).

## License

The code under `plecost/server/` (plecost-server) has its own license: see [plecost/server/LICENSE](plecost/server/LICENSE).

Plecost is distributed under the [PolyForm Shield License 1.0.0](https://polyformproject.org/licenses/shield/1.0.0/). The [LICENSE](LICENSE) file is the binding text; this is a plain-language summary only.

**Free:**
- personal use;
- internal use by any company, including auditing its own sites;
- security professionals and consultancies using Plecost as a tool in paid audits and pentests for their clients (they sell their work, not Plecost);
- research and education;
- redistribution with the license and notices.

**Needs a commercial license:**
- offering Plecost, or a product built on it, as a scanning product or service (SaaS, managed scanning, hosted API);
- `plecost-server` (the REST API and its workers) has its own license: free only for an organization that runs it on its own infrastructure, with its own staff, to scan its own sites. A consultancy installing it at a client, or running it for its clients, needs a commercial license even if it charges nothing for the service; for audits, use the CLI;
- selling it or bundling it into a commercial product;
- using the plecost-db vulnerability data (the published release files: `index.json`, `full.json`, patches) to feed another scanner, API, feed or database.

For commercial licensing: **daniel@danielalfocea.com**
