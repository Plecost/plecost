# Plecost usage guide

Guides from the first scan to the details. The short version is in the [README](../README.md); every flag below exists in `plecost scan --help`. Only scan sites you are authorized to test.

Contents: [Output levels](#output-levels) · [Fast and deep](#fast-and-deep) · [Tuning request volume](#tuning-request-volume) · [Authenticated and staging targets](#authenticated-and-staging-targets) · [Behind a WAF](#behind-a-waf) · [Many targets](#many-targets) · [Brute force](#brute-force) · [Scan options](#scan-options) · [Environment variables](#environment-variables) · [Languages](#languages)

## Output levels

The terminal report has three levels:

| Flag | What you get |
|------|--------------|
| (none) | Compact report: header, severity summary, detected plugins and themes, then one line per finding. CVEs are grouped under the plugin, theme or core they affect, one line each, with the fixed version when the database knows it. The footer points to `plecost explain <ID>`, `-v` and `--format json` |
| `--quiet` | The same compact layout, but only HIGH and CRITICAL findings |
| `-v`, `--verbose` | Live module progress while the scan runs, and the full detail panels per finding (description, remediation, evidence); `requests_by_module` is printed after the scan |

Machine formats (`--format json|jsonl|sarif|csv`) always contain every finding; `--quiet` only changes the terminal. See [output-formats.md](output-formats.md).

## Fast and deep

| Mode | Flag | Plugins probed by name | Themes probed by name | Webshell paths | POST probe |
|------|------|------------------------|-----------------------|----------------|------------|
| Fast (default) | - | 250 most installed | 50 most installed | 147 | No |
| Deep | `--deep` | whole wordlist (about 5,000) | whole wordlist (about 1,000) | 294 | Yes |

Plugins and themes that the page itself names, and plugins that advertise a `/wp-json/<namespace>`, are found in both modes. Fast mode can miss a plugin that is outside the top 250, does not name itself in the page and has no REST namespace (wpDiscuz in the lab). Measured on the lab site: fast found 13 of 14 vulnerable plugins in 7.0 s and 763 requests, deep found 14 of 14 in 45.1 s and 8,097 requests ([release-candidate-2026-12-20](../tools/bench-results/release-candidate-2026-12-20/README.md)).

`--deep` also enables the one POST request Plecost can send: a nonce probe to a PHP file in `mu-plugins`, to confirm a China Chopper webshell. The CLI prints a warning when you use it.

## Tuning request volume

Every knob is a `ScanOptions` field too, so the library and the CLI do the same thing.

| Goal | CLI | Library (`ScanOptions(...)`) |
|------|-----|------------------------------|
| Probe the N most installed plugins / themes (N >= 0, fast and deep) | `--plugins N`, `--themes N` | `plugin_wordlist_size=N`, `theme_wordlist_size=N` |
| Probe exactly these slugs, in this order, instead of the wordlist | `--plugin-list a,b` or `@file`, `--theme-list ...` | `plugin_slugs=["a", "b"]`, `theme_slugs=[...]` |
| Run only some modules | `--modules a,b`, `--skip-modules a,b` | `modules=[...]`, `skip_modules=[...]` |
| Cap the request rate (all modules together) | `--rate-limit 5` | `rate_limit=5.0` |
| Parallel requests | `--concurrency N` | `concurrency=N` |
| Stop after N seconds, partial result | `--max-duration N` | `total_timeout=N` |
| Module settings | `--module-option plugins:wporg_check=false` | `module_options={"plugins": {"wporg_check": "false"}}` |

Slugs are validated (letters, digits, `.`, `_`, `-`); a bad slug exits 2 on the CLI and raises `ValueError` in the library. `@file` holds one slug per line, `#` comments allowed. Explicit slugs work even when the CVE database is missing; passive detection still runs.

Worked example, a deep scan of 3 plugins at 5 requests per second:

```bash
plecost scan https://target.example --deep --plugins 3 --rate-limit 5 --modules fingerprint,plugins --format json
```

`requests_by_module` counts every request sent to the target, per module (each redirect hop counts; the `core` key is traffic outside any module). The values add up to the total. It is in the JSON output and `-v` prints it after the scan. WordPress.org lookups made by the plugins module are not counted, they do not go to the target. Typical use: scan once, read which module sent most requests, then skip it or narrow it.

If the pre-flight probe answers 403 the scan stops with exit 3. `--max-duration` also ends in exit 3 with a partial result and `timed_out: true`.

Other pace flags: `--timeout` (seconds per request, default 10), `--stealth` (random User-Agent and slower), `--aggressive` (concurrency 50).

## Authenticated and staging targets

```bash
# Basic auth in front of staging (the secret stays out of the shell history)
export PLECOST_HTTP_AUTH='user:pass'
plecost scan https://staging.example.com

# A session cookie, or any extra header
plecost scan https://staging.example.com --cookie 'session=abc123' -H 'X-Access-Token: xyz'

# Scan by IP and still send the real Host header
plecost scan https://203.0.113.10 --vhost www.example.com --no-verify-ssl

# The site loads assets from another host: allow it
plecost scan https://www.example.com --scope '*.cdn.example.com,static.example.com'
```

- `--cookie` is sent only to the target host. `--http-auth` and `user:pass@` in the URL become a Basic `Authorization` header that is kept only on requests to the target; any other `Authorization` header is dropped on anonymous probes.
- `--vhost` sets the `Host` header for the target.
- `--scope` adds hosts that requests may reach; with it set, a request outside the target and the list is refused (recorded as an `out_of_scope` error, exit 3).
- Headers with CR/LF/NUL, invalid names, `Content-Length`, `Transfer-Encoding` or `Connection` are rejected with exit 2.
- `--proxy http://host:port` or `socks5://host:port` sends everything through a proxy (for example Burp).
- `-u/--user` and `-p/--password` give a WordPress login. The `auth` module then runs authenticated checks, and the webshells module compares core files with the checksums from `api.wordpress.org`.

## Behind a WAF

A WAF that answers 403 to probe paths hides findings. Plecost counts the block pages it recognizes (the standard nginx-based ModSecurity page) in `waf_blocked_requests` and, when there are any, emits `PC-WAF-002` (INFO): coverage was reduced and some checks may be false negatives. The scan still counts as complete, so the exit code is not 3. `plecost explain PC-WAF-002` prints the text.

What to do:

- Ask the owner to allow-list your scanner IP for the audit, or scan from inside the perimeter.
- Pass a token the WAF accepts: `-H 'X-Audit-Token: ...'`, or change the User-Agent with `--user-agent` or `--random-user-agent`.
- Slow down with `--rate-limit` and `--concurrency` if the WAF rate-limits.
- Read `waf_detected` (the `waf` module names the product when it can) and `waf_blocked_requests` in the JSON.

Measured on the clean lab site behind ModSecurity (OWASP CRS 4, paranoia 1): Plecost fast had 83 requests denied, found the same 4 plugins, the core version and the user as without the WAF, and reported 0 vulnerabilities. Limits of the counter are in [competitors-2-2026-12-19](../tools/bench-results/competitors-2-2026-12-19/README.md) ("WAF block counting, verified").

## Many targets

```bash
plecost scan -T urls.txt --format json -o report.json
plecost scan -T urls.txt --format jsonl -o report.jsonl --fail-on none
```

`urls.txt` has one URL per line; `#` comments allowed. Targets are scanned in turn. `--format json` writes an array for several targets, `jsonl` one object per line. With `--format sarif` the limit is 20 targets per file (GitHub rejects more): the CLI exits 2 before scanning, so split the list. From Python use `await Scanner(opts).run_many([url1, url2])`.

`--fail-on none` keeps the exit code at 0 for findings so a batch job is not marked failed; exit 3 (a target was not fully scanned) still applies.

## Brute force

Off unless you pass `--brute-force`; `--aggressive` never turns it on. It needs usernames found by the `users` module.

```bash
plecost scan https://target.example --brute-force --brute-force-defaults
plecost scan https://target.example --brute-force --brute-force-wordlist passwords.txt --brute-force-combine
plecost scan https://target.example --brute-force --brute-force-defaults --brute-force-resume state.json
```

- `--brute-force-defaults` uses the built-in list (about 70 passwords), `--brute-force-wordlist` an external file, `--brute-force-combine` both.
- `--brute-force-resume FILE` writes progress to a JSON state file and continues from it on the next run.
- `--brute-force-multicall` uses XML-RPC `system.multicall`, and only takes effect when the detected WordPress version is below 4.4.
- Rate limiting by the target is detected and reported as its own finding (`PC-BRU-007`); no usernames to attack is `PC-BRU-003`.

Only run it against sites you are authorized to test.

## Scan options

| Group | Flags |
|-------|-------|
| Target | `URL`, `-T/--targets`, `--force`, `--scope`, `--vhost` |
| Output | `--format terminal\|json\|jsonl\|sarif\|csv`, `-o/--output`, `--quiet`, `-v/--verbose`, `-L/--lang` |
| Exit status | `--fail-on critical\|high\|medium\|low\|info\|none` (default `high`) |
| Depth | `--deep`, `--modules`, `--skip-modules`, `--module-option MODULE:KEY=VALUE`, `--max-duration` |
| Wordlists | `--plugins N`, `--themes N`, `--plugin-list a,b\|@FILE`, `--theme-list a,b\|@FILE` |
| Pace | `--concurrency` (default 10), `--timeout` (default 10 s), `--rate-limit` (requests per second), `--stealth`, `--aggressive` (concurrency 50) |
| Request shaping | `-H/--header "Name: value"` (repeatable), `--cookie`, `--http-auth USER:PASS`, `--user-agent`, `--random-user-agent`, `--proxy`, `--verify-ssl/--no-verify-ssl`, `--follow-redirects/--no-follow-redirects` |
| Authenticated scan | `-u/--user`, `-p/--password` |
| Brute force | `--brute-force`, `--brute-force-defaults`, `--brute-force-wordlist`, `--brute-force-combine`, `--brute-force-resume`, `--brute-force-multicall` |
| CVE database | `--db-url` |

Other commands: `plecost update-db` (`--db-url`, `--token`, `--force-full`, `--allow-unsigned`), `plecost db-status` (`--db-url`, `--json`), `plecost explain ID` (`-L`), `plecost modules list`.

## Environment variables

| Variable | Used by |
|----------|---------|
| `PLECOST_DB_URL` | `scan`, `update-db`, `db-status` |
| `PLECOST_TIMEOUT` | `scan` |
| `PLECOST_OUTPUT` | `scan` |
| `PLECOST_LANG` | all commands (`en`, `es`) |
| `PLECOST_HTTP_AUTH` | `scan` (`USER:PASS`) |
| `GITHUB_TOKEN` | `update-db` (avoids download rate limits) |
| `PLECOST_DB_ALLOW_UNSIGNED` | `update-db` (see [cve-database.md](cve-database.md#signed-index)) |

## Languages

Output text is available in English and Spanish: `--lang es`, `PLECOST_LANG=es`, or the system locale; English is the fallback. Finding IDs and JSON field names do not change.
