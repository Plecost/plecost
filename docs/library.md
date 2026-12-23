# Using Plecost as a library

Plecost is an async Python library first and a CLI second: the CLI only builds a `ScanOptions` and calls `Scanner(opts).run()`. Pure asyncio, no threads. Python 3.12 or newer.

```bash
pip install plecost
```

`plecost.__all__` exports nine names: `Scanner`, `ScanOptions`, `ScanResult`, `UpdateResult`, `DbStatus`, `db_status`, `update_db`, `CatalogEntry`, `get_catalog`.

## First scan

```python
import asyncio
from plecost import Scanner, ScanOptions, update_db

DB = "sqlite+aiosqlite:////tmp/plecost.db"

async def main() -> None:
    await update_db(DB)                      # once, then on a schedule
    opts = ScanOptions(url="https://target.example", db_url=DB,
                       modules=["fingerprint", "plugins", "cves"])   # None = all modules
    result = await Scanner(opts).run()
    if result.blocked or result.timed_out:
        print("not fully scanned")
    for f in result.findings:
        print(f.severity.value, f.id, f.title)

asyncio.run(main())
```

Library use is silent: nothing is printed unless you pass callbacks.

## Reading the result

`ScanResult` fields you will use most: `findings` (each with `id`, `severity`, `title`, `evidence`, and for CVEs `cve_id`, `cvss`, `kev`, `epss`, `fixed_version`), `plugins`, `themes`, `users`, `wordpress_version`, `summary`, `blocked`, `timed_out`, `errors`, `coverage`, `cve_status`, `cve_db_date`, `waf_blocked_requests`, `requests_by_module`.

- `result.to_dict()` is the JSON document of the CLI (without `findings_by_category`); `result.to_json(path)` writes it.
- An empty `findings` list is not "secure": check `blocked`, `timed_out`, `errors` and `coverage` first. A module with status `failed`, `timed_out` or `skipped` did not finish its checks.
- `get_catalog()` returns the 137 finding IDs with their text, the same data `plecost explain` shows.

## Progress callbacks

All optional:

```python
Scanner(
    opts,
    on_module_start=lambda name: print("start", name),
    on_module_done=lambda name: print("done", name),
    on_finding=lambda f: print(f.id),
    on_module_progress=lambda name, current, total: None,  # wordlist scans
)
```

If you use the Rich `VerboseDisplay` from `plecost.reporters.terminal`, wrap `asyncio.run()` in `try/finally` and call `display.stop()`, because it starts a background thread for the live display.

## Several targets, credentials, database

- `await Scanner(opts).run_many([url1, url2])` scans several targets in turn.
- Credentials are `ScanOptions(credentials=(user, password))`. Passing `user=` or `password=` raises `TypeError`.
- `await update_db(db_url)` returns an `UpdateResult`, `await db_status(db_url)` a `DbStatus` (it never raises for a missing database). `ScanOptions(require_cve_db=True)` raises `plecost.exceptions.DatabaseNotFoundError` instead of scanning without a database.
- `ScanOptions` field order is API: new fields are appended with defaults. The full field table, with the CLI flag of each, is in [llms.txt](../llms.txt).

## SSRF guard

`ScanOptions(allow_private_networks=False)` refuses private, loopback and link-local destinations at connect time, on every redirect hop; a refusal is recorded as a `pre-flight` error of kind `blocked`. The CLI keeps the default (`True`), because scanning internal sites is a normal use. In this mode environment proxies are ignored. If you expose Plecost to untrusted users (scanning as a service), set it to `False` and read the `allow_private_networks` docstring in `plecost/models.py`.

## Tuning request volume

| Goal | Field |
|------|-------|
| N most installed plugins / themes | `plugin_wordlist_size=N`, `theme_wordlist_size=N` (N >= 0; works in fast and deep) |
| Exact slugs, in order | `plugin_slugs=[...]`, `theme_slugs=[...]` (replaces the wordlist; works without a CVE database; invalid slug raises `ValueError`) |
| Modules | `modules=[...]`, `skip_modules=[...]` |
| Rate and parallelism | `rate_limit` (requests per second, all modules), `concurrency` |
| Deadline | `total_timeout` (seconds, partial result with `timed_out=True`), `module_timeout` |
| Module settings | `module_options={"plugins": {"wporg_check": "false"}}` |

Passive detection (plugins named in the page HTML) always runs when the `plugins` module runs.

## Counting requests

`result.requests_by_module` is a `dict[str, int]` with the requests sent to the target per module. Each redirect hop counts. `core` is traffic outside any module, including the initial pre-flight probe. The values add up to the scan's total. Attribution uses a context variable set by the scheduler, so modules that run concurrently are counted separately. Lookups to api.wordpress.org are not counted. The same dict is in `result.to_dict()`, the JSON report and, with `-v`, the terminal output.
