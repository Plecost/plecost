# Using Plecost as a library

```python
import asyncio
from plecost import Scanner, ScanOptions

async def main() -> None:
    opts = ScanOptions(url="https://target.example", deep=True, plugin_wordlist_size=3,
                       rate_limit=5.0, modules=["fingerprint", "plugins"])
    result = await Scanner(opts).run()
    print(result.requests_by_module)

asyncio.run(main())
```

Everything the CLI can tune is a `ScanOptions` field; the CLI only builds a `ScanOptions` and calls `Scanner(opts).run()`. The full table of fields, types, defaults and matching CLI flags is in [llms.txt](../llms.txt) and the README section [Tuning request volume](../README.md#tuning-request-volume).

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

`result.requests_by_module` is a `dict[str, int]` with the requests sent to the target per module. Each redirect hop counts. `pre-flight` is the initial probe and `core` is traffic outside any module. The values add up to the scan's total. Attribution uses a context variable set by the scheduler, so modules that run concurrently are counted separately. Lookups to api.wordpress.org are not counted. The same dict is in `result.to_dict()`, the JSON report and, with `-v`, the terminal output.
