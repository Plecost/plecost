# Plecost in CI

Plecost is a single command that writes a report and sets an exit code. A pipeline needs three things: the CVE database, one `scan` command, and a place to put the report.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan finished; no finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` (default `high`). Wins over 3 |
| 2 | Bad input (no URL, missing or empty targets file, invalid header, more than 20 targets with `--format sarif`) |
| 3 | A target was not fully scanned: 403 on the pre-flight probe, out of scope or blocked, or `--max-duration` expired |
| 130 | Interrupted |

`--fail-on critical|high|medium|low|info|none` sets the threshold. Use `--fail-on none` to publish a report without ever failing on findings; exit 3 and 2 still apply, so a pipeline can tell "findings" (1) from "could not scan" (3).

Always scan only sites you are authorized to test.

## GitHub Actions

Findings appear in the repository's code scanning alerts. The job needs `security-events: write`.

```yaml
name: plecost
on:
  schedule:
    - cron: "0 5 * * 1"
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install plecost
      - run: plecost update-db
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - name: Scan
        run: plecost scan https://www.example.com --format sarif -o plecost.sarif --fail-on high
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: plecost.sarif
          category: plecost
```

Notes:

- The scan step fails the job on exit 1 (and 3); `if: always()` still uploads the report. When a target is not fully scanned, its SARIF run is left out on purpose, so an empty run cannot close that target's open alerts.
- The SARIF file carries `automationDetails.id` of the form `plecost/<host>/`, so several targets stay separate categories.
- SARIF holds at most 20 targets per file (GitHub rejects more). With more, split the list and write one file per chunk.
- `update-db` downloads a full snapshot on a fresh runner. Cache `~/.plecost/db` with `actions/cache` to download only daily patches.
- To keep a copy of the full result, add a second scan with `--format json -o report.json --fail-on none` and upload it as an artifact.

## GitLab CI

GitLab has no SARIF viewer in the free tiers, so keep the SARIF (or JSON) file as a job artifact and let the exit code gate the pipeline.

```yaml
plecost:
  image: python:3.12-slim
  stage: test
  cache:
    key: plecost-db
    paths:
      - .plecost-db/
  variables:
    PLECOST_DB_URL: "sqlite+aiosqlite:///$CI_PROJECT_DIR/.plecost-db/plecost.db"
  before_script:
    - mkdir -p .plecost-db
    - pip install plecost
    - plecost update-db
  script:
    - plecost scan https://www.example.com --format sarif -o plecost.sarif --fail-on high
  artifacts:
    when: always
    paths:
      - plecost.sarif
    expire_in: 30 days
```

To report without blocking, add `--fail-on none`, or `allow_failure: { exit_codes: 1 }` to let only the findings exit through.

## Other options useful in pipelines

| Flag | Why |
|------|-----|
| `--max-duration SECONDS` | Hard stop for the whole scan; the partial result is written and the exit code is 3 |
| `--rate-limit N` | Ceiling of N requests per second to the target |
| `-H "Name: value"` | Extra header, repeatable (for example a token that lets the scanner pass a WAF) |
| `--cookie`, `--http-auth USER:PASS` | Reach a staging site behind a login or basic auth (`PLECOST_HTTP_AUTH` keeps the secret out of the command line) |
| `--vhost NAME` | Scan an IP while sending the real `Host` header |
| `--scope "*.cdn.example.com"` | Extra hosts a request may reach; anything else is refused |
| `--quiet` | Terminal output shows only HIGH and CRITICAL |
| `-T urls.txt` | Several targets in one run |

Secrets: pass credentials through the CI secret store and environment variables (`PLECOST_HTTP_AUTH`, `GITHUB_TOKEN`), not literals in the file.

## Database in CI

`plecost update-db` verifies the signed index and fails if the signature is missing or invalid. `--allow-unsigned` (or `PLECOST_DB_ALLOW_UNSIGNED=1`) only tolerates a missing signature, never an invalid one. For a shared team database use PostgreSQL (`pip install "plecost[postgres]"`, `PLECOST_DB_URL=postgresql+asyncpg://...`); the engine works behind PgBouncer in transaction mode.
