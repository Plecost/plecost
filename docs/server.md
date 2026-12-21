# Plecost server: REST API and distributed workers

`plecost-server` runs Plecost scans behind an HTTP API. A client sends a scan request, gets an id back, polls that id and reads the report (JSON, or SARIF 2.1.0) when the scan is done. Scans run on separate worker processes, so you can add workers to scan more sites at once.

This page teaches it from zero. If you only want to scan a site from your terminal or from CI, you do not need it: use the `plecost` command.

## When to use it

Use the server when a program, not a person, has to ask for scans: an internal portal, a ticketing flow, a scheduler that scans every site your organization owns, a dashboard that shows results. It gives you:

- one HTTP API in front of any number of workers;
- a queue, so a burst of requests waits instead of overloading the machine;
- live progress for each scan, and cancel;
- results kept for 24 hours (configurable), compressed in Redis, and purgeable on demand.

It does not give you accounts, per-client tokens, webhooks, rate limiting or a list of past scans. There is one shared bearer token. Keep your own record of scan ids.

Only scan sites you are authorized to test. Read the [license section](#license) before you install it: the server has its own license.

## Install

```bash
pip install "plecost[server]"
```

This adds a second command, `plecost-server`, with two subcommands: `api` and `worker`. Without the extra, the command prints `plecost was installed without the server feature: pip install "plecost[server]"` and exits with code 2.

You also need Redis 7 or newer, or Valkey. The queue uses Redis Functions, so older Redis versions do not work.

Docker: the image `ghcr.io/plecost/plecost` already contains the server. Its default entrypoint is `plecost`; run the server by overriding it:

```bash
docker run --rm --entrypoint plecost-server ghcr.io/plecost/plecost api --help
```

The image holds no Redis and no database server. Those run outside.

## How it works

```
client --HTTP--> api --enqueue--> Redis (streams) <--pull-- worker 1
                  |                                  <--pull-- worker 2
                  +--reads status, progress, result--+
```

- The `api` process validates a request and puts it in a Redis stream (through the streaq library). It never scans.
- Each `worker` pulls scans from the stream and runs them, up to `--max-scans` at the same time.
- Progress and results live in Redis. A result is kept for `--result-ttl` seconds (24 hours by default) and is stored zlib-compressed; after that, or after `DELETE /v1/scans/{id}/result`, the API answers 404 for that id.
- You can run any number of `api` and `worker` processes. Load spreads because workers pull a scan when they have room; nothing has to know how many workers exist.
- The CVE database is not touched by the API. Workers read it. A separate job keeps it current with `plecost update-db`; the server never updates it.

## Quick start with Docker Compose

Create `docker-compose.yml`. Replace the three secrets with your own random values (`openssl rand -hex 32` makes a good one). The API token must be at least 32 characters.

```yaml
x-plecost: &plecost
  image: ghcr.io/plecost/plecost:latest
  entrypoint: ["plecost-server"]
  environment: &env
    PLECOST_REDIS_URL: redis://:CHANGE_ME_REDIS@redis:6379
    PLECOST_SIGNING_SECRET: CHANGE_ME_SIGNING
    PLECOST_API_TOKEN: CHANGE_ME_TOKEN_AT_LEAST_32_CHARACTERS
  depends_on:
    redis:
      condition: service_healthy

services:
  redis:
    image: redis:7-alpine
    command: ["redis-server", "--requirepass", "CHANGE_ME_REDIS"]
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "CHANGE_ME_REDIS", "ping"]
      interval: 5s
      retries: 10

  api:
    <<: *plecost
    command: ["api", "--host", "0.0.0.0"]
    ports:
      - "8000:8000"

  worker-1:
    <<: *plecost
    command: ["worker", "--max-scans", "4"]
    volumes:
      - plecost-data:/root/.plecost
    healthcheck:
      test: ["CMD", "plecost-server", "worker", "--check"]
      interval: 30s

  worker-2:
    <<: *plecost
    command: ["worker", "--max-scans", "4"]
    volumes:
      - plecost-data:/root/.plecost
    healthcheck:
      test: ["CMD", "plecost-server", "worker", "--check"]
      interval: 30s

  update-db:
    image: ghcr.io/plecost/plecost:latest
    entrypoint: ["/bin/sh", "-c"]
    command: ["while true; do plecost update-db; sleep 86400; done"]
    volumes:
      - plecost-data:/root/.plecost

volumes:
  plecost-data:
```

Start it and scan:

```bash
docker compose up -d
curl -s http://localhost:8000/healthz
```

Notes on this file:

- `--host 0.0.0.0` is needed inside a container: the default bind address is `127.0.0.1`, which a published port cannot reach.
- The `update-db` service is the cron job: it refreshes the CVE database once a day into the shared volume. It uses the default SQLite file. For a larger setup point `PLECOST_DB_URL` on every service at a PostgreSQL database instead (the image includes the driver).
- The first run needs a CVE database: either wait for the first `update-db` or run `docker compose run --rm update-db "plecost update-db"` once (the service entrypoint is `/bin/sh -c`, so the command must be one quoted string). A scan without a database still runs, but has no CVE findings (`cve_status` is `unavailable` or `empty` in the report).
- By default workers refuse private and loopback addresses (SSRF guard). To scan a site on your internal network, add `PLECOST_ALLOW_PRIVATE_NETWORKS: "true"` to the `environment` of the workers that should reach it (and read [Security](#security) first). A blocked target ends as `done` with an error of kind `blocked` in the report.

## Command reference

Every option is a command-line flag and also an environment variable. If both are set, the flag wins. Environment variables are the usual way to configure containers.

### `plecost-server api`

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `--redis-url` | `PLECOST_REDIS_URL` | `redis://localhost:6379` | Redis URL. Use `redis://:PASSWORD@host:6379` for AUTH and `rediss://` for TLS. |
| `--api-token` | `PLECOST_API_TOKEN` | none (required) | Bearer token clients must send. At least 32 characters. The API refuses to start without it. |
| `--signing-secret` | `PLECOST_SIGNING_SECRET` | none (required) | Secret that signs queue payloads. Must be identical on the API and every worker. |
| `--host` | `PLECOST_HOST` | `127.0.0.1` | Bind address. |
| `--port` | `PLECOST_PORT` | `8000` | Bind port. |
| `--max-concurrency` | `PLECOST_MAX_CONCURRENCY` | `50` | Ceiling for a request's `concurrency`. Can only lower the built-in maximum of 50. |
| `--max-timeout` | `PLECOST_MAX_TIMEOUT` | `120` | Ceiling for a request's `timeout`. Can only lower the built-in maximum of 120. |
| `--max-rate-limit` | `PLECOST_MAX_RATE_LIMIT` | `100` | Ceiling for a request's `rate_limit`. Can only lower the built-in maximum of 100. |
| `--max-response-bytes` | `PLECOST_MAX_RESPONSE_BYTES` | `16777216` | Ceiling for a request's `max_response_bytes`. Can only lower the built-in maximum of 16777216 (16 MiB). |
| `--scan-timeout` | `PLECOST_SCAN_TIMEOUT` | `7200` | Maximum seconds per scan. Set the same value on the API and the workers. |
| `--idle-timeout` | `PLECOST_IDLE_TIMEOUT` | `60` | Seconds before a stuck queue message is reclaimed. Set the same value on the API and the workers. The API also uses it to decide when a running scan is `lost`. |
| `--result-ttl` | `PLECOST_RESULT_TTL` | `86400` | Seconds the progress and cancel keys of a scan live (60 to 604800). Set the same value as the workers. |

A ceiling outside 1 to the built-in maximum makes the API exit with code 2.

### `plecost-server worker`

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `--redis-url` | `PLECOST_REDIS_URL` | `redis://localhost:6379` | Redis URL, same one as the API. |
| `--signing-secret` | `PLECOST_SIGNING_SECRET` | none (required) | Same secret as the API. |
| `--max-scans` | `PLECOST_MAX_SCANS` | `4` | Scans this worker runs at the same time (at least 1). |
| `--db-url` | `PLECOST_DB_URL` | none (the local file `~/.plecost/db/plecost.db`) | CVE database URL (SQLite or PostgreSQL). |
| `--allow-private-networks` / `--no-allow-private-networks` | `PLECOST_ALLOW_PRIVATE_NETWORKS` | `--no-allow-private-networks` | Let scans reach private and loopback addresses. This disables the SSRF guard. Without it, the guard is advisory when a proxy is in use (see Security). |
| `--proxy` | `PLECOST_PROXY` | none | Outbound proxy used by every scan on this worker. A proxy makes the SSRF guard advisory (see Security). |
| `--state-dir` | `PLECOST_STATE_DIR` | `~/.plecost/state` | Directory for brute-force resume files. |
| `--scan-timeout` | `PLECOST_SCAN_TIMEOUT` | `7200` | Maximum seconds per scan. |
| `--shutdown-grace` | `PLECOST_SHUTDOWN_GRACE` | `300` | Seconds running scans get to finish when the worker is told to stop. |
| `--idle-timeout` | `PLECOST_IDLE_TIMEOUT` | `60` | Seconds before a stuck queue message is reclaimed. Same value as the API. |
| `--result-ttl` | `PLECOST_RESULT_TTL` | `86400` | Seconds a finished scan's result (and its progress) stays in Redis, 60 to 604800 (7 days). Same value as the API. |
| `--check` | none | off | Validate settings, build the worker, ping Redis (and look at `--db-url` if given), print `ok` and exit 0. A CVE database that is missing or empty only prints a `warning:` line (scans run without CVEs until `update-db` finishes); an unsupported URL, a missing driver or an unreachable Redis exit 2 with a message. |

Two more flags exist for tuning and are hidden from `--help`: `--heartbeat-interval` (`PLECOST_HEARTBEAT_INTERVAL`, default 10 seconds) and `--heartbeat-ttl` (`PLECOST_HEARTBEAT_TTL`, default 30 seconds). Leave them alone unless you know why.

If a request does not set `total_timeout`, the worker sets it to `--scan-timeout` minus 60 seconds, so a slow target ends with a partial report instead of a bare timeout error.

## The API

Every route except `/healthz` needs the header `Authorization: Bearer <token>`. That includes `/docs` (Swagger UI) and `/openapi.json`. The committed [openapi.json](openapi.json) is the public copy of the schema.

| Method | Path | Success | Errors |
|---|---|---|---|
| POST | `/v1/scans` | 202 `{id, status_url}` | 401, 422, 503 |
| GET | `/v1/scans/{id}` | 200 scan state | 401, 404, 503 |
| GET | `/v1/scans/{id}/sarif` | 200 SARIF 2.1.0 | 401, 404, 409, 503 |
| DELETE | `/v1/scans/{id}` | 202 scan state | 401, 404, 503 |
| DELETE | `/v1/scans/{id}/result` | 204 | 401, 404, 409, 503 |
| GET | `/v1/stats` | 200 `{queued, running, workers, capacity}` | 401, 503 |
| GET | `/healthz` | 200 `{status, redis}` | 503 |

Error bodies are `{"detail": "message"}`. A 422 from schema validation keeps FastAPI's list shape in `detail`; a 422 from a ceiling or from `ScanOptions` validation has a plain message. 401 means a wrong or missing token. 503 on an authenticated route means the API cannot reach Redis.

### POST /v1/scans

The body is JSON. Only `url` is required. The fields are the `ScanOptions` fields of the Plecost library, minus the ones the operator controls.

| Field | Type | Default | Notes |
|---|---|---|---|
| `url` | string | required | `http` or `https` only, up to 2048 characters. |
| `concurrency` | integer | 10 | 1 to 50 (or your `--max-concurrency`). |
| `timeout` | integer | 10 | Per-request seconds, 1 to 120 (or `--max-timeout`). |
| `modules` | list of strings or null | null | Run only these modules; null runs all. |
| `skip_modules` | list of strings | [] | Modules to skip. |
| `credentials` | `[user, password]` or null | null | WordPress login for authenticated checks. |
| `stealth` | boolean | false | Fewer, slower requests. |
| `aggressive` | boolean | false | Aggressive mode. |
| `user_agent` | string | `Plecost/4.0` | Up to 512 characters. |
| `random_user_agent` | boolean | false | Rotate the User-Agent. |
| `verify_ssl` | boolean | true | Verify the target's TLS certificate. |
| `force` | boolean | false | Scan even if WordPress is not detected. |
| `deep` | boolean | false | Full wordlists instead of the fast top-N lists. |
| `module_options` | object of objects of strings | {} | Per-module options, values are plain strings: `{"plugins": {"wporg_check": "false"}}`. |
| `brute_force` | boolean | false | Enable the brute-force module. |
| `brute_force_combine` | boolean | false | Combine users and passwords. |
| `brute_force_use_defaults` | boolean | false | Use the built-in password list. |
| `brute_force_xmlrpc_multicall` | boolean | false | Use XML-RPC multicall (WordPress older than 4.4). |
| `brute_force_passwords` | list of strings or null | null | Inline passwords: up to 10,000 items, 256 characters each. The worker writes them to a private temp file and deletes it. |
| `brute_force_resume_enabled` | boolean | false | Keep brute-force resume state on the worker, in `--state-dir`, as `<scan id>.json`. |
| `require_cve_db` | boolean | false | Fail the scan if the CVE database is missing or empty. |
| `total_timeout` | number or null | null | Seconds for the whole scan; the result is partial on expiry. |
| `module_timeout` | number or null | null | Seconds per module. |
| `passive_only` | boolean | false | Run passive modules only. |
| `max_response_bytes` | integer | 2000000 | 1 to 16777216 (or `--max-response-bytes`). |
| `plugin_wordlist_size` | integer or null | null | Plugins to probe, 0 to 10,000. |
| `theme_wordlist_size` | integer or null | null | Themes to probe, 0 to 10,000. |
| `plugin_slugs` | list of strings or null | null | Exact plugin slugs to probe, in order. |
| `theme_slugs` | list of strings or null | null | Exact theme slugs to probe, in order. |
| `max_evidence_chars` | integer or null | 4000 | 1 to 100,000. |
| `headers` | object of strings | {} | Extra request headers. |
| `rate_limit` | number or null | null | Requests per second, above 0 and up to 100 (or `--max-rate-limit`). |
| `scope` | list of strings | [] | Extra in-scope hosts. |
| `follow_redirects` | boolean | true | Follow redirects. |

Unknown fields are rejected (422). These library options cannot be sent, because they would let a client change what a worker can reach or write: `allow_private_networks`, `proxy`, `brute_force_wordlist`, `brute_force_resume`. The operator sets the first two on the worker (`--allow-private-networks`, `--proxy`); the last two are replaced by `brute_force_passwords` and `brute_force_resume_enabled`. `db_url`, `output` and `http_auth_header` are not accepted either.

The API validates the request completely before it queues anything, so a request that would fail on a worker (bad header, bad slug, bad wordlist size) is answered with 422 and never queued. A request above an operator ceiling is also a 422.

```bash
curl -s -X POST http://localhost:8000/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"url": "https://target.example", "plugin_wordlist_size": 20, "rate_limit": 5}'
```

```json
{"id": "6f1c0d0e-3b7a-4c52-9a3e-0d2f7c9d1a11", "status_url": "/v1/scans/6f1c0d0e-3b7a-4c52-9a3e-0d2f7c9d1a11"}
```

### GET /v1/scans/{id}

Returns the scan state:

| Field | Meaning |
|---|---|
| `id` | Scan id (UUID). |
| `status` | `queued`, `running`, `done`, `failed`, `cancelled` or `lost`. |
| `created_at` | When the API queued it. |
| `started_at` | When a worker started it, or null. |
| `finished_at` | When it ended, or null. |
| `progress` | Null before the first progress write. Otherwise `current_module`, `modules_done` (list of names), `per_module` (a map from module name to `{current, total}` for wordlist modules such as plugins and themes) and `updated_at`. |
| `error` | Why a scan failed, or null. |
| `result` | The full report once `status` is `done`, otherwise null. Same document as `plecost scan --format json` (see [json-output-format.md](json-output-format.md)). |

Poll every few seconds until `status` is not `queued` or `running`:

```bash
ID=6f1c0d0e-3b7a-4c52-9a3e-0d2f7c9d1a11
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID | jq '{status, progress}'
```

An unknown id, one older than `--result-ttl` (24 hours by default) or one whose result was purged is a 404.

### GET /v1/scans/{id}/sarif

Returns the SARIF 2.1.0 document of a finished scan (`Content-Type: application/sarif+json`). If the scan is not `done`, the answer is 409 with the current status in the message. The SARIF of a scan that ended partially, or of a target that blocked the scanner, can contain `"runs": []`.

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID/sarif -o plecost.sarif
```

### DELETE /v1/scans/{id}

Cancels a scan and answers 202 with the current state.

- A queued scan reads `cancelled` at once, even if no worker is alive.
- A running scan is told to stop. The first answer usually still says `running`; poll again and it becomes `cancelled` within a second or so.
- A scan that already finished keeps its final state: the call does not change `done` or `failed`.

```bash
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID
```

### DELETE /v1/scans/{id}/result

Removes the stored result of a finished scan (`done`, `failed` or `cancelled` with a stored result) and every Redis key the server keeps for it (progress, cancel mark). Answers 204 with no body. A scan that is queued or running is a 409 (cancel it first with `DELETE /v1/scans/{id}`); an unknown, expired or already purged id is a 404. Reading the result does not consume it: purge explicitly when you have stored the report.

```bash
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID/result
```

### GET /v1/stats

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/stats
```

```json
{"queued": 3, "running": 8, "workers": 2, "capacity": 8}
```

`workers` and `capacity` count workers that sent a heartbeat in the last 30 seconds (each worker writes one every 10 seconds). `queued` is approximate: a worker holds one extra scan in its buffer, and that scan is counted as queued or running depending on the moment.

### GET /healthz

No token needed. Answers 200 `{"status": "ok", "redis": true}`, or 503 `{"status": "degraded", "redis": false}` when Redis does not answer. Use it as a readiness probe.

```bash
curl -s http://localhost:8000/healthz
```

### A full round trip

```bash
TOKEN=CHANGE_ME_TOKEN_AT_LEAST_32_CHARACTERS
ID=$(curl -s -X POST http://localhost:8000/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"url": "https://target.example"}' | jq -r .id)

while :; do
  STATUS=$(curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID | jq -r .status)
  echo "$STATUS"
  case "$STATUS" in queued|running) sleep 5 ;; *) break ;; esac
done

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID | jq '.result.summary'
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/v1/scans/$ID/sarif -o plecost.sarif
```

## Status values

| Status | Meaning |
|---|---|
| `queued` | Waiting for a worker. |
| `running` | A worker is scanning. `progress` updates about every 2 seconds. |
| `done` | The scan finished. `result` has the report. A scan that hit its time limit is also `done`: the report has `timed_out: true` and covers only what ran. |
| `failed` | The scan raised an error; `error` holds the message. A worker that stopped and handed the scan back gives `error: "worker lost or shut down"`. A target that blocks the scanner is not a failure: it is `done` with `blocked: true` in the report. |
| `cancelled` | Cancelled with DELETE, before or during the run. There is no report. |
| `lost` | The scan shows `running` but its progress has not been written for `--idle-timeout` plus 30 seconds: the worker that had it most likely died. If another live worker reclaims it, it ends as `failed` with `worker lost or shut down` (a scan is never run twice). If no worker is alive it stays `lost` until one starts or the result retention (`--result-ttl`) ends. |

Check the report itself, not only the status: an empty `findings` list is not proof of a clean site. Look at `blocked`, `timed_out`, `errors` and `coverage`.

## Redis sizing and eviction

- A result is the report plus its SARIF document, zlib-compressed (roughly 5 to 10 times smaller than the plain pickle of 4.11; a 4.11 result still in Redis is read as before). Lower `--result-ttl` and purge results you have already stored to keep Redis small.
- **Redis must not use an eviction policy such as `allkeys-lru`.** It can evict queue keys and you lose queued scans silently. Use `maxmemory-policy noeviction` or, better, a Redis dedicated to Plecost.

## Scaling and Kubernetes

- Add workers to add capacity: total capacity is the sum of `--max-scans` across workers. `GET /v1/stats` shows it.
- Add API processes behind a load balancer for availability. They share nothing but Redis.
- **Readiness for the API:** `GET /healthz` (200 when Redis answers).
- **Probe for a worker:** an exec probe running `plecost-server worker --check` (exit 0 when settings are valid and Redis answers). It takes the settings from the container's environment.
- **Stopping workers:** on SIGTERM a worker stops taking scans and gives running scans `--shutdown-grace` seconds (default 300) to finish. A scan that does not finish is handed back and ends as `failed` with `worker lost or shut down`. Set the pod's `terminationGracePeriodSeconds` larger than `--shutdown-grace`, or Kubernetes kills the worker first. With a single worker that is not restarted, a handed-back scan stays queued until a worker starts.
- **Buffering caveat:** each worker holds at most `--max-scans` running scans plus one buffered scan. If every slot of that worker is busy with long scans, the buffered scan waits behind them, even when another worker is idle, until it is reclaimed after `--idle-timeout` (60 seconds by default). Lowering `--idle-timeout` shortens that wait but raises the risk that a worker whose event loop is briefly busy loses a running scan, so change it with care and keep the value equal on the API and the workers. Use more workers with lower `--max-scans` rather than a few large ones if latency matters.
- Give the update job its own CronJob running `plecost update-db` against the same `PLECOST_DB_URL` the workers use. A PostgreSQL database is the practical choice when workers run on several nodes.
- A worker needs the CVE database reachable at start of each scan, not at process start. `--check --db-url ...` warns when it is not ready yet, so workers are not restarted before the first `update-db`.

## Security

- **Token.** `--api-token` must be at least 32 characters; use a random one (`openssl rand -hex 32`). It is compared in constant time. The API refuses to start without a valid one. Put the server behind TLS (a reverse proxy or ingress): the token travels in a header.
- **Signing secret.** Queue payloads are Python pickles signed with `--signing-secret`. Without the secret anyone who can write to Redis could run code on your workers, so the secret is mandatory and must be the same on the API and all workers. Treat it like a password and keep Redis private anyway.
- **Redis.** Requests are stored in Redis until `--result-ttl` ends (24 hours by default), and they can hold secrets: WordPress `credentials`, an `Authorization` header in `headers`, WooCommerce keys in `module_options`. Reports are stored there too. Enable Redis AUTH (`redis://:PASSWORD@host:6379`), use TLS (`rediss://`), and do not expose Redis to the network beyond the API and the workers.
- **Operator-only settings.** These live on the worker, never in a request: `--allow-private-networks` (without it a scan cannot reach private, loopback or link-local addresses, so a client cannot use the server to probe your internal network), `--proxy`, the brute-force password file (clients send inline `brute_force_passwords`) and the resume file location (`--state-dir`). Turn on `--allow-private-networks` only on a worker that should scan internal sites, and then only trusted clients should hold the token.
- **SSRF guard and proxies.** With a proxy the worker does not connect to the target itself: the proxy resolves and connects, so Plecost can only do an advisory DNS check and the proxy must enforce your egress policy (block private, loopback and link-local destinations). This applies to `--proxy` and also to `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` in the worker's environment, which Kubernetes pods often inherit from the cluster or node configuration. The worker logs one WARNING at startup (`SSRF protection is advisory: a proxy is in use, so the proxy must block private and internal destinations`) and `plecost-server worker --check` prints the same line, exit code unchanged. It stays silent when `--allow-private-networks` is on, because the guard is then off anyway.
- **Ceilings.** `--max-concurrency`, `--max-timeout`, `--max-rate-limit` and `--max-response-bytes` can only lower the built-in maximums (50, 120, 100, 16 MiB). They cannot raise them. A request above a ceiling is a 422.
- **Authorization.** One token means one level of trust: whoever has it can scan any URL the workers can reach. Plecost sends real requests to the target. Only scan sites you are authorized to test.

## License

`plecost-server` (the code under `plecost/server/`) has its own license: [plecost/server/LICENSE](../plecost/server/LICENSE). The Plecost CLI and library stay under the PolyForm Shield License 1.0.0.

In plain words, the server is free only for an organization that runs it on its own infrastructure, with its own staff, to scan its own sites. A consultancy that installs it at a client, or runs it for its clients, needs a commercial license, even if it charges nothing for it. For audits, use the CLI, which is free for that use. The LICENSE file is the binding text. For a commercial license, write to daniel@danielalfocea.com.
