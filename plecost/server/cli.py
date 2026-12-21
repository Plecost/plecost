"""plecost-server entrypoint: `api` and `worker` subcommands, every option also an env var."""

from __future__ import annotations

import asyncio
import importlib
import logging
import sys
from pathlib import Path
from typing import Annotated

import typer

from plecost.server.settings import (
    BUILTIN_MAX_CONCURRENCY,
    BUILTIN_MAX_RATE_LIMIT,
    BUILTIN_MAX_RESPONSE_BYTES,
    BUILTIN_MAX_TIMEOUT,
    DEFAULT_RESULT_TTL,
    ApiSettings,
    WorkerSettings,
)

# Heavy imports (fastapi, uvicorn, streaq) live inside the commands: main() must be able to print the
# missing-extra message before anything imports them.

_REQUIRED_MODULES = ("fastapi", "uvicorn", "streaq")
MISSING_EXTRA_MESSAGE = (
    'plecost was installed without the server feature: pip install "plecost[server]"'
)

app = typer.Typer(help="Plecost server: REST API and scan workers.", no_args_is_help=True)

RedisUrl = Annotated[
    str, typer.Option("--redis-url", envvar="PLECOST_REDIS_URL", help="Redis URL.")
]
SigningSecret = Annotated[
    str | None,
    typer.Option(
        "--signing-secret",
        envvar="PLECOST_SIGNING_SECRET",
        help="Shared secret signing queue payloads (api and worker must match). Required.",
    ),
]
ScanTimeout = Annotated[
    int,
    typer.Option("--scan-timeout", envvar="PLECOST_SCAN_TIMEOUT", help="Max seconds per scan."),
]
IdleTimeout = Annotated[
    int,
    typer.Option(
        "--idle-timeout",
        envvar="PLECOST_IDLE_TIMEOUT",
        help="Seconds before a stuck queue message is reclaimed (set the same value on api and workers).",
    ),
]
ResultTtl = Annotated[
    int,
    typer.Option(
        "--result-ttl",
        envvar="PLECOST_RESULT_TTL",
        help="Seconds a finished scan's result lives in Redis (60..604800; set the same value on api and workers).",
    ),
]


def api_settings(
    *,
    redis_url: str,
    api_token: str | None,
    signing_secret: str | None,
    host: str,
    port: int,
    max_concurrency: int,
    max_timeout: int,
    max_rate_limit: int,
    max_response_bytes: int,
    scan_timeout: int,
    idle_timeout: int = 60,
    result_ttl: int = DEFAULT_RESULT_TTL,
) -> ApiSettings:
    """Pure builder: raises ValueError on a missing or short token, a missing secret or a ceiling above the built-in maximum."""
    return ApiSettings(
        redis_url=redis_url,
        api_token=api_token or "",
        signing_secret=signing_secret or "",
        host=host,
        port=port,
        max_concurrency=max_concurrency,
        max_timeout=max_timeout,
        max_rate_limit=max_rate_limit,
        max_response_bytes=max_response_bytes,
        scan_timeout=scan_timeout,
        idle_timeout=idle_timeout,
        result_ttl=result_ttl,
    )


def worker_settings(
    *,
    redis_url: str,
    signing_secret: str | None,
    max_scans: int,
    db_url: str | None,
    allow_private_networks: bool,
    proxy: str | None,
    state_dir: Path,
    scan_timeout: int,
    shutdown_grace: int,
    idle_timeout: int,
    heartbeat_interval: float = 10.0,
    heartbeat_ttl: int = 30,
    result_ttl: int = DEFAULT_RESULT_TTL,
) -> WorkerSettings:
    """Pure builder: raises ValueError on a missing secret or max_scans < 1."""
    return WorkerSettings(
        redis_url=redis_url,
        signing_secret=signing_secret or "",
        state_dir=state_dir,
        max_scans=max_scans,
        db_url=db_url,
        allow_private_networks=allow_private_networks,
        proxy=proxy,
        scan_timeout=scan_timeout,
        shutdown_grace=shutdown_grace,
        idle_timeout=idle_timeout,
        heartbeat_interval=heartbeat_interval,
        heartbeat_ttl=heartbeat_ttl,
        result_ttl=result_ttl,
    )


PROXY_WARNING = (
    "SSRF protection is advisory: a proxy is in use, so the proxy must block private and internal destinations"
)


def _proxy_warning(settings: WorkerSettings) -> str | None:
    """PROXY_WARNING when the SSRF guard is on but a proxy (flag or HTTP_PROXY/HTTPS_PROXY/ALL_PROXY env) turns it advisory."""
    from plecost.engine.http_client import _env_proxy_set

    if settings.allow_private_networks or not (settings.proxy or _env_proxy_set()):
        return None
    return PROXY_WARNING


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(2)


@app.command()
def api(
    redis_url: RedisUrl = "redis://localhost:6379",
    api_token: Annotated[
        str | None,
        typer.Option(
            "--api-token",
            envvar="PLECOST_API_TOKEN",
            help="Bearer token clients must send (min 32 characters). Required.",
        ),
    ] = None,
    signing_secret: SigningSecret = None,
    host: Annotated[
        str, typer.Option("--host", envvar="PLECOST_HOST", help="Bind address.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", envvar="PLECOST_PORT", help="Bind port.")] = 8000,
    max_concurrency: Annotated[
        int,
        typer.Option(
            "--max-concurrency",
            envvar="PLECOST_MAX_CONCURRENCY",
            help=f"Ceiling for a request's concurrency; lowers the built-in maximum of {BUILTIN_MAX_CONCURRENCY}.",
        ),
    ] = BUILTIN_MAX_CONCURRENCY,
    max_timeout: Annotated[
        int,
        typer.Option(
            "--max-timeout", envvar="PLECOST_MAX_TIMEOUT", help=f"Ceiling for a request's timeout; lowers the built-in maximum of {BUILTIN_MAX_TIMEOUT}."
        ),
    ] = BUILTIN_MAX_TIMEOUT,
    max_rate_limit: Annotated[
        int,
        typer.Option(
            "--max-rate-limit",
            envvar="PLECOST_MAX_RATE_LIMIT",
            help=f"Ceiling for a request's rate_limit; lowers the built-in maximum of {BUILTIN_MAX_RATE_LIMIT}.",
        ),
    ] = BUILTIN_MAX_RATE_LIMIT,
    max_response_bytes: Annotated[
        int,
        typer.Option(
            "--max-response-bytes",
            envvar="PLECOST_MAX_RESPONSE_BYTES",
            help=f"Ceiling for a request's max_response_bytes; lowers the built-in maximum of {BUILTIN_MAX_RESPONSE_BYTES}.",
        ),
    ] = BUILTIN_MAX_RESPONSE_BYTES,
    scan_timeout: ScanTimeout = 7200,
    idle_timeout: IdleTimeout = 60,
    result_ttl: ResultTtl = DEFAULT_RESULT_TTL,
) -> None:
    """Run the REST API."""
    try:
        settings = api_settings(
            redis_url=redis_url,
            api_token=api_token,
            signing_secret=signing_secret,
            host=host,
            port=port,
            max_concurrency=max_concurrency,
            max_timeout=max_timeout,
            max_rate_limit=max_rate_limit,
            max_response_bytes=max_response_bytes,
            scan_timeout=scan_timeout,
            idle_timeout=idle_timeout,
            result_ttl=result_ttl,
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    import uvicorn

    from plecost.server.app import create_app

    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)


def _masked(text: str, url: str) -> str:
    """`text` with `url` shown without its user:password."""
    from plecost.models import strip_url_userinfo

    return text.replace(url, strip_url_userinfo(url, {})[0])


async def _ping(redis_url: str) -> None:
    import coredis

    async with coredis.Redis.from_url(redis_url) as client:
        await client.ping()


async def _db_error(db_url: str) -> str | None:
    """Why the CVE DB is not ready (missing file, no tables); raises for a URL/driver that can never work."""
    from plecost.database.engine import make_engine
    from plecost.database.update import _resolve_db_url, db_status

    url, _ = _resolve_db_url(db_url)  # DatabaseUpdateError: unsupported URL
    await make_engine(url).dispose()  # ModuleNotFoundError: asyncpg missing
    return (await db_status(db_url)).error


@app.command()
def worker(
    redis_url: RedisUrl = "redis://localhost:6379",
    signing_secret: SigningSecret = None,
    max_scans: Annotated[
        int,
        typer.Option("--max-scans", envvar="PLECOST_MAX_SCANS", help="Concurrent scans."),
    ] = 4,
    db_url: Annotated[
        str | None,
        typer.Option("--db-url", envvar="PLECOST_DB_URL", help="CVE database URL."),
    ] = None,
    allow_private_networks: Annotated[
        bool,
        typer.Option(
            "--allow-private-networks/--no-allow-private-networks",
            envvar="PLECOST_ALLOW_PRIVATE_NETWORKS",
            help="Let scans reach private/loopback addresses (disables the SSRF guard).",
        ),
    ] = False,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", envvar="PLECOST_PROXY", help="Outbound proxy for scans."),
    ] = None,
    state_dir: Annotated[
        Path,
        typer.Option(
            "--state-dir",
            envvar="PLECOST_STATE_DIR",
            help="Directory for brute-force resume files.",
        ),
    ] = Path.home() / ".plecost" / "state",
    scan_timeout: ScanTimeout = 7200,
    shutdown_grace: Annotated[
        int,
        typer.Option(
            "--shutdown-grace",
            envvar="PLECOST_SHUTDOWN_GRACE",
            help="Seconds running scans get to finish on shutdown.",
        ),
    ] = 300,
    idle_timeout: IdleTimeout = 60,
    result_ttl: ResultTtl = DEFAULT_RESULT_TTL,
    heartbeat_interval: Annotated[
        float,
        typer.Option(
            "--heartbeat-interval",
            envvar="PLECOST_HEARTBEAT_INTERVAL",
            help="Seconds between worker heartbeats (advanced).",
            hidden=True,
        ),
    ] = 10.0,
    heartbeat_ttl: Annotated[
        int,
        typer.Option(
            "--heartbeat-ttl",
            envvar="PLECOST_HEARTBEAT_TTL",
            help="Seconds a worker heartbeat lives in Redis (advanced).",
            hidden=True,
        ),
    ] = 30,
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help="Validate settings, build the worker, ping Redis (and read --db-url if given), exit.",
        ),
    ] = False,
) -> None:
    """Run a scan worker."""
    try:
        settings = worker_settings(
            redis_url=redis_url,
            signing_secret=signing_secret,
            max_scans=max_scans,
            db_url=db_url,
            allow_private_networks=allow_private_networks,
            proxy=proxy,
            state_dir=state_dir,
            scan_timeout=scan_timeout,
            shutdown_grace=shutdown_grace,
            idle_timeout=idle_timeout,
            heartbeat_interval=heartbeat_interval,
            heartbeat_ttl=heartbeat_ttl,
            result_ttl=result_ttl,
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    from plecost.server.tasks import build_worker

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per scan request would flood the worker log
    server, _ = build_worker(settings)
    warning = _proxy_warning(settings)
    if warning is not None:
        if check:
            typer.echo(f"warning: {warning}")
        else:
            logging.getLogger(__name__).warning(warning)
    if check:
        try:
            asyncio.run(_ping(settings.redis_url))
        except Exception as exc:
            raise _fail(_masked(f"cannot reach Redis at {settings.redis_url}: {exc}", settings.redis_url)) from exc
    if settings.db_url is not None:
        try:
            error = asyncio.run(_db_error(settings.db_url))
        except Exception as exc:
            raise _fail(_masked(f"cannot use the CVE database at {settings.db_url}: {exc}", settings.db_url)) from exc
        if error is not None:
            msg = _masked(
                f"CVE database not ready ({error}); scans run without CVEs until update-db finishes", settings.db_url
            )
            if check:
                typer.echo(f"warning: {msg}")
            else:
                logging.getLogger(__name__).warning(msg)
    if check:
        typer.echo("ok")
        return
    server.run_sync()


def main() -> None:
    for name in _REQUIRED_MODULES:
        try:
            importlib.import_module(name)
        except ImportError:
            print(MISSING_EXTRA_MESSAGE, file=sys.stderr)
            raise SystemExit(2) from None
    app()
