"""plecost-server entrypoint: `api` and `worker` subcommands, every option also an env var."""

from __future__ import annotations

import asyncio
import importlib
import logging
import sys
from pathlib import Path
from types import ModuleType
from typing import Annotated

import typer

from plecost.server.settings import ApiSettings, WorkerSettings
from plecost.server.tasks import build_worker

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
) -> ApiSettings:
    """Pure builder: raises ValueError on a missing or short token or a missing secret."""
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
    )


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(2)


def _load_module(name: str) -> ModuleType:
    """Import a module written by a later task; a clear failure while it does not exist."""
    try:
        return importlib.import_module(name)
    except ImportError as exc:
        raise _fail(f"{name} is not available: {exc}") from exc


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
            help="Ceiling for a request's concurrency.",
        ),
    ] = 50,
    max_timeout: Annotated[
        int,
        typer.Option(
            "--max-timeout", envvar="PLECOST_MAX_TIMEOUT", help="Ceiling for a request's timeout."
        ),
    ] = 120,
    max_rate_limit: Annotated[
        int,
        typer.Option(
            "--max-rate-limit",
            envvar="PLECOST_MAX_RATE_LIMIT",
            help="Ceiling for a request's rate_limit.",
        ),
    ] = 100,
    max_response_bytes: Annotated[
        int,
        typer.Option(
            "--max-response-bytes",
            envvar="PLECOST_MAX_RESPONSE_BYTES",
            help="Ceiling for a request's max_response_bytes.",
        ),
    ] = 16 * 1024 * 1024,
    scan_timeout: ScanTimeout = 7200,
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
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    import uvicorn

    asgi_app = _load_module("plecost.server.app").create_app(settings)
    uvicorn.run(asgi_app, host=settings.host, port=settings.port)


async def _ping(redis_url: str) -> None:
    import coredis

    client = coredis.Redis.from_url(redis_url)
    try:
        await client.ping()
    finally:
        client.connection_pool.disconnect()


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
    idle_timeout: Annotated[
        int,
        typer.Option(
            "--idle-timeout",
            envvar="PLECOST_IDLE_TIMEOUT",
            help="Seconds before a stuck queue message is reclaimed.",
        ),
    ] = 60,
    check: Annotated[
        bool,
        typer.Option("--check", help="Validate settings, build the worker, ping Redis, exit."),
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
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    server, _ = build_worker(settings)
    if check:
        try:
            asyncio.run(_ping(settings.redis_url))
        except Exception as exc:
            raise _fail(f"cannot reach Redis at {settings.redis_url}: {exc}") from exc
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
