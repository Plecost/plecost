"""Frozen settings for the api and the worker. Built by the CLI, validated on creation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

MIN_TOKEN_LENGTH = 32
# Built-in maximums of the request fields (the Pydantic bounds in models.py). The operator ceilings can
# only lower them, never raise them.
BUILTIN_MAX_CONCURRENCY = 50
BUILTIN_MAX_TIMEOUT = 120
BUILTIN_MAX_RATE_LIMIT = 100
BUILTIN_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_RESULT_TTL = 86400
MIN_RESULT_TTL = 60
MAX_RESULT_TTL = 7 * 86400
LOST_MARGIN = 30  # a running scan is lost after idle_timeout + this many seconds without progress


def _check_idle_timeout(idle_timeout: int) -> None:
    # Lazy import: progress imports coredis, an optional extra.
    from plecost.server.progress import FLUSH_INTERVAL

    # Progress is flushed every FLUSH_INTERVAL: a threshold near it would flip live scans to `lost`.
    if idle_timeout < 1 or idle_timeout + LOST_MARGIN < 3 * FLUSH_INTERVAL:
        raise ValueError(
            f"--idle-timeout {idle_timeout} is too small: idle-timeout + {LOST_MARGIN} s must be at least "
            f"3x the {FLUSH_INTERVAL} s progress flush interval, and idle-timeout at least 1"
        )


def _check_result_ttl(result_ttl: int) -> None:
    if not MIN_RESULT_TTL <= result_ttl <= MAX_RESULT_TTL:
        raise ValueError(f"--result-ttl {result_ttl} is outside {MIN_RESULT_TTL}..{MAX_RESULT_TTL} seconds")


@dataclass(frozen=True)
class ApiSettings:
    redis_url: str
    api_token: str
    signing_secret: str
    host: str = "127.0.0.1"
    port: int = 8000
    # Operator ceilings for request fields: they can only lower the built-in maximums.
    max_concurrency: int = BUILTIN_MAX_CONCURRENCY
    max_timeout: int = BUILTIN_MAX_TIMEOUT
    max_rate_limit: int = BUILTIN_MAX_RATE_LIMIT
    max_response_bytes: int = BUILTIN_MAX_RESPONSE_BYTES
    # Same value as the worker's: the api builds the same streaq Worker (never runs it).
    scan_timeout: int = 7200
    # The workers' --idle-timeout: a running scan is `lost` after idle_timeout + 30 s without progress.
    idle_timeout: int = 60
    # The workers' --result-ttl: the api writes its progress and cancel keys with the same lifetime.
    result_ttl: int = DEFAULT_RESULT_TTL

    def __post_init__(self) -> None:
        _check_result_ttl(self.result_ttl)
        for flag, value, builtin in (
            ("--max-concurrency", self.max_concurrency, BUILTIN_MAX_CONCURRENCY),
            ("--max-timeout", self.max_timeout, BUILTIN_MAX_TIMEOUT),
            ("--max-rate-limit", self.max_rate_limit, BUILTIN_MAX_RATE_LIMIT),
            ("--max-response-bytes", self.max_response_bytes, BUILTIN_MAX_RESPONSE_BYTES),
        ):
            if not 1 <= value <= builtin:
                raise ValueError(
                    f"{flag} {value} is outside 1..{builtin}: it can only lower the built-in maximum of {builtin}"
                )
        _check_idle_timeout(self.idle_timeout)
        if len(self.api_token) < MIN_TOKEN_LENGTH:
            raise ValueError(
                f"--api-token / PLECOST_API_TOKEN is required and must be at least "
                f"{MIN_TOKEN_LENGTH} characters"
            )
        if not self.signing_secret:
            raise ValueError("--signing-secret / PLECOST_SIGNING_SECRET is required")


@dataclass(frozen=True)
class WorkerSettings:
    redis_url: str
    signing_secret: str
    state_dir: Path
    max_scans: int = 4
    db_url: str | None = None
    allow_private_networks: bool = False
    proxy: str | None = None
    scan_timeout: int = 7200
    shutdown_grace: int = 300
    idle_timeout: int = 60
    heartbeat_interval: float = 10.0
    heartbeat_ttl: int = 30
    result_ttl: int = DEFAULT_RESULT_TTL

    def __post_init__(self) -> None:
        _check_result_ttl(self.result_ttl)
        if not self.signing_secret:
            raise ValueError("--signing-secret / PLECOST_SIGNING_SECRET is required")
        if self.heartbeat_interval <= 0 or self.heartbeat_ttl <= self.heartbeat_interval:
            raise ValueError("--heartbeat-interval must be > 0 and smaller than --heartbeat-ttl")
        _check_idle_timeout(self.idle_timeout)
        if self.max_scans < 1:
            raise ValueError("--max-scans must be at least 1")
