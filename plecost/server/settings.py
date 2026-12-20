"""Frozen settings for the api and the worker. Built by the CLI, validated on creation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

MIN_TOKEN_LENGTH = 32


@dataclass(frozen=True)
class ApiSettings:
    redis_url: str
    api_token: str
    signing_secret: str
    host: str = "127.0.0.1"
    port: int = 8000
    # Operator-raisable ceilings for request fields (the Pydantic bounds default to these).
    max_concurrency: int = 50
    max_timeout: int = 120
    max_rate_limit: int = 100
    max_response_bytes: int = 16 * 1024 * 1024
    # Same value as the worker's: the api builds the same streaq Worker (never runs it).
    scan_timeout: int = 7200

    def __post_init__(self) -> None:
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

    def __post_init__(self) -> None:
        if not self.signing_secret:
            raise ValueError("--signing-secret / PLECOST_SIGNING_SECRET is required")
        if self.max_scans < 1:
            raise ValueError("--max-scans must be at least 1")
