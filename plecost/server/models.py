"""Request and response models of the plecost REST server (pydantic only, no fastapi)."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from plecost.models import ScanOptions
from plecost.server.report_model import ScanReport

MAX_RESPONSE_BYTES_CEILING = 16 * 1024 * 1024
MAX_WORDLIST_SIZE = 10_000  # above the full lists (about 5,000 plugins, 1,000 themes)
_API_ONLY = {"brute_force_passwords"}

_Password = Annotated[str, Field(max_length=256)]
_Name = Annotated[str, Field(max_length=256)]  # module name, scope host or slug
_HeaderName = Annotated[str, Field(max_length=256)]
_HeaderValue = Annotated[str, Field(max_length=8192)]
_OptionKey = Annotated[str, Field(max_length=128)]
_OptionValue = Annotated[str, Field(max_length=8192)]


class ScanRequest(BaseModel):
    """One field per ScanOptions field the client may set (see the contract test)."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(pattern=r"^https?://\S+$", max_length=2048, description="Target URL, http or https only.")
    concurrency: int = Field(10, ge=1, le=50, description="Concurrent requests to the target.")
    timeout: int = Field(10, ge=1, le=120, description="Per-request timeout in seconds.")
    modules: list[_Name] | None = Field(None, max_length=100, description="Modules to run; null runs all.")
    skip_modules: list[_Name] = Field(default_factory=list, max_length=100, description="Modules to skip.")
    credentials: tuple[str, str] | None = Field(None, description="WordPress (user, password) for authenticated checks.")
    stealth: bool = Field(False, description="Stealth mode (fewer, slower requests).")
    aggressive: bool = Field(False, description="Aggressive mode.")
    user_agent: str = Field("Plecost/4.0", max_length=512, description="User-Agent sent to the target.")
    random_user_agent: bool = Field(False, description="Rotate the User-Agent.")
    verify_ssl: bool = Field(True, description="Verify the target TLS certificate.")
    force: bool = Field(False, description="Scan even if WordPress is not detected.")
    deep: bool = Field(False, description="Full wordlists instead of the fast top-N lists.")
    module_options: dict[_OptionKey, Annotated[dict[_OptionKey, _OptionValue], Field(max_length=50)]] = Field(
        default_factory=dict, max_length=50, description="Per-module options, plain strings only."
    )
    brute_force: bool = Field(False, description="Enable the brute-force module.")
    brute_force_combine: bool = Field(False, description="Combine users and passwords.")
    brute_force_use_defaults: bool = Field(False, description="Use the built-in password list.")
    require_cve_db: bool = Field(False, description="Fail if the CVE database is unavailable or empty.")
    total_timeout: float | None = Field(None, gt=0, description="Seconds for the whole scan; partial result on expiry.")
    module_timeout: float | None = Field(None, gt=0, description="Seconds per module.")
    passive_only: bool = Field(False, description="Run passive modules only.")
    max_response_bytes: int = Field(
        2_000_000, ge=1, le=MAX_RESPONSE_BYTES_CEILING, description="Cap on response bodies read by modules."
    )
    plugin_wordlist_size: int | None = Field(None, ge=0, le=MAX_WORDLIST_SIZE, description="Plugins to probe.")
    theme_wordlist_size: int | None = Field(None, ge=0, le=MAX_WORDLIST_SIZE, description="Themes to probe.")
    max_evidence_chars: int | None = Field(4000, ge=1, le=100_000, description="Cap on evidence strings.")
    headers: dict[_HeaderName, _HeaderValue] = Field(default_factory=dict, max_length=50, description="Extra request headers.")
    rate_limit: float | None = Field(None, gt=0, le=100, description="Max requests per second to the target.")
    scope: list[_Name] = Field(default_factory=list, max_length=100, description="Extra in-scope hosts.")
    follow_redirects: bool = Field(True, description="Follow redirects by default.")
    brute_force_xmlrpc_multicall: bool = Field(False, description="Use xmlrpc multicall (WordPress < 4.4).")
    plugin_slugs: list[_Name] | None = Field(None, max_length=MAX_WORDLIST_SIZE, description="Exact plugin slugs to probe, in order.")
    theme_slugs: list[_Name] | None = Field(None, max_length=MAX_WORDLIST_SIZE, description="Exact theme slugs to probe, in order.")
    brute_force_passwords: list[_Password] | None = Field(
        None, max_length=10_000, description="Inline passwords for brute force (max 10,000, 256 chars each)."
    )

    def to_scan_options(
        self,
        *,
        db_url: str | None,
        allow_private_networks: bool,
        proxy: str | None,
        brute_force_wordlist: str | None,
        brute_force_resume: str | None,
    ) -> ScanOptions:
        """Build the real ScanOptions; operator-only values come from the arguments.

        ScanOptions.__post_init__ runs here: ValueError (bad header, slug, wordlist size)
        and TypeError propagate, and the API must answer 422 for both.
        """
        data = self.model_dump(exclude=_API_ONLY)
        return ScanOptions(
            **data,
            db_url=db_url,
            allow_private_networks=allow_private_networks,
            proxy=proxy,
            brute_force_wordlist=brute_force_wordlist,
            brute_force_resume=brute_force_resume,
        )


class ScanStatus(StrEnum):
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"
    cancelled = "cancelled"
    lost = "lost"


class ModuleProgress(BaseModel):
    current: int = Field(description="Items checked so far.")
    total: int = Field(description="Items to check.")


class ScanProgress(BaseModel):
    current_module: str | None = Field(None, description="Module running now.")
    modules_done: list[str] = Field(default_factory=list, description="Finished modules.")
    per_module: dict[str, ModuleProgress] = Field(default_factory=dict, description="Wordlist progress per module.")
    updated_at: datetime | None = Field(None, description="Last progress write.")


class ScanAccepted(BaseModel):
    id: UUID = Field(description="Scan id.")
    status_url: str = Field(description="URL to poll for the scan state.")


class ScanState(BaseModel):
    id: UUID = Field(description="Scan id.")
    status: ScanStatus = Field(description="Current status.")
    created_at: datetime = Field(description="When the scan was queued.")
    started_at: datetime | None = Field(None, description="When a worker started it.")
    finished_at: datetime | None = Field(None, description="When it ended.")
    progress: ScanProgress | None = Field(None, description="Live progress.")
    error: str | None = Field(None, description="Failure reason, if any.")
    result: ScanReport | None = Field(None, description="Scan report once done.")


class Stats(BaseModel):
    queued: int = Field(description="Scans waiting for a worker.")
    running: int = Field(description="Scans running.")
    workers: int = Field(description="Workers with a live heartbeat.")
    capacity: int = Field(description="Total concurrent scans the workers accept.")


class Health(BaseModel):
    status: Literal["ok", "degraded"] = Field(description="ok when Redis answers.")
    redis: bool = Field(description="Redis reachable.")


class ErrorResponse(BaseModel):
    detail: str = Field(description="Error message.")
