"""Shared helpers for wordlist-scanning modules (plugins, themes)."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from datetime import date, timedelta
from typing import TYPE_CHECKING

import httpx
from packaging.version import InvalidVersion, Version

from plecost.engine.context import ScanContext

if TYPE_CHECKING:
    from plecost.database.store import CVEStore

MAX_ERRORS_PER_MODULE = 50
ABANDONED_AFTER = timedelta(days=730)


async def run_pool(items: Iterable[str], concurrency: int, fn: Callable[[str], Awaitable[None]]) -> None:
    """Run fn over items with `concurrency` workers: live tasks stay O(concurrency), not O(items)."""
    it = iter(items)  # shared iterator: next() never awaits, so workers cannot race

    async def worker() -> None:
        for item in it:
            await fn(item)

    await asyncio.gather(*[worker() for _ in range(max(1, concurrency))])


class Tally:
    """Counts probes and records at most MAX_ERRORS_PER_MODULE errors in the context."""

    def __init__(self, ctx: ScanContext, module: str) -> None:
        self._ctx, self._module = ctx, module
        self.checked = 0
        self.failed = 0

    def fail(self, target: str, exc: Exception) -> None:
        self.failed += 1
        if self.failed > MAX_ERRORS_PER_MODULE:
            return  # counted in coverage.failed, not stored
        kind = "timeout" if isinstance(exc, httpx.TimeoutException) else (
            "network" if isinstance(exc, httpx.TransportError) else "exception")
        self._ctx.add_error(self._module, target, f"{type(exc).__name__}: {exc}", kind)

    def done(self) -> None:
        self._ctx.mark_coverage(self._module, self.checked, self.failed)


async def load_meta(ctx: ScanContext, store: CVEStore | None, kind: str, slugs: list[str]) -> dict[str, tuple[str, str]]:
    """slug -> (latest_version, last_updated) from the local DB; {} if the DB is unavailable."""
    if not slugs:
        return {}
    if store is None:
        return {}
    try:
        return await store.get_wordlist_meta(kind, slugs)
    except Exception as exc:
        ctx.add_error("wordlist", kind, f"{type(exc).__name__}: {exc}", "exception")
        return {}


def is_outdated(installed: str | None, latest: str | None) -> bool:
    try:
        return bool(installed and latest and Version(installed) < Version(latest))
    except (InvalidVersion, ValueError):  # ValueError: int digit limit on huge versions
        return False


def is_abandoned(last_updated: str | None) -> bool:
    if not last_updated:
        return False
    try:
        return date.fromisoformat(last_updated[:10]) < date.today() - ABANDONED_AFTER
    except ValueError:
        return False
