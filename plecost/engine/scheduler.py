from __future__ import annotations

import asyncio
from collections.abc import Callable

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient, current_module
from plecost.modules.base import ScanModule


# Modules that only read the home page / headers (or no network at all).
# Everything else sends probes to extra paths and is skipped when passive_only=True.
PASSIVE_MODULES = frozenset({
    "fingerprint", "waf", "plugins", "themes", "http_headers", "ssl_tls",
    "content_analysis", "wp_hardening", "cves", "supply_chain",
})


class Scheduler:
    def __init__(
        self,
        modules: list[ScanModule],
        on_module_start: Callable[[str], None] | None = None,
        on_module_done: Callable[[str], None] | None = None,
    ) -> None:
        self._modules = modules
        self._on_module_start = on_module_start
        self._on_module_done = on_module_done

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        skip = set(ctx.opts.skip_modules)
        only = set(ctx.opts.modules) if ctx.opts.modules else None
        passive = ctx.opts.passive_only

        active: dict[str, ScanModule] = {}
        for m in self._modules:
            if m.name in skip or (only is not None and m.name not in only) or (
                passive and m.name not in PASSIVE_MODULES
            ):
                ctx.set_status(m.name, "skipped")
            else:
                active[m.name] = m

        events: dict[str, asyncio.Event] = {name: asyncio.Event() for name in active}
        timeout = ctx.opts.module_timeout

        async def run_module(m: ScanModule) -> None:
            started = False
            current_module.set(m.name)  # each gather() coroutine runs in its own task context
            try:
                for dep in m.depends_on:
                    if dep in events:
                        await events[dep].wait()
                started = True
                if self._on_module_start:
                    self._on_module_start(m.name)
                try:
                    async with asyncio.timeout(timeout) as limit:
                        await m.run(ctx, http)
                    ctx.set_status(m.name, "completed")
                except TimeoutError as e:
                    if limit.expired():
                        ctx.set_status(m.name, "timed_out")
                        ctx.add_error(m.name, ctx.url, f"module exceeded {timeout}s", "timeout")
                    else:  # raised by the module itself, not by our deadline
                        ctx.set_status(m.name, "failed")
                        ctx.add_error(m.name, ctx.url, f"{type(e).__name__}: {e}", "timeout")
                except Exception as e:
                    ctx.set_status(m.name, "failed")
                    ctx.add_error(m.name, ctx.url, f"{type(e).__name__}: {e}", "exception")
                if self._on_module_done:
                    self._on_module_done(m.name)
            except asyncio.CancelledError:
                # total_timeout cancelled the scan: running modules are cut, waiting ones never ran
                ctx.set_status(m.name, "timed_out" if started else "skipped")
                raise
            finally:
                events[m.name].set()

        try:
            await asyncio.gather(*[run_module(m) for m in active.values()])
        finally:
            # modules swallow request errors, so surface SSRF refusals explicitly
            for host, url in http.out_of_scope.items():
                ctx.add_error("http", url, f"OutOfScope: {host} is outside --scope and was not requested", "out_of_scope")
            for host, url in http.blocked.items():
                ctx.add_error("http", url, f"BlockedDestinationError: destination {host} is not a public address", "blocked")
