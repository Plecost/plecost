"""The streaq worker factory and the one task, run_scan. Shared by the worker and the api (enqueue only)."""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import pickle
import tempfile
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version

from pydantic import BaseModel, ConfigDict, JsonValue
from streaq import Worker
from streaq.task import AsyncRegisteredTask

from plecost.models import strip_url_userinfo
from plecost.reporters.json_reporter import JSONReporter
from plecost.reporters.sarif import to_sarif
from plecost.scanner import Scanner
from plecost.server import progress
from plecost.server.models import ScanRequest
from plecost.server.report_model import ScanReport
from plecost.server.settings import WorkerSettings

logger = logging.getLogger("plecost.server")

TOTAL_TIMEOUT_MARGIN = 60  # the scan ends this many seconds before streaq's hard timeout

type RunScanTask = AsyncRegisteredTask[[str], str]


class ScanCancelledError(Exception):
    """run_scan found the cancel mark before starting: no scan ran."""


class ScanOutput(BaseModel):
    """The envelope run_scan returns as a JSON string; the api parses it with `ScanOutput.model_validate_json`."""

    model_config = ConfigDict(extra="forbid")

    report: ScanReport
    sarif: JsonValue


async def run_heartbeat(beat: Callable[[], Awaitable[None]], interval: float) -> None:
    """Call `beat` right away, then every `interval` s. A failed beat is logged and retried, never fatal."""
    while True:
        try:
            await beat()
        except Exception:  # a Redis blip must not stop the heartbeat for good
            logger.exception("worker heartbeat failed")
        await asyncio.sleep(interval)


def effective_total_timeout(total_timeout: float | None, scan_timeout: int) -> float:
    """The request's total_timeout, or scan_timeout minus a margin so a partial result beats the hard kill."""
    return total_timeout if total_timeout is not None else max(1.0, float(scan_timeout - TOTAL_TIMEOUT_MARGIN))


@asynccontextmanager
async def temp_wordlist(passwords: list[str] | None) -> AsyncIterator[str | None]:
    """Write the inline passwords to a private temp file (0600) and always delete it."""
    if passwords is None:
        yield None
        return
    fd, path = tempfile.mkstemp(prefix="plecost-wl-", suffix=".txt")  # 0600

    def write() -> None:
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(passwords) + "\n")

    try:
        await asyncio.to_thread(write)
        yield path
    finally:
        with suppress(FileNotFoundError):
            os.unlink(path)


def _plecost_version() -> str:
    try:
        return version("plecost")
    except PackageNotFoundError:
        return "0"


def compress_result(data: object) -> bytes:
    """streaq serializer: the default pickle, zlib-compressed (the report is repetitive JSON, ~10x smaller)."""
    return zlib.compress(pickle.dumps(data), 6)


def decompress_result(raw: bytes) -> object:
    """streaq deserializer: zlib-compressed pickle, or a plain pickle written by 4.11 (it starts with 0x80, zlib with 0x78)."""
    return pickle.loads(zlib.decompress(raw) if raw[:1] == b"x" else raw)


async def purge_result(worker: Worker[None], scan_id: str) -> None:
    """Delete a finished scan's streaq result (key and index entry) and every plecost key of the scan."""
    async with worker.redis.pipeline(transaction=True) as pipe:
        pipe.zrem(worker._results_set, [scan_id])
        pipe.delete([worker._results_key + scan_id, progress.progress_key(scan_id), progress.cancel_key(scan_id)])


def build_worker(settings: WorkerSettings) -> tuple[Worker[None], RunScanTask]:
    """Build the streaq worker and its task. The api calls this too, only to enqueue (it never runs it)."""

    @asynccontextmanager
    async def lifespan() -> AsyncIterator[None]:
        async def beat() -> None:
            await progress.write_worker_heartbeat(
                worker.redis, worker.id, settings.max_scans, worker.running(), settings.heartbeat_ttl
            )

        task = asyncio.create_task(run_heartbeat(beat, settings.heartbeat_interval))
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    worker: Worker[None] = Worker(
        redis_url=settings.redis_url,
        concurrency=settings.max_scans,
        prefetch=1,
        idle_timeout=settings.idle_timeout,
        signing_secret=settings.signing_secret,
        serializer=compress_result,
        deserializer=decompress_result,
        grace_period=settings.shutdown_grace,
        lifespan=lifespan,
    )

    @worker.task(max_tries=1, timeout=settings.scan_timeout, ttl=settings.result_ttl)
    async def run_scan(request_json: str) -> str:
        scan_id = run_scan.context.task_id
        if await progress.is_cancel_requested(worker.redis, scan_id):
            logger.info("scan %s cancelled before start", scan_id)
            raise ScanCancelledError(scan_id)
        request = ScanRequest.model_validate_json(request_json)
        logger.info("scan %s started: %s", scan_id, strip_url_userinfo(request.url, {})[0])
        writer = progress.ProgressWriter(worker.redis, scan_id, datetime.now(UTC), ttl=settings.result_ttl)
        try:
            async with temp_wordlist(request.brute_force_passwords) as wordlist:
                opts = request.to_scan_options(
                    db_url=settings.db_url,
                    allow_private_networks=settings.allow_private_networks,
                    proxy=settings.proxy,
                    brute_force_wordlist=wordlist,
                    brute_force_resume=None,
                )
                opts.total_timeout = effective_total_timeout(opts.total_timeout, settings.scan_timeout)
                await writer.start()
                try:
                    result = await Scanner(
                        opts,
                        on_module_start=writer.on_module_start,
                        on_module_done=writer.on_module_done,
                        on_module_progress=writer.on_module_progress,
                    ).run()
                finally:
                    try:  # a progress write must never decide the outcome of the scan
                        await writer.stop(datetime.now(UTC))
                    except Exception:
                        logger.exception("scan %s: final progress flush failed", scan_id)
            result = dataclasses.replace(result, scan_id=scan_id)
            output = ScanOutput(
                report=ScanReport.model_validate_json(JSONReporter(result).to_string()),
                sarif=to_sarif([result], _plecost_version()),
            )
            logger.info("scan %s done", scan_id)
            return output.model_dump_json()
        except asyncio.CancelledError:
            logger.info("scan %s cancelled", scan_id)
            raise
        except Exception:
            logger.exception("scan %s failed", scan_id)
            raise

    return worker, run_scan
