"""Scan progress and worker heartbeat keys in Redis, plus the buffered progress writer.

Independent of plecost.server.models: records are plain TypedDicts validated with pydantic.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import TypedDict

from coredis import Redis, RedisCluster
from pydantic import TypeAdapter

logger = logging.getLogger("plecost.server")

type RedisClient = Redis[str] | RedisCluster[str]

SCAN_TTL = 86400
WORKER_TTL = 30
FLUSH_INTERVAL = 2.0


class ModuleProgress(TypedDict):
    current: int
    total: int


class ProgressRecord(TypedDict):
    created_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    current_module: str | None
    modules_done: list[str]
    per_module: dict[str, ModuleProgress]
    updated_at: datetime | None


class WorkerRecord(TypedDict):
    worker_id: str
    max_scans: int
    running: int
    updated_at: datetime


_progress = TypeAdapter(ProgressRecord)
_worker = TypeAdapter(WorkerRecord)


def progress_key(scan_id: str) -> str:
    return f"plecost:scan:{scan_id}:progress"


def cancel_key(scan_id: str) -> str:
    return f"plecost:scan:{scan_id}:cancel"


def worker_key(worker_id: str) -> str:
    return f"plecost:worker:{worker_id}"


def _empty() -> ProgressRecord:
    return ProgressRecord(
        created_at=None, started_at=None, finished_at=None, current_module=None,
        modules_done=[], per_module={}, updated_at=None,
    )


async def write_created(redis: RedisClient, scan_id: str, now: datetime, ttl: int = SCAN_TTL) -> None:
    rec = _empty()
    rec["created_at"] = now
    rec["updated_at"] = now
    await redis.set(progress_key(scan_id), _progress.dump_json(rec).decode(), ex=ttl)


async def read_progress(redis: RedisClient, scan_id: str) -> ProgressRecord | None:
    raw = await redis.get(progress_key(scan_id))
    return None if raw is None else _progress.validate_json(raw)


async def mark_cancel(redis: RedisClient, scan_id: str, ttl: int = SCAN_TTL) -> None:
    await redis.set(cancel_key(scan_id), "1", ex=ttl)


async def is_cancel_requested(redis: RedisClient, scan_id: str) -> bool:
    return await redis.get(cancel_key(scan_id)) is not None


class ProgressWriter:
    """Per running scan. The sync callbacks only mutate memory; one task flushes to Redis."""

    def __init__(
        self, redis: RedisClient, scan_id: str, started_at: datetime, interval: float = FLUSH_INTERVAL,
        ttl: int = SCAN_TTL,
    ) -> None:
        self._ttl = ttl
        self._redis = redis
        self._scan_id = scan_id
        self._interval = interval
        self._rec = _empty()
        self._rec["started_at"] = started_at
        self._task: asyncio.Task[None] | None = None

    def on_module_start(self, name: str) -> None:
        self._rec["current_module"] = name

    def on_module_done(self, name: str) -> None:
        self._rec["modules_done"].append(name)
        if self._rec["current_module"] == name:
            self._rec["current_module"] = None

    def on_module_progress(self, name: str, current: int, total: int) -> None:
        self._rec["per_module"][name] = ModuleProgress(current=current, total=total)

    async def _flush(self) -> None:
        # Always written: updated_at doubles as the scan heartbeat the api uses to detect lost scans.
        self._rec["updated_at"] = datetime.now(UTC)
        await self._redis.set(
            progress_key(self._scan_id), _progress.dump_json(self._rec).decode(), ex=self._ttl,
        )

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            try:
                await self._flush()
            except Exception:  # a Redis blip must not freeze updated_at for good: the api would call the scan lost
                logger.exception("progress flush failed")

    async def start(self) -> None:
        # Keep the api's created_at; start() is the only place that reads Redis.
        prev = await read_progress(self._redis, self._scan_id)
        if prev is not None:
            self._rec["created_at"] = prev["created_at"]
        await self._flush()
        self._task = asyncio.create_task(self._loop())

    async def stop(self, finished_at: datetime) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        self._rec["finished_at"] = finished_at
        await self._flush()


async def write_worker_heartbeat(
    redis: RedisClient, worker_id: str, max_scans: int, running: int, ttl: int = WORKER_TTL,
) -> None:
    rec = WorkerRecord(worker_id=worker_id, max_scans=max_scans, running=running, updated_at=datetime.now(UTC))
    await redis.set(worker_key(worker_id), _worker.dump_json(rec).decode(), ex=ttl)


async def read_workers(redis: RedisClient) -> list[WorkerRecord]:
    workers: list[WorkerRecord] = []
    async for key in redis.scan_iter(match=worker_key("*")):
        raw = await redis.get(key)
        if raw is not None:  # expired between SCAN and GET
            workers.append(_worker.validate_json(raw))
    return sorted(workers, key=lambda w: w["worker_id"])
