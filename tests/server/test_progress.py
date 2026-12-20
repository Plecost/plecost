from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import TypeVar

from coredis import Redis
from coredis.commands.request import CommandRequest

from plecost.server.progress import (
    ProgressWriter,
    cancel_key,
    is_cancel_requested,
    mark_cancel,
    progress_key,
    read_progress,
    read_workers,
    worker_key,
    write_created,
    write_worker_heartbeat,
)

R = TypeVar("R")
NOW = datetime(2026, 1, 1, tzinfo=UTC)


class CountingRedis(Redis[str]):
    sets = 0

    async def execute_command(self, command: CommandRequest[R]) -> R:
        if command.name == b"SET":
            self.sets += 1
        return await super().execute_command(command)


@asynccontextmanager
async def open_redis(url: str) -> AsyncIterator[CountingRedis]:
    # Entered inside the test itself: coredis/anyio scopes must exit in the task that entered them.
    client = CountingRedis.from_url(url, decode_responses=True)
    assert isinstance(client, CountingRedis)
    async with client:
        await client.flushdb()
        try:
            yield client
        finally:
            await client.flushdb()


def test_keys() -> None:
    assert progress_key("a") == "plecost:scan:a:progress"
    assert cancel_key("a") == "plecost:scan:a:cancel"
    assert worker_key("w") == "plecost:worker:w"


async def test_callbacks_only_touch_memory(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        w = ProgressWriter(redis, "s1", NOW, interval=0.2)
        await w.start()
        base = redis.sets
        for i in range(5000):
            w.on_module_progress("plugins", i, 5000)
        w.on_module_start("a")
        w.on_module_done("a")
        assert redis.sets == base  # no await in between: callbacks cannot have written
        await asyncio.sleep(0.5)
        await w.stop(NOW)
        # at least the final flush (proves the counter sees real SETs), never 5000
        assert 1 <= redis.sets - base <= 5


async def test_round_trip_created_progress_finished(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        assert await read_progress(redis, "s2") is None
        await write_created(redis, "s2", NOW)
        rec = await read_progress(redis, "s2")
        assert rec is not None and rec["created_at"] == NOW and rec["started_at"] is None
        assert 86000 < await redis.ttl(progress_key("s2")) <= 86400

        w = ProgressWriter(redis, "s2", NOW, interval=0.1)
        await w.start()
        w.on_module_start("plugins")
        w.on_module_progress("plugins", 3, 10)
        await asyncio.sleep(0.35)  # at least one periodic flush
        mid = await read_progress(redis, "s2")
        assert mid is not None
        assert mid["created_at"] == NOW  # kept from the api's write
        assert mid["current_module"] == "plugins"
        assert mid["per_module"]["plugins"] == {"current": 3, "total": 10}
        assert mid["finished_at"] is None

        w.on_module_done("plugins")
        w.on_module_progress("plugins", 10, 10)
        done_at = datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
        await w.stop(done_at)  # final flush: nothing waited for a tick
        end = await read_progress(redis, "s2")
        assert end is not None
        assert end["finished_at"] == done_at
        assert end["modules_done"] == ["plugins"] and end["current_module"] is None
        assert end["per_module"]["plugins"] == {"current": 10, "total": 10}
        assert 86000 < await redis.ttl(progress_key("s2")) <= 86400


async def test_stop_flushes_without_any_tick(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        w = ProgressWriter(redis, "s3", NOW, interval=60)
        await w.start()
        w.on_module_start("x")
        await w.stop(NOW)
        rec = await read_progress(redis, "s3")
        assert rec is not None and rec["current_module"] == "x" and rec["finished_at"] == NOW


async def test_cancel_flag(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        assert not await is_cancel_requested(redis, "s4")
        await mark_cancel(redis, "s4")
        assert await is_cancel_requested(redis, "s4")
        assert 86000 < await redis.ttl(cancel_key("s4")) <= 86400


async def test_worker_heartbeat_expires(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        await write_worker_heartbeat(redis, "w1", max_scans=2, running=1, ttl=1)
        workers = await read_workers(redis)
        assert [(w["worker_id"], w["max_scans"], w["running"]) for w in workers] == [("w1", 2, 1)]
        await asyncio.sleep(1.5)
        assert await read_workers(redis) == []


async def test_read_workers_lists_two(redis_url: str) -> None:
    async with open_redis(redis_url) as redis:
        await write_worker_heartbeat(redis, "wb", max_scans=4, running=0)
        await write_worker_heartbeat(redis, "wa", max_scans=2, running=2)
        await redis.set("plecost:scan:x:progress", "{}")  # must not be picked up
        workers = await read_workers(redis)
        assert [w["worker_id"] for w in workers] == ["wa", "wb"]
        assert 0 < await redis.ttl(worker_key("wa")) <= 30
