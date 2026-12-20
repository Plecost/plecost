"""Shared worker factory for the streaq spike (workers and the enqueue-only process import this)."""
import asyncio
import os
import time

from streaq import Worker

URL = "redis://localhost:16390"
SECRET = "spike-secret-spike-secret-spike-secret"
T0 = time.time()


def log(msg: str) -> None:
    with open(os.environ.get("SPIKE_LOG", "spike.log"), "a") as f:
        f.write(f"{time.time():.2f} pid={os.getpid()} {msg}\n")


def build(concurrency: int = 1, prefetch: int | None = None, idle: float = 60, grace: int = 0) -> Worker:
    w = Worker(redis_url=URL, concurrency=concurrency, prefetch=prefetch, signing_secret=SECRET,
               idle_timeout=idle, grace_period=grace, id=os.environ.get("WID"))

    @w.task(max_tries=1, ttl=3600, name="long")
    async def long(secs: int, tag: str) -> str:
        log(f"START {tag} on {w.id}")
        try:
            await asyncio.sleep(secs)
        except asyncio.CancelledError:
            log(f"CANCELLED {tag} on {w.id}")
            raise
        log(f"END {tag} on {w.id}")
        return tag

    w.long = long  # spike only
    return w
