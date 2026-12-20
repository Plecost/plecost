"""Server test fixtures: a throwaway Redis (docker, context lighter) and a fake WordPress site."""
from __future__ import annotations

import asyncio
import os
import secrets
import socket
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager

import pytest
import uvicorn

from tests.server.fake_wordpress import make_app
from tests.server.docker_context import DOCKER_CONTEXT


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ping(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            s.sendall(b"PING\r\n")
            return s.recv(16).startswith(b"+PONG")
    except OSError:
        return False


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    """PLECOST_TEST_REDIS_URL if set (it must be a dedicated/throwaway DB: tests may flush it), else a docker redis."""
    external = os.environ.get("PLECOST_TEST_REDIS_URL")
    if external:
        yield external
        return
    name = f"plecost-test-redis-{secrets.token_hex(4)}"
    port = _free_port()
    try:
        run = subprocess.run(
            ["docker", "--context", DOCKER_CONTEXT, "run", "-d", "--rm", "--name", name,
             "-p", f"127.0.0.1:{port}:6379", "redis:7-alpine"],
            check=False, capture_output=True, text=True, timeout=120,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        pytest.fail(f"No Redis: set PLECOST_TEST_REDIS_URL or install Docker (context lighter): {exc}")
    if run.returncode != 0:
        pytest.fail(f"No Redis: set PLECOST_TEST_REDIS_URL or fix Docker (context lighter): {run.stderr}")
    try:
        deadline = time.monotonic() + 30
        while not _ping(port):
            if time.monotonic() > deadline:
                pytest.fail(f"Redis container {name} did not answer PING in 30 s")
            time.sleep(0.2)
        yield f"redis://127.0.0.1:{port}/0"
    finally:
        subprocess.run(["docker", "--context", DOCKER_CONTEXT, "stop", "-t", "1", name], check=False, capture_output=True)


@asynccontextmanager
async def _serve(delay: float) -> AsyncIterator[str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(make_app(delay), host="127.0.0.1", port=port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            if task.done():
                await task
            await asyncio.sleep(0.02)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task


@pytest.fixture
async def fake_wordpress() -> AsyncIterator[str]:
    async with _serve(0.0) as url:
        yield url


@pytest.fixture
async def slow_fake_wordpress() -> AsyncIterator[str]:
    """Same site, ~0.5 s per request, to test cancelling mid-scan."""
    async with _serve(0.5) as url:
        yield url
