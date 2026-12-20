"""E2E stack: docker compose (context lighter) with the real image, two workers and the DVWP lab, driven over HTTP."""
from __future__ import annotations

import os
import secrets
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from tests.server.docker_context import DOCKER_CONTEXT

COMPOSE_FILE = Path(__file__).with_name("docker-compose.server.yml")
LAB_URL = "http://wordpress"  # name of the lab on the compose network, as the workers see it

@dataclass(frozen=True)
class Stack:
    project: str
    env: dict[str, str]
    base_url: str
    lab_host_url: str
    token: str

    def compose(self, *args: str, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "--context", DOCKER_CONTEXT, "compose", "-p", self.project, "-f", str(COMPOSE_FILE), *args],
            capture_output=True, text=True, timeout=timeout, check=False, env=self.env,
        )  # fmt: skip

    def client(self, token: str | None = None) -> httpx.Client:
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        return httpx.Client(base_url=self.base_url, headers=headers, timeout=30)


def _host_port(stack_compose: Stack, service: str, port: int) -> str:
    out = stack_compose.compose("port", service, str(port))
    assert out.returncode == 0, out.stderr
    return "http://127.0.0.1:" + out.stdout.strip().rsplit(":", 1)[1]


def _wait(what: str, ok: Callable[[], bool], timeout: float) -> None:
    """Poll `ok()` until it returns True or `timeout` seconds pass."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if ok():
                return
        except httpx.HTTPError:
            pass
        time.sleep(3)
    raise AssertionError(f"timed out waiting for {what}")


@pytest.fixture(scope="session")
def stack() -> Iterator[Stack]:
    project = f"plecost-e2e-{uuid.uuid4().hex[:8]}"
    token = secrets.token_hex(24)
    env = {
        **os.environ,
        "E2E_TOKEN": token,
        "E2E_SECRET": secrets.token_hex(16),
        "E2E_REDIS_PASSWORD": secrets.token_hex(12),
    }
    probe = Stack(project, env, "", "", token)
    try:
        up = probe.compose("up", "-d", "--build")
        assert up.returncode == 0, up.stderr[-3000:]
        base_url = _host_port(probe, "api", 8000)
        lab_host_url = _host_port(probe, "wordpress", 80)
        s = Stack(project, env, base_url, lab_host_url, token)

        _wait("api /healthz", lambda: httpx.get(f"{base_url}/healthz", timeout=5).status_code == 200, 120)
        # setup.sh is done when its last fixture is served
        _wait(
            "the DVWP lab setup",
            lambda: "DVWP" in httpx.get(f"{lab_host_url}/wp-content/uploads/shell.php", timeout=10).text,
            600,
        )
        yield s
    finally:
        probe.compose("down", "-v", "--rmi", "local", "--remove-orphans", timeout=300)
