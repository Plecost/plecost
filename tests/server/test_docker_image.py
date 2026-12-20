"""Integration: build the real image and run its entrypoints (slow)."""

import os
import subprocess
import uuid
from collections.abc import Iterator
from importlib.metadata import version
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CONTEXT = "default" if os.environ.get("PLECOST_TEST_DOCKER_CONTEXT") else "lighter"


def _docker(*args: str, timeout: int = 900) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "--context", CONTEXT, *args],
        capture_output=True, text=True, timeout=timeout, check=False,
    )


@pytest.fixture(scope="module")
def image() -> Iterator[str]:
    tag = f"plecost-test-image:{uuid.uuid4().hex[:12]}"
    build = _docker("build", "-t", tag, str(ROOT))
    try:
        assert build.returncode == 0, build.stderr[-3000:]
        yield tag
    finally:
        _docker("rmi", "-f", tag)


def _run(image: str, *args: str, entrypoint: str | None = None) -> subprocess.CompletedProcess[str]:
    ep = ["--entrypoint", entrypoint] if entrypoint else []
    return _docker("run", "--rm", *ep, image, *args)


def test_plecost_version(image: str) -> None:
    r = _run(image, "--version")
    assert r.returncode == 0, r.stderr
    assert version("plecost") in r.stdout


def test_plecost_server_help_lists_api_and_worker(image: str) -> None:
    r = _run(image, "--help", entrypoint="plecost-server")
    assert r.returncode == 0, r.stderr
    assert "api" in r.stdout and "worker" in r.stdout


def test_optional_deps_importable(image: str) -> None:
    r = _run(image, "-c", "import asyncpg, uvloop, fastapi, streaq", entrypoint="python")
    assert r.returncode == 0, r.stderr
