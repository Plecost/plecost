"""A real worker really tries the inline `brute_force_passwords` (and only those), masks the hit and deletes the temp wordlist."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from urllib.parse import parse_qs

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from plecost.server.report_model import ScanReport
from plecost.server.settings import WorkerSettings
from plecost.server.tasks import ScanOutput, build_worker
from tests.server.conftest import _free_port
from tests.server.fake_wordpress import make_app

SECRET = "test-secret"
GOOD = "s3cretPW-9"
CLI = [sys.executable, "-c", "from plecost.server.cli import main; main()"]


def _brute_site() -> tuple[Starlette, list[str]]:
    """fake_wordpress plus one REST user and a login that accepts exactly GOOD; also records the tried passwords."""
    tried: list[str] = []

    async def users(request: Request) -> Response:
        return JSONResponse([{"id": 1, "slug": "admin", "name": "Admin"}])

    async def login(request: Request) -> Response:
        if request.method == "GET":
            return HTMLResponse("<html><body>login</body></html>")
        form = parse_qs((await request.body()).decode())
        password = form.get("pwd", [""])[0]
        tried.append(password)
        if password == GOOD:
            return Response(status_code=302, headers={"set-cookie": "wordpress_logged_in_abc=1; path=/", "location": "/wp-admin/"})
        return HTMLResponse("<html><body>incorrect password</body></html>")

    app = make_app()
    app.router.routes[:0] = [Route("/wp-json/wp/v2/users", users), Route("/wp-login.php", login, methods=["GET", "POST"])]
    return app, tried


@asynccontextmanager
async def serve_app(app: Starlette) -> AsyncIterator[str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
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


@contextmanager
def worker_process(redis_url: str, tmp_path: Path, tmpdir: Path) -> Iterator[None]:
    log = (tmp_path / "worker.log").open("wb")
    proc = subprocess.Popen(
        [*CLI, "worker", "--redis-url", redis_url, "--signing-secret", SECRET,
         "--db-url", f"sqlite+aiosqlite:///{tmp_path}/none.db", "--max-scans", "1",
         "--state-dir", str(tmp_path / "state"), "--allow-private-networks"],
        stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1", "TMPDIR": str(tmpdir)},
    )  # fmt: skip
    try:
        yield
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


async def test_worker_uses_inline_passwords_masks_hit_and_deletes_wordlist(redis_url: str, tmp_path: Path) -> None:
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    app, tried = _brute_site()
    request = {
        "url": "", "force": True, "modules": ["users", "brute_force"], "brute_force": True,
        "brute_force_passwords": ["wrong-one", GOOD, "wrong-two"],
    }  # fmt: skip
    async with serve_app(app) as site:
        request["url"] = site
        with worker_process(redis_url, tmp_path, tmpdir):
            worker, run_scan = build_worker(WorkerSettings(redis_url=redis_url, signing_secret=SECRET, state_dir=tmp_path))
            async with worker:
                task = await run_scan.enqueue(json.dumps(request))
                res = await task.result(timeout=120)
                raw = res.result
    out = ScanOutput.model_validate_json(raw)
    assert isinstance(out.report, ScanReport)
    assert GOOD in tried and set(tried) <= {"wrong-one", GOOD, "wrong-two"}  # only the request's passwords
    found = [f for f in out.report.findings if f.id == "PC-BRU-001"]
    assert found
    assert f"{len(GOOD)} chars" in json.dumps(found[0].evidence)
    assert GOOD not in raw  # report and sarif
    assert not list(tmpdir.glob("plecost-wl-*"))
