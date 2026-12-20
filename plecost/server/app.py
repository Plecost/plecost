"""The REST API: auth, endpoints and the streaq-status to ScanState mapping."""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ValidationError
from streaq import Worker
from streaq.task import TaskStatus
from streaq.types import StreaqCancelled

from plecost.server import progress
from plecost.server.models import (
    ErrorResponse,
    Health,
    ScanAccepted,
    ScanProgress,
    ScanRequest,
    ScanState,
    ScanStatus,
    Stats,
)
from plecost.server.settings import LOST_MARGIN, ApiSettings, WorkerSettings
from plecost.server.tasks import (
    RunScanTask,
    ScanCancelledError,
    ScanOutput,
    build_worker,
    purge_result,
)

logger = logging.getLogger("plecost.server")

RECONNECT_DELAY = 1.0  # seconds between Redis connection attempts at startup
RESULT_WAIT = 5  # the result exists once status is DONE; this only bounds a broken store
TAGS: list[str | Enum] = ["scans"]

type Responses = dict[int | str, dict[str, object]]


class ApiState:
    """Per-app state: the streaq worker (never run) and the typed task used to enqueue."""

    def __init__(self, settings: ApiSettings) -> None:
        self.settings = settings
        self.worker: Worker[None]
        self.run_scan: RunScanTask
        self.worker, self.run_scan = build_worker(
            WorkerSettings(
                redis_url=settings.redis_url,
                signing_secret=settings.signing_secret,
                state_dir=Path("/nonexistent"),  # the api never runs a scan
                scan_timeout=settings.scan_timeout,
                result_ttl=settings.result_ttl,
            )
        )
        self.ready = False
        self.stop = asyncio.Event()


def _errors(*codes: int) -> Responses:
    return {c: {"model": ErrorResponse, "description": ErrorResponse.__name__} for c in codes}


class ValidationFailure(BaseModel):
    """422 body: FastAPI's list for schema errors, or a plain message for ScanOptions errors."""

    detail: str | list[dict[str, object]]


def _state(request: Request) -> ApiState:
    state: ApiState = request.app.state.api
    return state


# Declared as an HTTP bearer scheme so the OpenAPI document shows it; checked by hand below.
_bearer = HTTPBearer(auto_error=False, description="The server token (`--api-token`).")


def _auth(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]
) -> ApiState:
    state = _state(request)
    # compare_digest on bytes: str comparison raises on non-ASCII input
    if credentials is None or not secrets.compare_digest(
        credentials.credentials.encode(), state.settings.api_token.encode()
    ):
        raise HTTPException(401, "invalid or missing bearer token", headers={"WWW-Authenticate": "Bearer"})
    if not state.ready:
        raise HTTPException(503, "Redis is not reachable")
    return state


Authed = Annotated[ApiState, Depends(_auth)]


def _ms(value: int) -> datetime:
    return datetime.fromtimestamp(value / 1000, UTC)


async def _fetch(state: ApiState, scan_id: UUID) -> tuple[ScanState, ScanOutput | None] | None:
    sid = scan_id.hex
    worker = state.worker
    st = await worker.status_by_id(sid)
    if st is None:
        return None
    prog = await progress.read_progress(worker.redis, sid)
    cancelled = await progress.is_cancel_requested(worker.redis, sid)
    now = datetime.now(UTC)
    scan = ScanState(
        id=scan_id,
        status=ScanStatus.queued,
        created_at=(prog["created_at"] if prog and prog["created_at"] else now),
        started_at=prog["started_at"] if prog else None,
        finished_at=prog["finished_at"] if prog else None,
        progress=ScanProgress.model_validate(prog) if prog else None,
        error=None,
        result=None,
    )
    output: ScanOutput | None = None
    if st == TaskStatus.DONE:
        try:
            res = await worker.result_by_id(sid, timeout=RESULT_WAIT)
        except TimeoutError:
            scan.status, scan.error = ScanStatus.failed, "result unavailable"
            return scan, None
        scan.started_at = scan.started_at or _ms(res.start_time)
        scan.finished_at = scan.finished_at or _ms(res.finish_time)
        if res.success:
            raw = res.result
            if not isinstance(raw, str):
                scan.status, scan.error = ScanStatus.failed, "malformed task result"
                return scan, None
            try:
                output = ScanOutput.model_validate_json(raw)
            except ValidationError:  # e.g. a newer worker during a rolling deploy
                scan.status, scan.error = ScanStatus.failed, "result format not understood by this api version"
                return scan, None
            scan.status, scan.result = ScanStatus.done, output.report
        else:
            exc = res.exception
            if isinstance(exc, StreaqCancelled | ScanCancelledError):
                scan.status = ScanStatus.cancelled
            else:
                scan.status = ScanStatus.failed
                text = str(exc) or type(exc).__name__
                scan.error = "worker lost or shut down" if "Max retry attempts reached" in text else text
    elif st == TaskStatus.RUNNING:
        scan.status = ScanStatus.running
        # started_at is only written by a worker: the api's created_at never counts as a heartbeat.
        if (
            prog and prog["started_at"] and prog["updated_at"]
            and (now - prog["updated_at"]).total_seconds() > state.settings.idle_timeout + LOST_MARGIN
        ):
            scan.status = ScanStatus.lost
    elif cancelled:
        scan.status = ScanStatus.cancelled
    return scan, output


def create_app(settings: ApiSettings) -> FastAPI:
    state = ApiState(settings)

    async def supervise(first_attempt: asyncio.Event) -> None:
        """Connect to Redis, retrying until it works; hold the worker context open until shutdown.

        Enter and exit happen in this one task. Redis going away later needs nothing: coredis reconnects
        on the next command.
        """
        while not state.stop.is_set():
            try:
                async with state.worker:
                    state.ready = True
                    first_attempt.set()
                    await state.stop.wait()
            except Exception:  # coredis errors arrive wrapped in an ExceptionGroup
                logger.exception("cannot connect to Redis; retrying in %s s", RECONNECT_DELAY)
            state.ready = False
            first_attempt.set()
            with suppress(TimeoutError):
                await asyncio.wait_for(state.stop.wait(), RECONNECT_DELAY)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        first_attempt = asyncio.Event()
        task = asyncio.create_task(supervise(first_attempt))
        await first_attempt.wait()  # startup waits for one attempt, never for Redis to be up
        try:
            yield
        finally:
            state.stop.set()
            await task

    app = FastAPI(
        title="Plecost server",
        version="1",
        description="Queue WordPress security scans and read their results. Every route but /healthz needs "
        "`Authorization: Bearer <token>`.",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.api = state

    @app.get("/openapi.json", include_in_schema=False)
    async def openapi(_: Authed) -> JSONResponse:
        return JSONResponse(app.openapi())

    @app.get("/docs", include_in_schema=False)
    async def docs(_: Authed) -> HTMLResponse:
        return get_swagger_ui_html(openapi_url="/openapi.json", title="Plecost server")

    @app.post(
        "/v1/scans",
        status_code=202,
        response_model=ScanAccepted,
        tags=TAGS,
        summary="Queue a scan",
        responses={**_errors(401, 503), 422: {"model": ValidationFailure, "description": "Invalid request"}},
    )
    async def create_scan(body: ScanRequest, api: Authed) -> ScanAccepted:
        s = api.settings
        if body.concurrency > s.max_concurrency or body.timeout > s.max_timeout or (
            body.rate_limit is not None and body.rate_limit > s.max_rate_limit
        ) or body.max_response_bytes > s.max_response_bytes:
            raise HTTPException(422, "request exceeds this server's configured ceilings")
        try:  # dummy operator args: only ScanOptions.__post_init__ validation matters here
            body.to_scan_options(
                db_url=None, allow_private_networks=False, proxy=None,
                brute_force_wordlist=None, brute_force_resume=None,
            )
        except (ValueError, TypeError, ValidationError) as exc:
            raise HTTPException(422, str(exc)) from exc
        task = api.run_scan.enqueue(body.model_dump_json())
        # Written before the enqueue so the worker's progress writer keeps this created_at.
        await progress.write_created(api.worker.redis, task.id, datetime.now(UTC), api.settings.result_ttl)
        await task
        scan_id = UUID(task.id)
        return ScanAccepted(id=scan_id, status_url=f"/v1/scans/{scan_id}")

    @app.get(
        "/v1/scans/{scan_id}",
        response_model=ScanState,
        tags=TAGS,
        summary="Scan state, progress and report",
        responses=_errors(401, 404, 503),
    )
    async def get_scan(scan_id: UUID, api: Authed) -> ScanState:
        found = await _fetch(api, scan_id)
        if found is None:
            raise HTTPException(404, "scan not found or expired")
        return found[0]

    @app.get(
        "/v1/scans/{scan_id}/sarif",
        tags=TAGS,
        summary="SARIF 2.1.0 document of a finished scan",
        responses={
            200: {"description": "SARIF 2.1.0", "content": {"application/sarif+json": {}}},
            **_errors(401, 404, 409, 503),
        },
    )
    async def get_sarif(scan_id: UUID, api: Authed) -> JSONResponse:
        found = await _fetch(api, scan_id)
        if found is None:
            raise HTTPException(404, "scan not found or expired")
        if found[1] is None:
            raise HTTPException(409, f"scan is {found[0].status.value}, not done")
        return JSONResponse(found[1].sarif, media_type="application/sarif+json")

    @app.delete(
        "/v1/scans/{scan_id}",
        status_code=202,
        response_model=ScanState,
        tags=TAGS,
        summary="Cancel a scan",
        responses=_errors(401, 404, 503),
    )
    async def cancel_scan(scan_id: UUID, api: Authed) -> ScanState:
        if await _fetch(api, scan_id) is None:
            raise HTTPException(404, "scan not found or expired")
        await progress.mark_cancel(api.worker.redis, scan_id.hex, api.settings.result_ttl)
        await api.worker.abort_by_id(scan_id.hex, timeout=0)
        found = await _fetch(api, scan_id)
        if found is None:
            raise HTTPException(404, "scan not found or expired")
        return found[0]

    @app.delete(
        "/v1/scans/{scan_id}/result",
        status_code=204,
        tags=TAGS,
        summary="Purge the stored result of a finished scan",
        responses=_errors(401, 404, 409, 503),
    )
    async def purge_scan(scan_id: UUID, api: Authed) -> Response:
        st = await api.worker.status_by_id(scan_id.hex)
        if st is None:
            raise HTTPException(404, "scan not found, expired or already purged")
        if st != TaskStatus.DONE:  # DONE means the result key exists: finished, failed or cancelled
            raise HTTPException(409, "scan has not finished: cancel it first or wait")
        await purge_result(api.worker, scan_id.hex)
        return Response(status_code=204)

    @app.get(
        "/v1/stats",
        response_model=Stats,
        tags=["stats"],
        summary="Queue and worker capacity",
        responses=_errors(401, 503),
    )
    async def stats(api: Authed) -> Stats:
        workers = await progress.read_workers(api.worker.redis)
        running = sum(w["running"] for w in workers)
        # streaq keeps running and buffered messages in the stream too: queued = stream length - running
        # (approximate while a worker holds its one prefetched scan).
        in_stream = await api.worker.queue_size(include_scheduled=False)
        return Stats(
            queued=max(0, in_stream - running),
            running=running,
            workers=len(workers),
            capacity=sum(w["max_scans"] for w in workers),
        )

    @app.get(
        "/healthz",
        response_model=Health,
        tags=["health"],
        summary="Liveness and Redis reachability (no auth)",
        responses={503: {"model": Health, "description": "Redis unreachable"}},
    )
    async def healthz(request: Request) -> JSONResponse:
        api = _state(request)
        ok = False
        if api.ready:
            try:
                ok = bool(await api.worker.redis.ping())
            except Exception:  # any Redis failure means degraded
                ok = False
        body = Health(status="ok" if ok else "degraded", redis=ok)
        return JSONResponse(body.model_dump(mode="json"), status_code=200 if ok else 503)

    return app
