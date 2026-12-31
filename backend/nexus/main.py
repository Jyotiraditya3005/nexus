"""NEXUS application: wiring, middleware, background work, health and metrics."""
from __future__ import annotations

import asyncio
import hmac
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import func, select, text
from starlette.concurrency import run_in_threadpool
from starlette.routing import Route

from .api import control, identity, operations, sso
from .api.auth import bearer_token
from .audit.logger import checkpoint
from .audit.redaction import safe_error
from .bootstrap import bootstrap
from .config import get_settings
from .db.models import Approval, ApprovalStatus, Execution, ExecutionStatus, Organization
from .db.session import check_migrated, check_role, db_session, dispose_engine, get_engine, migrate
from .gateway import core
from .gateway.events import bus
from .gateway.mcp_ingress import MCPIngress
from .observability import (
    DB_POOL_IN_USE,
    PENDING_APPROVALS,
    QUEUE_DEPTH,
    configure_logging,
    configure_tracing,
    correlation_id,
    new_correlation_id,
)
from .policy import limiter
from .registry.mcp_client import manager
from .registry.service import health_check, reconcile

logger = logging.getLogger("nexus")

MAX_BODY_BYTES = 1024 * 1024
CHECKPOINT_SECONDS = 300
PURGE_SECONDS = 3600


async def _every(seconds: float, name: str, work) -> None:
    while True:
        await asyncio.sleep(seconds)
        try:
            await work()
        except Exception as exc:  # noqa: BLE001 - one bad round must not end the loop
            logger.error("%s failed: %s", name, safe_error(exc, 300))


def _checkpoint_all() -> None:
    with db_session() as db:
        for org_id in db.scalars(select(Organization.id)).all():
            checkpoint(db, org_id)


def _prepare() -> None:
    s = get_settings()
    if s.auto_migrate:
        migrate()
    else:
        check_migrated()
    if s.production:
        check_role()
    with db_session() as db:
        bootstrap(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    configure_tracing()
    s = get_settings()
    limiter.configure(s.redis_url)
    bus.bind(asyncio.get_running_loop())
    await run_in_threadpool(_prepare)
    await reconcile()
    ingress = MCPIngress()
    app.state.mcp = ingress
    tasks = [
        asyncio.create_task(_every(s.health_interval, "health check", health_check)),
        asyncio.create_task(_every(s.worker_interval, "execution worker", core.sweep)),
        asyncio.create_task(_every(CHECKPOINT_SECONDS, "audit checkpoint", lambda: run_in_threadpool(_checkpoint_all))),
        asyncio.create_task(_every(PURGE_SECONDS, "payload retention", lambda: run_in_threadpool(core.purge_payloads))),
    ]
    try:
        async with ingress.manager.run():
            yield
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await core.drain(s.tool_timeout)
        await manager.close()
        await run_in_threadpool(_checkpoint_all)
        bus.bind(None)
        dispose_engine()


class RequestContext:
    """Correlation id, body size limit, security headers and one access log line per request."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v.decode("latin-1") for k, v in scope["headers"]}
        cid = new_correlation_id(headers.get(b"x-request-id"))
        token = correlation_id.set(cid)
        started, status, received = time.perf_counter(), 0, 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > MAX_BODY_BYTES:
                raise HTTPException(413, "request body too large")
            return message

        async def send_with_headers(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message.setdefault("headers", []).extend(
                    [
                        (b"x-request-id", cid.encode()), (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
                    ]
                )
            await send(message)

        try:
            length = headers.get(b"content-length", "0")
            if length.isdigit() and int(length) > MAX_BODY_BYTES:
                await JSONResponse({"detail": "request body too large"}, 413)(scope, receive, send_with_headers)
            else:
                await self.app(scope, limited_receive, send_with_headers)
        finally:
            if scope["path"] not in ("/api/health", "/api/health/live", "/api/health/ready", "/metrics"):
                # The path only: query strings can hold search terms.
                logger.info("%s %s %s %.1fms", scope["method"], scope["path"], status, (time.perf_counter() - started) * 1000)
            correlation_id.reset(token)


app = FastAPI(
    title="NEXUS", version="2.1.0", description="Security gateway and control plane for AI agents using MCP tools.",
    lifespan=lifespan,
)


class _LazyCORS:
    """Reads the allowed origins on first use, so importing this module needs no configuration."""

    def __init__(self, app) -> None:
        self.inner, self.cors = app, None

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            # A configuration error must surface inside the lifespan. Raised out
            # here, uvicorn would take it for "no lifespan support" and keep running.
            await self.inner(scope, receive, send)
            return
        if self.cors is None:
            self.cors = CORSMiddleware(
                self.inner, allow_origins=get_settings().allowed_origins, allow_methods=["GET", "POST", "PATCH", "DELETE"],
                allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "Last-Event-ID", "X-Nexus-Org", "X-Request-ID"],
                expose_headers=["X-Request-ID", "Idempotent-Replay", "Content-Disposition"], max_age=600,
            )
        await self.cors(scope, receive, send)


app.add_middleware(_LazyCORS)
app.add_middleware(RequestContext)
for module in (identity, sso, control, operations):
    app.include_router(module.router)


class _MCPEndpoint:
    async def __call__(self, scope, receive, send) -> None:
        await app.state.mcp(scope, receive, send)


app.router.routes.append(Route("/mcp", endpoint=_MCPEndpoint(), include_in_schema=False))


# -------------------------------------------------------------- health --
@app.get("/api/health/live")
def live():
    return {"status": "ok"}


@app.get("/api/health/ready")
def ready():
    """Whether this instance can serve traffic. Upstream MCP outages do not make NEXUS itself unready."""
    checks = {"database": True, "rate_limiter": limiter.get_limiter().ping()}
    try:
        with db_session() as db:
            db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        checks["database"] = False
    ok = all(checks.values())
    return JSONResponse({"status": "ok" if ok else "unavailable", "checks": checks}, 200 if ok else 503)


app.get("/api/health")(ready)


def _gauges() -> None:
    with db_session() as db:
        PENDING_APPROVALS.set(db.scalar(select(func.count(Approval.id)).where(Approval.status == ApprovalStatus.pending)))
        QUEUE_DEPTH.set(db.scalar(select(func.count(Execution.id)).where(Execution.status == ExecutionStatus.approved)))
    checked_out = getattr(get_engine().pool, "checkedout", None)
    DB_POOL_IN_USE.set(checked_out() if checked_out else 0)


@app.get("/metrics", include_in_schema=False)
def metrics(authorization: str | None = Header(default=None)):
    s = get_settings()
    if s.metrics_token:
        if not hmac.compare_digest((bearer_token(authorization) or "").encode(), s.metrics_token.encode()):
            raise HTTPException(401, "a metrics token is required")
    elif s.production:
        raise HTTPException(404, "set NEXUS_METRICS_TOKEN to enable metrics")
    _gauges()
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
