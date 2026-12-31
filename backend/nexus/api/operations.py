"""Tool calls, executions, approvals, audit, security analysis, statistics and the live stream."""
from __future__ import annotations

import asyncio
import csv
import io
import json
import time
from datetime import datetime, timedelta
from statistics import quantiles
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, selectinload
from starlette.concurrency import run_in_threadpool

from ..audit import logger as audit
from ..db.models import (
    Agent,
    Approval,
    ApprovalStatus,
    AuditEvent,
    Execution,
    ExecutionStatus,
    MCPServer,
)
from ..db.session import db_session, get_db
from ..gateway import core
from ..gateway.events import bus
from ..policy.limiter import get_limiter
from ..security import copilot, incidents
from ..util import utcnow
from .auth import Principal, bearer_token, current_principal, require, require_agent, resolve_principal
from .schemas import (
    ApprovalOut,
    AuditEventOut,
    AuditPage,
    DecisionIn,
    ExecutionOut,
    ExecutionPage,
    PlaygroundIn,
    ToolCallIn,
    VoteOut,
)

router = APIRouter(prefix="/api")

IdempotencyKey = Header(default=None, max_length=200, alias="Idempotency-Key")


def _execution_out(ex: Execution, agent_name: str) -> ExecutionOut:
    return ExecutionOut.model_validate(
        {k: getattr(ex, k) for k in ExecutionOut.model_fields if k != "agent_name"} | {"agent_name": agent_name}
    )


def _approval_out(a: Approval, agent_name: str) -> ApprovalOut:
    ex = a.execution
    return ApprovalOut(
        id=a.id, execution_id=ex.id, agent_name=agent_name, server_name=ex.server_name, tool_name=ex.tool_name,
        arguments=ex.arguments, justification=ex.justification, submitted_by=ex.submitted_by, risk_level=a.risk_level,
        risk_score=ex.risk_score, risk_factors=ex.risk_factors or [], status=ApprovalStatus(a.status).value,
        required_approvals=a.required_approvals, round=a.round, votes=[VoteOut.model_validate(v) for v in a.votes if v.round == a.round],
        created_at=a.created_at, expires_at=a.expires_at, resolved_at=a.resolved_at,
    )


# ---------------------------------------------------------- tool calls --
async def _submit(principal: Principal, call: core.ToolCall, response: Response) -> ExecutionOut:
    try:
        ex, replayed = await core.submit_tool_call(principal, call)
    except core.GatewayError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    if replayed:
        response.headers["Idempotent-Replay"] = "true"
    return _execution_out(ex, principal.name)


@router.post("/tools/execute", response_model=ExecutionOut)
async def execute_tool(
    payload: ToolCallIn, response: Response, principal: Principal = Depends(require_agent),
    idempotency_key: str | None = IdempotencyKey,
):
    """Call a tool as an agent. The agent's identity comes only from its API key."""
    return await _submit(
        principal,
        core.ToolCall(
            payload.server_name, payload.tool_name, payload.arguments, idempotency_key, payload.justification, "rest"
        ),
        response,
    )


@router.post("/playground/execute", response_model=ExecutionOut)
async def playground_execute(
    payload: PlaygroundIn, response: Response, principal: Principal = Depends(require("playground:use")),
    idempotency_key: str | None = IdempotencyKey,
):
    """
    Try a call as one of your agents, from the dashboard, without handling its
    key. It is a real call under that agent's policies, recorded with your name.
    """

    def _agent() -> Agent | None:
        with db_session() as db:
            return db.scalar(
                select(Agent).where(Agent.id == payload.agent_id, Agent.org_id == principal.org_id, Agent.active.is_(True))
            )

    agent = await run_in_threadpool(_agent)
    if agent is None:
        raise HTTPException(404, "active agent not found")
    acting = Principal("agent", agent.id, agent.name, agent.org_id, agent.role)
    return await _submit(
        acting,
        core.ToolCall(
            payload.server_name, payload.tool_name, payload.arguments, idempotency_key, payload.justification,
            "playground", principal.name,
        ),
        response,
    )


# ---------------------------------------------------------- executions --
def _visible_executions(principal: Principal):
    """Agents see only their own history. People need permission, and see their organization's."""
    if principal.kind == "agent":
        return Execution.agent_id == principal.id
    if not principal.can("executions:read"):
        raise HTTPException(403, "this action needs the 'executions:read' permission")
    return Execution.org_id == principal.org_id


@router.get("/executions", response_model=ExecutionPage)
def list_executions(
    principal: Principal = Depends(current_principal), db: Session = Depends(get_db),
    status: ExecutionStatus | None = None, agent_id: str | None = None, server_name: str | None = None,
    tool_name: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
):
    where = [_visible_executions(principal)]
    for column, value in (
        (Execution.status, status), (Execution.agent_id, agent_id), (Execution.server_name, server_name),
        (Execution.tool_name, tool_name),
    ):
        if value is not None:
            where.append(column == value)
    rows = db.execute(
        select(Execution, Agent.name).join(Agent).where(*where).order_by(Execution.started_at.desc()).limit(limit).offset(offset)
    )
    items = [_execution_out(ex, name) for ex, name in rows]
    return ExecutionPage(items=items, total=db.scalar(select(func.count(Execution.id)).where(*where)))


def _execution(db: Session, principal: Principal, execution_id: str):
    row = db.execute(
        select(Execution, Agent.name).join(Agent).where(Execution.id == execution_id, _visible_executions(principal))
    ).first()
    if row is None:
        raise HTTPException(404, "execution not found")
    return row


@router.get("/executions/{execution_id}", response_model=ExecutionOut)
def get_execution(execution_id: str, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return _execution_out(*_execution(db, principal, execution_id))


@router.get("/executions/{execution_id}/events", response_model=list[AuditEventOut])
def execution_events(execution_id: str, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    """The complete, ordered trail of one execution, for replay."""
    ex, _ = _execution(db, principal, execution_id)
    return db.scalars(select(AuditEvent).where(AuditEvent.execution_id == ex.id).order_by(AuditEvent.seq)).all()


# ----------------------------------------------------------- approvals --
def _approvals_query(principal: Principal):
    q = (
        select(Approval, Agent.name)
        .join(Execution, Approval.execution_id == Execution.id).join(Agent, Execution.agent_id == Agent.id)
        .options(selectinload(Approval.votes), selectinload(Approval.execution))
    )
    if principal.kind == "agent":
        return q.where(Execution.agent_id == principal.id)
    if not principal.can("approvals:read"):
        raise HTTPException(403, "this action needs the 'approvals:read' permission")
    return q.where(Approval.org_id == principal.org_id)


def _one_approval(principal: Principal, approval_id: str) -> ApprovalOut:
    with db_session() as db:
        row = db.execute(_approvals_query(principal).where(Approval.id == approval_id)).first()
        if row is None:
            raise HTTPException(404, "approval not found")
        return _approval_out(*row)


@router.get("/approvals", response_model=list[ApprovalOut])
def list_approvals(
    principal: Principal = Depends(current_principal), db: Session = Depends(get_db),
    status: ApprovalStatus | None = None, limit: int = Query(100, ge=1, le=200),
):
    q = _approvals_query(principal).order_by(Approval.created_at.desc()).limit(limit)
    return [_approval_out(*row) for row in db.execute(q.where(Approval.status == status) if status else q)]


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalOut)
async def decide_approval(
    approval_id: str, payload: DecisionIn, principal: Principal = Depends(require("approvals:decide"))
):
    """Approve or deny. The reviewer is always the signed-in person; there is no field to claim otherwise."""
    if principal.kind != "user":
        raise HTTPException(403, "only a signed-in person can decide an approval")
    reason = (payload.reason or "").strip() or None
    try:
        _, ready = await run_in_threadpool(core.decide, approval_id, principal, approve=payload.approve, reason=reason)
    except core.GatewayError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    if ready:
        await core.run_approved(ready)
    return await run_in_threadpool(_one_approval, principal, approval_id)


@router.post("/approvals/{approval_id}/cancel", response_model=ApprovalOut)
def cancel_approval(approval_id: str, principal: Principal = Depends(current_principal)):
    """Withdraw a pending request: by the agent that made it, or by an administrator."""
    if principal.kind != "agent" and not principal.can("agents:manage"):
        raise HTTPException(403, "only the requesting agent or an administrator can cancel a request")
    try:
        core.cancel(approval_id, principal)
    except core.GatewayError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    return _one_approval(principal, approval_id)


# --------------------------------------------------------------- audit --
def _audit_filter(
    event_type: str | None = Query(None, max_length=64), agent_name: str | None = None, server_name: str | None = None,
    actor_name: str | None = None, execution_id: str | None = None, since: datetime | None = None, until: datetime | None = None,
) -> list:
    where = []
    if event_type:  # "policy" matches "policy.denied" and "policy.changed"; "policy.denied" matches itself
        where.append((AuditEvent.event_type == event_type) | AuditEvent.event_type.startswith(event_type + ".", autoescape=True))
    for column, value in (
        (AuditEvent.agent_name, agent_name), (AuditEvent.server_name, server_name),
        (AuditEvent.actor_name, actor_name), (AuditEvent.execution_id, execution_id),
    ):
        if value:
            where.append(column == value)
    if since:
        where.append(AuditEvent.timestamp >= since)
    if until:
        where.append(AuditEvent.timestamp < until)
    return where


@router.get("/audit/events", response_model=AuditPage)
def list_audit_events(
    principal: Principal = Depends(require("audit:read")), db: Session = Depends(get_db), where: list = Depends(_audit_filter),
    before_seq: int | None = None, limit: int = Query(100, ge=1, le=500),
):
    q = select(AuditEvent).where(AuditEvent.org_id == principal.org_id, *where)
    if before_seq is not None:
        q = q.where(AuditEvent.seq < before_seq)
    items = db.scalars(q.order_by(AuditEvent.seq.desc()).limit(limit)).all()
    return AuditPage(items=items, next_before_seq=items[-1].seq if len(items) == limit else None)


@router.get("/audit/verify")
def verify_audit(principal: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    """Recompute the hash chain and compare it with the signed checkpoints."""
    return audit.verify(db, principal.org_id)


@router.post("/audit/checkpoint")
def create_checkpoint(principal: Principal = Depends(require("audit:export")), db: Session = Depends(get_db)):
    """Sign the current chain head. Keep the result somewhere NEXUS cannot modify."""
    return audit.checkpoint(db, principal.org_id)


_EXPORT = (
    "seq", "timestamp", "event_type", "actor_type", "actor_name", "agent_name", "server_name", "tool_name",
    "execution_id", "correlation_id", "detail", "prev_hash", "hash",
)


def _csv_cell(value) -> str:
    text = json.dumps(value) if isinstance(value, (dict, list)) else "" if value is None else str(value)
    # Spreadsheets run cells that start like a formula.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/audit/export")
def export_audit(
    format: Literal["csv", "json"] = "csv", principal: Principal = Depends(require("audit:export")),
    where: list = Depends(_audit_filter), db: Session = Depends(get_db),
):
    audit.record(db, org_id=principal.org_id, event_type="audit.exported", actor=principal.actor, detail={"format": format})
    db.commit()

    def rows():
        with db_session() as session:
            q = select(AuditEvent).where(AuditEvent.org_id == principal.org_id, *where).order_by(AuditEvent.seq)
            for e in session.scalars(q.execution_options(yield_per=500)):
                yield {k: getattr(e, k) for k in _EXPORT} | {"timestamp": e.timestamp.isoformat()}

    def as_csv():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(_EXPORT)
        for row in rows():
            writer.writerow([_csv_cell(row[k]) for k in _EXPORT])
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
        yield buffer.getvalue()

    def as_json():
        yield "["
        for i, row in enumerate(rows()):
            yield (",\n" if i else "\n") + json.dumps(row)
        yield "\n]\n"

    csv_wanted = format == "csv"
    return StreamingResponse(
        as_csv() if csv_wanted else as_json(), media_type="text/csv" if csv_wanted else "application/json",
        headers={"Content-Disposition": f'attachment; filename="nexus-audit.{format}"'},
    )


# ------------------------------------------------------------ security --
@router.get("/security/analyze")
def analyze(
    role: str | None = Query(None, max_length=100), use_llm: bool = True,
    principal: Principal = Depends(require("security:analyze")), db: Session = Depends(get_db),
):
    if not get_limiter().hit(f"analyze:{principal.org_id}", 10, 60):
        raise HTTPException(429, "too many analyses; try again in a minute")
    return copilot.analyze(db, principal.org_id, role, use_llm)


@router.get("/security/trends")
def security_trends(
    days: int = Query(14, ge=1, le=90), principal: Principal = Depends(require("security:analyze")), db: Session = Depends(get_db)
):
    return copilot.trends(db, principal.org_id, days)


@router.get("/security/incidents")
def security_incidents(
    days: int = Query(7, ge=1, le=30), principal: Principal = Depends(require("security:analyze")), db: Session = Depends(get_db)
):
    return incidents.find(db, principal.org_id, days)


# ---------------------------------------------------------- statistics --
def _p95(values: list[float]) -> float | None:
    if not values:
        return None
    return round(values[0] if len(values) == 1 else quantiles(values, n=20, method="inclusive")[-1], 2)


def _counts(db: Session, column, where) -> dict[str, int]:
    rows = db.execute(select(column, func.count(Execution.id)).where(*where).group_by(column))
    return {getattr(k, "value", k): n for k, n in rows if k is not None}


@router.get("/stats/overview")
def overview(principal: Principal = Depends(require("executions:read")), db: Session = Depends(get_db)):
    """Aggregates over the last 24 hours, computed by the database rather than from a page of recent rows."""
    since = utcnow() - timedelta(hours=24)
    recent = (Execution.org_id == principal.org_id, Execution.started_at >= since)
    refused = case((Execution.policy_decision == "deny", 1), else_=0)
    calls, blocked, failed, agents = db.execute(
        select(
            func.count(Execution.id), func.sum(refused),
            func.sum(case((Execution.status == ExecutionStatus.failed, 1), else_=0)), func.count(Execution.agent_id.distinct()),
        ).where(*recent)
    ).one()
    bucket = copilot._bucket(db, "hour")
    hourly = db.execute(
        select(bucket, func.count(Execution.id), func.sum(refused)).where(*recent).group_by(bucket).order_by(bucket)
    )
    latencies = db.execute(
        select(Execution.gateway_ms, Execution.duration_ms).where(*recent).order_by(Execution.started_at.desc()).limit(5000)
    ).all()
    servers = db.execute(select(MCPServer.status, func.count(MCPServer.id)).where(MCPServer.org_id == principal.org_id).group_by(MCPServer.status))
    return {
        "calls": calls, "blocked": int(blocked or 0), "failed": int(failed or 0), "active_agents": agents,
        "pending_approvals": db.scalar(
            select(func.count(Approval.id)).where(Approval.org_id == principal.org_id, Approval.status == ApprovalStatus.pending)
        ),
        "gateway_p95_ms": _p95([g for g, _ in latencies if g is not None]),
        "upstream_p95_ms": _p95([u for _, u in latencies if u is not None]),
        "servers": {status: n for status, n in servers},
        "by_risk": _counts(db, Execution.risk_level, recent),
        "by_outcome": _counts(db, Execution.status, recent),
        "top_tools": [
            {"tool": f"{server}.{tool}", "allowed": n - int(b), "blocked": int(b)}
            for server, tool, n, b in db.execute(
                select(Execution.server_name, Execution.tool_name, func.count(Execution.id), func.sum(refused))
                .where(*recent).group_by(Execution.server_name, Execution.tool_name)
                .order_by(func.count(Execution.id).desc()).limit(8)
            )
        ],
        "hourly": [{"hour": h, "allowed": n - int(b), "blocked": int(b)} for h, n, b in hourly],
    }


# -------------------------------------------------------------- stream --
POLL_SECONDS = 2.0
HEARTBEAT_SECONDS = 15.0
RECHECK_SECONDS = 30.0


@router.get("/stream/events")
async def stream_events(
    request: Request, principal: Principal = Depends(require("audit:read")), authorization: str | None = Header(default=None),
    last_event_id: str | None = Header(default=None),
):
    """
    Server-sent events. The credential goes in the Authorization header, like
    everywhere else, never in the URL (so read it with fetch, not EventSource).
    Send Last-Event-ID to resume after a disconnect without missing anything.
    """

    def _start() -> int:
        with db_session() as db:
            return db.scalar(select(func.max(AuditEvent.seq)).where(AuditEvent.org_id == principal.org_id)) or 0

    def _next(after: int) -> list[tuple[int, str]]:
        with db_session() as db:
            rows = db.scalars(
                select(AuditEvent).where(AuditEvent.org_id == principal.org_id, AuditEvent.seq > after)
                .order_by(AuditEvent.seq).limit(200)
            )
            return [(e.seq, AuditEventOut.model_validate(e).model_dump_json()) for e in rows]

    def _still_valid() -> bool:
        with db_session() as db:
            current = resolve_principal(db, bearer_token(authorization))
            return current is not None and current.can("audit:read")

    cursor = int(last_event_id) if last_event_id and last_event_id.isdigit() else await run_in_threadpool(_start)

    async def events():
        nonlocal cursor
        waiter = bus.subscribe()
        beat = checked = time.monotonic()
        try:
            yield ": connected\n\n"
            while True:
                waiter.clear()
                batch = await run_in_threadpool(_next, cursor)
                for seq, body in batch:
                    cursor = seq
                    yield f"id: {seq}\ndata: {body}\n\n"
                if batch:
                    beat = time.monotonic()
                    continue
                now = time.monotonic()
                if now - checked > RECHECK_SECONDS:
                    checked = now
                    if not await run_in_threadpool(_still_valid):
                        return
                if now - beat > HEARTBEAT_SECONDS:
                    beat = now
                    yield ": keep-alive\n\n"
                try:
                    async with asyncio.timeout(POLL_SECONDS):
                        await waiter.wait()
                except TimeoutError:
                    pass
        finally:
            bus.unsubscribe(waiter)

    return StreamingResponse(
        events(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
    )
