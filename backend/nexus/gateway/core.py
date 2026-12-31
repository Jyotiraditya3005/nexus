"""
The NEXUS gateway. Every tool call, from REST, MCP or the playground, goes
through `submit_tool_call()`:

  transaction 1   identity scope, policy, risk, limits; record the decision
  (no transaction) the upstream MCP call
  transaction 2   record the outcome

No database transaction or connection is held while waiting on an upstream
server or a human.

Delivery is at most once. A call is claimed by one atomic status change before
it runs. If the process dies while it is running, the outcome is unknown, so it
is marked `interrupted` and never retried: re-running a deletion or a payment
is worse than reporting uncertainty. An approved call that never started is
safe to run, so the worker picks it up after a restart.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..api.auth import Principal
from ..audit.logger import SYSTEM, Actor, record
from ..audit.redaction import redact, safe_error
from ..config import get_settings
from ..db.models import (
    Agent,
    AgentCredential,
    Approval,
    ApprovalStatus,
    ApprovalVote,
    Execution,
    ExecutionStatus,
    MCPServer,
    MCPTool,
)
from ..db.session import db_session
from ..observability import (
    APPROVAL_WAIT_SECONDS,
    EXECUTIONS,
    GATEWAY_SECONDS,
    POLICY_SECONDS,
    REQUESTS,
    UPSTREAM_SECONDS,
    correlation_id,
    tracer,
)
from ..policy.engine import CallContext, PolicyDecision, consume_limits, current_version, evaluate, load_rules
from ..registry.catalog import is_trusted
from ..registry.mcp_client import ToolError, UpstreamError, manager
from ..registry.schema import argument_problem
from ..risk.engine import RiskAssessment, assess, more_severe
from ..util import canonical_json, sha256_hex, utcnow
from .notify import approval_requested

logger = logging.getLogger("nexus.gateway")

FINAL = {
    ExecutionStatus.success, ExecutionStatus.failed, ExecutionStatus.denied, ExecutionStatus.expired,
    ExecutionStatus.cancelled, ExecutionStatus.interrupted,
}
_running: set[asyncio.Task] = set()


class GatewayError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class ToolCall:
    server_name: str
    tool_name: str
    arguments: dict[str, Any]
    idempotency_key: str | None = None
    justification: str | None = None
    source: str = "rest"
    submitted_by: str | None = None

    @property
    def fingerprint(self) -> str:
        return sha256_hex(canonical_json([self.server_name, self.tool_name, self.arguments]))


# ----------------------------------------------------------- assessment --
def find_tool(db: Session, org_id: str, server_name: str, tool_name: str) -> tuple[MCPServer | None, MCPTool | None]:
    server = db.scalar(select(MCPServer).where(MCPServer.org_id == org_id, MCPServer.name == server_name))
    if server is None:
        return None, None
    return server, db.scalar(select(MCPTool).where(MCPTool.server_id == server.id, MCPTool.name == tool_name))


def detect_anomalies(db: Session, agent_id: str) -> list[str]:
    now = utcnow()

    def count(since: timedelta, *where) -> int:
        return db.scalar(
            select(func.count(Execution.id)).where(
                Execution.agent_id == agent_id, Execution.started_at >= now - since, *where
            )
        )

    found = []
    last_minute = count(timedelta(minutes=1))
    if last_minute >= 30 and last_minute > 5 * count(timedelta(hours=24)) / 1440:
        found.append(f"{last_minute} calls in the last minute")
    if (denied := count(timedelta(minutes=10), Execution.status == ExecutionStatus.denied)) >= 5:
        found.append(f"{denied} denied calls in 10 minutes")
    return found


def assess_call(
    server: MCPServer | None, tool: MCPTool | None, tool_name: str, arguments: dict, anomalies: list[str] | None = None
) -> RiskAssessment:
    return assess(
        tool_name=tool_name,
        annotations=tool.annotations if tool else None,
        trusted=bool(server and is_trusted(server)),
        environment=server.environment if server else "production",
        sensitive_resource=bool(server and server.sensitive),
        arguments=arguments,
        anomalies=anomalies,
    )


def availability_problem(server: MCPServer | None, tool: MCPTool | None) -> str | None:
    if server is None or tool is None or not tool.available:
        return "unknown server or tool"
    if not server.enabled:
        return "the MCP server is disabled"
    if tool.quarantined:
        return f"the tool is quarantined until an administrator reviews it: {tool.quarantine_reason or 'its definition changed'}"
    return None


# ------------------------------------------------- transaction 1: admit --
def _audit(db: Session, ex: Execution, event_type: str, actor: Actor, agent_name: str, detail: dict | None = None) -> None:
    record(
        db, org_id=ex.org_id, event_type=event_type, actor=actor, agent_name=agent_name, server_name=ex.server_name,
        tool_name=ex.tool_name, execution_id=ex.id, detail=detail,
    )


def _finish(ex: Execution, status: ExecutionStatus, error: str | None = None) -> None:
    ex.status, ex.error, ex.finished_at, ex.lease_expires_at = status, error, utcnow(), None


def _approvals_needed(level: str) -> int:
    return get_settings().critical_approvals if level == "critical" else 1


def _lease():
    return utcnow() + timedelta(seconds=get_settings().tool_timeout + 60)


def _admit(principal: Principal, call: ToolCall) -> tuple[Execution, str | None, bool]:
    """Returns (execution, server id to call now or None, whether an earlier request was replayed)."""
    started = time.perf_counter()
    with db_session() as db:
        if call.idempotency_key:
            earlier = db.scalar(
                select(Execution).where(
                    Execution.agent_id == principal.id, Execution.idempotency_key == call.idempotency_key
                )
            )
            if earlier is not None:
                if earlier.request_hash != call.fingerprint:
                    raise GatewayError("this idempotency key was already used for a different request", 409)
                return earlier, None, True

        server, tool = find_tool(db, principal.org_id, call.server_name, call.tool_name)
        with POLICY_SECONDS.time():
            risk = assess_call(server, tool, call.tool_name, call.arguments, detect_anomalies(db, principal.id))
            if principal.in_scope(call.server_name, call.tool_name):
                decision = evaluate(
                    load_rules(db, principal.org_id),
                    CallContext(
                        agent_name=principal.name, role=principal.role, server_name=call.server_name,
                        tool_name=call.tool_name, arguments=call.arguments,
                        environment=server.environment if server else "production",
                        operation=risk.operation, risk_score=risk.score,
                    ),
                )
            else:
                decision = PolicyDecision("deny", "outside the scopes of this API key")

        ex = Execution(
            org_id=principal.org_id, agent_id=principal.id, credential_id=principal.credential_id,
            submitted_by=call.submitted_by, source=call.source, correlation_id=correlation_id.get(),
            idempotency_key=call.idempotency_key, request_hash=call.fingerprint, server_name=call.server_name,
            tool_name=call.tool_name, tool_definition_hash=tool.definition_hash if tool else None,
            arguments=call.arguments, justification=call.justification, status=ExecutionStatus.denied,
            policy_version=current_version(db, principal.org_id), operation=risk.operation, risk_score=risk.score,
            risk_level=risk.level, risk_factors=risk.factors, started_at=utcnow(),
        )

        # Checked only after policy has said yes, so a denied agent learns nothing about the registry.
        invalid = None
        if decision.effect != "deny":
            if problem := availability_problem(server, tool):
                decision = PolicyDecision("deny", problem, decision.rule)
            else:
                invalid = argument_problem(tool.input_schema, call.arguments)
        if invalid is None:
            decision = consume_limits(
                decision, agent_id=principal.id, server_name=call.server_name, tool_name=call.tool_name
            )
        ex.policy_decision, ex.policy_reason = decision.effect, decision.reason
        ex.matched_policy_id = decision.matched_policy_id
        db.add(ex)
        try:
            db.flush()
        except IntegrityError as exc:
            raise GatewayError("a request with this idempotency key is already in progress", 409) from exc

        agent_actor, run_on = principal.actor, None
        requested = {"arguments": call.arguments, "source": call.source}
        if call.submitted_by:
            requested["submitted_by"] = call.submitted_by
        if call.justification:
            requested["justification"] = call.justification
        _audit(db, ex, "tool.requested", agent_actor, principal.name, requested)
        about = {
            "reason": decision.reason, "policy_id": decision.matched_policy_id, "policy_version": ex.policy_version,
            "risk": {"score": risk.score, "level": risk.level, "factors": risk.factors},
        }

        if decision.effect == "deny":
            _finish(ex, ExecutionStatus.denied, decision.reason)
            _audit(db, ex, "policy.denied", SYSTEM, principal.name, about)
            outcome = "deny"
        elif invalid:
            _finish(ex, ExecutionStatus.failed, invalid)
            _audit(db, ex, "tool.rejected", SYSTEM, principal.name, {"error": invalid})
            outcome = "invalid"
        elif decision.effect == "require_approval" or risk.needs_approval:
            s = get_settings()
            if not call.justification and risk.level == "critical":
                about["note"] = "no justification was given"
            ex.status = ExecutionStatus.awaiting_approval
            approval = Approval(
                org_id=ex.org_id, execution_id=ex.id, risk_level=risk.level,
                required_approvals=_approvals_needed(risk.level),
                expires_at=utcnow() + timedelta(seconds=s.approval_ttl_seconds),
            )
            db.add(approval)
            db.flush()
            about |= {"approval_id": approval.id, "required_approvals": approval.required_approvals}
            _audit(db, ex, "approval.requested", SYSTEM, principal.name, about)
            outcome = "require_approval"
        else:
            ex.status, ex.lease_expires_at, run_on = ExecutionStatus.running, _lease(), server.id
            _audit(db, ex, "policy.allowed", SYSTEM, principal.name, about)
            _audit(db, ex, "tool.started", SYSTEM, principal.name)
            outcome = "allow"
        ex.gateway_ms = (time.perf_counter() - started) * 1000
    REQUESTS.labels(outcome, call.source).inc()
    GATEWAY_SECONDS.observe(ex.gateway_ms / 1000)
    return ex, run_on, False


# --------------------------------------------- the call + transaction 2 --
def _record_outcome(execution_id: str, status: ExecutionStatus, result: Any, error: str | None, duration_ms: float) -> None:
    with db_session() as db:
        ex = db.get(Execution, execution_id)
        if ex is None or ex.status != ExecutionStatus.running:
            return
        agent_name = db.get(Agent, ex.agent_id).name
        ex.result = redact(result)
        ex.duration_ms = duration_ms
        _finish(ex, status, error)
        if status == ExecutionStatus.success:
            _audit(db, ex, "tool.completed", SYSTEM, agent_name, {"duration_ms": round(duration_ms, 2)})
        else:
            _audit(db, ex, "tool.failed", SYSTEM, agent_name, {"error": error})


async def _call_and_record(execution_id: str, server_id: str, server_name: str, tool_name: str, arguments: dict) -> None:
    started = time.perf_counter()
    status, result, error = ExecutionStatus.failed, None, None
    with tracer.start_as_current_span("nexus.upstream_call") as span:
        span.set_attribute("nexus.execution_id", execution_id)
        span.set_attribute("nexus.server", server_name)
        span.set_attribute("nexus.tool", tool_name)
        try:
            result = await manager.call_tool(server_id, tool_name, arguments)
            status = ExecutionStatus.success
        except (ToolError, UpstreamError) as exc:
            error = safe_error(exc)
        except Exception as exc:  # noqa: BLE001
            logger.exception("unexpected failure calling %s.%s", server_name, tool_name)
            error = safe_error(exc)
        span.set_attribute("nexus.status", status.value)
    elapsed = time.perf_counter() - started
    EXECUTIONS.labels(server_name, status.value).inc()
    UPSTREAM_SECONDS.labels(server_name).observe(elapsed)
    await run_in_threadpool(_record_outcome, execution_id, status, result, error, elapsed * 1000)


async def _run_to_completion(coro) -> None:
    """Finish and record the call even if the client that asked for it disconnects."""
    task = asyncio.create_task(coro)
    _running.add(task)
    task.add_done_callback(_running.discard)
    await asyncio.shield(task)


async def drain(seconds: float) -> None:
    """On shutdown, give calls in flight a chance to finish and be recorded."""
    if _running:
        await asyncio.wait(set(_running), timeout=seconds)


def get_execution(execution_id: str) -> Execution:
    with db_session() as db:
        return db.get(Execution, execution_id)


async def submit_tool_call(principal: Principal, call: ToolCall) -> tuple[Execution, bool]:
    with tracer.start_as_current_span("nexus.tool_call") as span:
        span.set_attribute("nexus.agent", principal.name)
        ex, run_on, replayed = await run_in_threadpool(_admit, principal, call)
        span.set_attribute("nexus.execution_id", ex.id)
        span.set_attribute("nexus.decision", ex.policy_decision or "")
        if run_on:
            await _run_to_completion(_call_and_record(ex.id, run_on, ex.server_name, ex.tool_name, call.arguments))
            ex = await run_in_threadpool(get_execution, ex.id)
    # Here rather than in a route, so calls that arrive over MCP notify people too.
    if ex.status == ExecutionStatus.awaiting_approval and not replayed:
        approval_requested(ex, principal.name)
    return ex, replayed


# ------------------------------------------------------------ approvals --
def decide(approval_id: str, principal: Principal, *, approve: bool, reason: str | None) -> tuple[Approval, str | None]:
    """Record one reviewer's decision. Returns the execution id once enough reviewers approved."""
    with db_session() as db:
        approval = db.scalar(
            select(Approval).where(Approval.id == approval_id, Approval.org_id == principal.org_id).with_for_update()
        )
        if approval is None:
            raise GatewayError("approval not found", 404)
        ex = db.get(Execution, approval.execution_id)
        if ex.submitted_by == principal.name:
            raise GatewayError("you submitted this call, so someone else must decide it", 403)
        if not approve and not reason:
            raise GatewayError("give a reason when denying", 422)
        if approve and approval.risk_level == "critical" and not reason:
            raise GatewayError("give a reason when approving a critical action", 422)

        # The vote is written first: its unique constraint is what stops one person counting twice.
        db.add(
            ApprovalVote(
                approval_id=approval.id, user_id=principal.id, reviewer=principal.name, round=approval.round,
                approve=approve, reason=reason,
            )
        )
        try:
            db.flush()
        except IntegrityError as exc:
            raise GatewayError("you have already decided this request", 409) from exc
        approvals = db.scalar(
            select(func.count(ApprovalVote.id)).where(
                ApprovalVote.approval_id == approval.id, ApprovalVote.round == approval.round, ApprovalVote.approve.is_(True)
            )
        )
        complete = not approve or approvals >= approval.required_approvals
        now = utcnow()
        # Conditional update: of any concurrent decisions, exactly one can resolve the request.
        values = {"status": ApprovalStatus.approved if approve else ApprovalStatus.denied, "resolved_at": now}
        claimed = db.execute(
            update(Approval)
            .where(Approval.id == approval.id, Approval.status == ApprovalStatus.pending, Approval.expires_at > now)
            .values(values if complete else {"status": ApprovalStatus.pending})
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount == 0:
            raise GatewayError("this request was already resolved or has expired", 409)
        agent_name = db.get(Agent, ex.agent_id).name
        _audit(
            db, ex, "approval.approved" if approve else "approval.denied", principal.actor, agent_name,
            {"approval_id": approval.id, "reason": reason, "approvals": approvals, "required": approval.required_approvals},
        )
        if complete:
            APPROVAL_WAIT_SECONDS.observe((now - approval.created_at).total_seconds())
            if approve:
                ex.status = ExecutionStatus.approved
            else:
                _finish(ex, ExecutionStatus.denied, f"denied by {principal.name}: {safe_error(reason, 300)}")
        db.flush()
        db.refresh(approval)
        db.refresh(approval, ["votes"])
        return approval, ex.id if complete and approve else None


def cancel(approval_id: str, principal: Principal) -> Approval:
    with db_session() as db:
        approval = db.scalar(select(Approval).where(Approval.id == approval_id, Approval.org_id == principal.org_id))
        ex = db.get(Execution, approval.execution_id) if approval else None
        if ex is None or (principal.kind == "agent" and ex.agent_id != principal.id):
            raise GatewayError("approval not found", 404)
        _resolve_pending(db, approval, ApprovalStatus.cancelled, ExecutionStatus.cancelled, "cancelled", principal.actor)
        db.refresh(approval)
        return approval


def _resolve_pending(
    db: Session, approval: Approval, to: ApprovalStatus, ex_status: ExecutionStatus, why: str, actor: Actor
) -> None:
    changed = db.execute(
        update(Approval)
        .where(Approval.id == approval.id, Approval.status == ApprovalStatus.pending)
        .values(status=to, resolved_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount == 0:
        raise GatewayError("this request was already resolved", 409)
    ex = db.get(Execution, approval.execution_id)
    _finish(ex, ex_status, why)
    _audit(db, ex, f"approval.{to.value}", actor, db.get(Agent, ex.agent_id).name, {"approval_id": approval.id})


class _Refused(Exception):
    pass


def _revalidate(db: Session, ex: Execution, agent: Agent) -> tuple[MCPServer, RiskAssessment]:
    """An approval may be old by now, so check everything again. Raises _Refused with the reason."""
    if not agent.active:
        raise _Refused("the agent was deactivated")
    if ex.credential_id:
        cred = db.get(AgentCredential, ex.credential_id)
        if cred is None or cred.revoked_at or (cred.expires_at and cred.expires_at <= utcnow()):
            raise _Refused("the API key that made this request is no longer valid")
    server, tool = find_tool(db, ex.org_id, ex.server_name, ex.tool_name)
    if problem := availability_problem(server, tool):
        raise _Refused(problem)
    if tool.definition_hash != ex.tool_definition_hash:
        raise _Refused("the tool's definition changed after this request was made")
    arguments = ex.arguments or {}
    if problem := argument_problem(tool.input_schema, arguments):
        raise _Refused(problem)
    risk = assess_call(server, tool, ex.tool_name, arguments, detect_anomalies(db, agent.id))
    decision = evaluate(
        load_rules(db, ex.org_id),
        CallContext(
            agent_name=agent.name, role=agent.role, server_name=ex.server_name, tool_name=ex.tool_name, arguments=arguments,
            environment=server.environment, operation=risk.operation, risk_score=risk.score,
        ),
    )
    if decision.effect == "deny":
        raise _Refused(f"policy no longer permits this call ({decision.reason})")
    return server, risk


def _reopen(db: Session, ex: Execution, approval: Approval, agent: Agent, risk: RiskAssessment) -> None:
    """People approved a less dangerous call than this one has become. Ask again, from zero votes."""
    before = approval.risk_level
    approval.status, approval.resolved_at = ApprovalStatus.pending, None
    approval.round += 1
    approval.risk_level, approval.required_approvals = risk.level, _approvals_needed(risk.level)
    approval.expires_at = utcnow() + timedelta(seconds=get_settings().approval_ttl_seconds)
    ex.status, ex.lease_expires_at = ExecutionStatus.awaiting_approval, None
    ex.risk_score, ex.risk_level, ex.risk_factors = risk.score, risk.level, risk.factors
    _audit(
        db, ex, "approval.requested", SYSTEM, agent.name,
        {
            "approval_id": approval.id, "required_approvals": approval.required_approvals, "round": approval.round,
            "reason": f"risk rose from {before} to {risk.level} after approval",
            "risk": {"score": risk.score, "level": risk.level, "factors": risk.factors},
        },
    )


def _claim(execution_id: str) -> tuple[Execution, Agent, str | None] | None:
    """
    Atomically take an approved execution. Only one worker, in any replica, can
    succeed. The server id is None when the call must not run now.
    """
    with db_session() as db:
        claimed = db.execute(
            update(Execution)
            .where(Execution.id == execution_id, Execution.status == ExecutionStatus.approved)
            .values(status=ExecutionStatus.running, lease_expires_at=_lease())
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount == 0:
            return None
        ex = db.get(Execution, execution_id)
        agent = db.get(Agent, ex.agent_id)
        approval = db.scalar(select(Approval).where(Approval.execution_id == ex.id))
        try:
            server, risk = _revalidate(db, ex, agent)
        except _Refused as problem:
            _finish(ex, ExecutionStatus.denied, f"refused after approval: {problem}")
            _audit(db, ex, "policy.denied", SYSTEM, agent.name, {"reason": ex.error, "stage": "revalidation"})
            return ex, agent, None
        if approval is not None and more_severe(risk.level, approval.risk_level):
            _reopen(db, ex, approval, agent, risk)
            return ex, agent, None
        _audit(db, ex, "tool.started", SYSTEM, agent.name)
        return ex, agent, server.id


def _server_of(execution_id: str) -> str | None:
    with db_session() as db:
        return db.scalar(
            select(MCPServer.id)
            .join(Execution, (Execution.org_id == MCPServer.org_id) & (Execution.server_name == MCPServer.name))
            .where(Execution.id == execution_id)
        )


async def run_approved(execution_id: str) -> None:
    # Look at the tool's definition as it is now, not as it was at the last health check.
    await manager.refresh(await run_in_threadpool(_server_of, execution_id))
    claimed = await run_in_threadpool(_claim, execution_id)
    if claimed is None:
        return
    ex, agent, server_id = claimed
    if server_id:
        await _run_to_completion(_call_and_record(ex.id, server_id, ex.server_name, ex.tool_name, ex.arguments or {}))
    elif ex.status == ExecutionStatus.awaiting_approval:
        approval_requested(ex, agent.name)


# ---------------------------------------------------------- maintenance --
def _sweep() -> list[str]:
    """Expire old approvals, close out calls whose process died, and return approved calls waiting to start."""
    now = utcnow()
    with db_session() as db:
        for approval in db.scalars(
            select(Approval).where(Approval.status == ApprovalStatus.pending, Approval.expires_at <= now).limit(200)
        ).all():
            try:
                _resolve_pending(
                    db, approval, ApprovalStatus.expired, ExecutionStatus.expired, "no decision before the deadline", SYSTEM
                )
            except GatewayError:
                pass  # decided in the meantime
    with db_session() as db:
        for ex in db.scalars(
            select(Execution).where(Execution.status == ExecutionStatus.running, Execution.lease_expires_at <= now).limit(200)
        ).all():
            changed = db.execute(
                update(Execution)
                .where(Execution.id == ex.id, Execution.status == ExecutionStatus.running)
                .values(
                    status=ExecutionStatus.interrupted, finished_at=now, lease_expires_at=None,
                    error="NEXUS stopped while this call was running. Its outcome is unknown and it was not retried.",
                )
                .execution_options(synchronize_session=False)
            )
            if changed.rowcount:
                _audit(db, ex, "tool.interrupted", SYSTEM, db.get(Agent, ex.agent_id).name)
    with db_session() as db:
        return list(
            db.scalars(
                select(Execution.id).where(Execution.status == ExecutionStatus.approved).order_by(Execution.started_at).limit(50)
            )
        )


async def sweep() -> None:
    for execution_id in await run_in_threadpool(_sweep):
        await run_approved(execution_id)


def purge_payloads() -> int:
    """Erase stored arguments and results past the retention period. The audit chain is never touched."""
    days = get_settings().payload_retention_days
    if days <= 0:
        return 0
    with db_session() as db:
        return db.execute(
            update(Execution)
            .where(
                Execution.finished_at <= utcnow() - timedelta(days=days),
                Execution.status.in_(FINAL),
                Execution.arguments.is_not(None) | Execution.result.is_not(None),
            )
            .values(arguments=None, result=None)
            .execution_options(synchronize_session=False)
        ).rowcount
