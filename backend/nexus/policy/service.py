"""Policy changes, version history, rollback and simulation."""
from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..audit.logger import Actor, record
from ..db.models import Agent, AuditChainHead, Execution, MCPServer, Policy, PolicyEffect, PolicyVersion
from ..util import utcnow
from .engine import RULE_FIELDS, CallContext, Rule, current_version, evaluate, load_rules

MAX_REPLAY = 500


def lock(db: Session, org_id: str) -> None:
    """Serialise rule changes per organization, so version numbers and snapshots cannot interleave."""
    db.scalar(select(AuditChainHead.org_id).where(AuditChainHead.org_id == org_id).with_for_update())


def _row(p: Policy) -> dict:
    return {k: getattr(p, k) for k in RULE_FIELDS} | {"effect": PolicyEffect(p.effect).value}


def snapshot(db: Session, org_id: str, actor: Actor, comment: str) -> int:
    """Call after changing policies, in the same transaction."""
    db.flush()
    rows = [_row(p) for p in db.scalars(select(Policy).where(Policy.org_id == org_id).order_by(Policy.role, Policy.name))]
    version = current_version(db, org_id) + 1
    db.add(PolicyVersion(org_id=org_id, version=version, snapshot=rows, changed_by=actor.name, comment=comment))
    record(db, org_id=org_id, event_type="policy.changed", actor=actor, detail={"version": version, "comment": comment})
    return version


def rollback(db: Session, org_id: str, version: int, actor: Actor) -> int | None:
    """Restore an earlier rule set as a new version. History is never rewritten."""
    lock(db, org_id)
    target = db.scalar(select(PolicyVersion).where(PolicyVersion.org_id == org_id, PolicyVersion.version == version))
    if target is None:
        return None
    db.execute(delete(Policy).where(Policy.org_id == org_id).execution_options(synchronize_session="fetch"))
    db.flush()
    db.add_all([Policy(org_id=org_id, **row) for row in target.snapshot])
    return snapshot(db, org_id, actor, f"rolled back to version {version}")


def simulate(db: Session, org_id: str, proposed: list[Rule], limit: int = 200) -> dict:
    """
    Replay recent real requests against a proposed rule set and report which
    decisions would differ. Rate limits are not simulated. Both sides are
    evaluated now, so the comparison isolates the rule change itself.
    """
    current = load_rules(db, org_id)
    environments = dict(db.execute(select(MCPServer.name, MCPServer.environment).where(MCPServer.org_id == org_id)).all())
    rows = db.execute(
        select(Execution, Agent)
        .join(Agent)
        .where(Execution.org_id == org_id)
        .order_by(Execution.started_at.desc())
        .limit(min(limit, MAX_REPLAY))
    ).all()
    now, changes, counts = utcnow(), [], {"unchanged": 0, "stricter": 0, "looser": 0}
    strictness = {"allow": 0, "require_approval": 1, "deny": 2}
    for ex, agent in rows:
        ctx = CallContext(
            agent_name=agent.name, role=agent.role, server_name=ex.server_name, tool_name=ex.tool_name,
            arguments=ex.arguments or {}, environment=environments.get(ex.server_name, "production"),
            operation=ex.operation or "write", risk_score=ex.risk_score or 0, now=now,
        )
        before, after = evaluate(current, ctx), evaluate(proposed, ctx)
        if before.effect == after.effect:
            counts["unchanged"] += 1
            continue
        counts["looser" if strictness[after.effect] < strictness[before.effect] else "stricter"] += 1
        changes.append(
            {
                "execution_id": ex.id, "agent_name": agent.name, "server_name": ex.server_name, "tool_name": ex.tool_name,
                "before": before.effect, "after": after.effect, "reason": after.reason,
            }
        )
    return {"replayed": len(rows), **counts, "changes": changes[:100]}
