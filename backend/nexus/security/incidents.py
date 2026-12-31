"""
Groups suspicious calls into incidents a person can investigate.

An incident is one agent's run of notable calls with no gap longer than half an
hour. Incidents are derived from recorded calls every time, not stored, so they
cannot drift from the evidence.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db.models import Agent, Execution, ExecutionStatus
from ..util import utcnow

GAP = timedelta(minutes=30)
MAX_ROWS = 5000
MAX_CALLS = 50
SENSITIVE = "arguments contain sensitive data"
ORDER = ("critical", "high", "medium", "low")


def _signals(ex: Execution) -> set[str]:
    found = set()
    if ex.policy_decision == "deny":
        found.add("denied")
        if ex.operation == "destructive":
            found.add("destructive attempt")
    if ex.status == ExecutionStatus.interrupted:
        found.add("unknown outcome")
    if any(f.get("factor") == SENSITIVE for f in ex.risk_factors or []):
        found.add("sensitive data")
    if any(str(f.get("factor", "")).startswith("unusual behaviour") for f in ex.risk_factors or []):
        found.add("unusual behaviour")
    if ex.status == ExecutionStatus.denied and ex.policy_decision != "deny":
        found.add("refused by a reviewer or recheck")
    return found


def _severity(signals: dict[str, int]) -> str | None:
    denied, destructive = signals.get("denied", 0), signals.get("destructive attempt", 0)
    if signals.get("sensitive data") and denied:
        return "critical"
    if signals.get("sensitive data") or destructive >= 3 or denied >= 20:
        return "high"
    if destructive or denied >= 5 or signals.get("unknown outcome"):
        return "medium"
    if denied >= 3 or signals.get("refused by a reviewer or recheck"):
        return "low"
    return None  # an occasional denial is policy doing its job


def find(db: Session, org_id: str, days: int = 7) -> dict:
    rows = db.execute(
        select(Execution, Agent)
        .join(Agent)
        .where(
            Execution.org_id == org_id,
            Execution.started_at >= utcnow() - timedelta(days=days),
            or_(
                Execution.policy_decision == "deny",
                Execution.status.in_([ExecutionStatus.interrupted, ExecutionStatus.denied]),
                Execution.risk_score >= 25,
            ),
        )
        .order_by(Execution.started_at.desc())
        .limit(MAX_ROWS)
    ).all()
    groups: list[dict] = []
    current: dict[str, dict] = {}
    for ex, agent in reversed(rows):
        signals = _signals(ex)
        if not signals:
            continue
        group = current.get(agent.id)
        if group is None or ex.started_at - group["last_seen"] > GAP:
            group = current[agent.id] = {
                "id": f"{agent.id[:12]}-{int(ex.started_at.timestamp())}", "agent_id": agent.id, "agent_name": agent.name,
                "agent_active": agent.active, "first_seen": ex.started_at, "signals": {}, "calls": [], "total_calls": 0,
            }
            groups.append(group)
        group["last_seen"] = ex.started_at
        group["total_calls"] += 1
        for s in signals:
            group["signals"][s] = group["signals"].get(s, 0) + 1
        if len(group["calls"]) < MAX_CALLS:
            group["calls"].append(
                {
                    "execution_id": ex.id, "at": ex.started_at, "tool": f"{ex.server_name}.{ex.tool_name}", "status": ex.status.value,
                    "risk_level": ex.risk_level, "reason": ex.error or ex.policy_reason, "signals": sorted(signals),
                }
            )
    incidents = [g | {"severity": s} for g in groups if (s := _severity(g["signals"]))]
    incidents.sort(key=lambda g: (ORDER.index(g["severity"]), -g["last_seen"].timestamp()))
    return {"days": days, "truncated": len(rows) == MAX_ROWS, "incidents": incidents[:100]}
