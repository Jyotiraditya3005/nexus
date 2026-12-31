"""
Policy engine: role + server + tool rules with contextual conditions.

Precedence is fully deterministic. Rules are ordered by priority (lowest number
first), then by strictness (deny, require_approval, allow), then by name. The
first rule that matches decides; if none matches, the call is denied.

`evaluate()` is pure. Rate limits and budgets are consumed separately by
`consume_limits()`, so simulations and revalidation never use up quota.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.models import Policy, PolicyVersion
from ..util import utcnow
from .conditions import Conditions, holds
from .limiter import get_limiter

STRICTNESS = {"deny": 0, "require_approval": 1, "allow": 2}
RULE_FIELDS = (
    "id", "name", "role", "server_name", "tool_pattern", "effect", "conditions", "rate_limit_per_min",
    "budget_per_day", "priority", "enabled",
)


@dataclass(frozen=True)
class Rule:
    """A policy detached from the database, so live and proposed rule sets evaluate identically."""

    id: str
    name: str
    role: str
    server_name: str
    tool_pattern: str
    effect: str
    conditions: Conditions = field(default_factory=Conditions)
    rate_limit_per_min: int | None = None
    budget_per_day: int | None = None
    priority: int = 100
    enabled: bool = True

    @classmethod
    def from_dict(cls, data: dict) -> Rule:
        values = {k: data[k] for k in RULE_FIELDS if k in data}
        values["effect"] = getattr(values["effect"], "value", values["effect"])
        values["conditions"] = Conditions.model_validate(values.get("conditions") or {})
        return cls(**values)

    @classmethod
    def from_model(cls, p: Policy) -> Rule:
        return cls.from_dict({k: getattr(p, k) for k in RULE_FIELDS})

    def covers(self, server: str, tool: str) -> bool:
        return self.server_name in ("*", server) and fnmatchcase(tool, self.tool_pattern)


@dataclass(frozen=True)
class CallContext:
    agent_name: str
    role: str
    server_name: str
    tool_name: str
    arguments: dict = field(default_factory=dict)
    environment: str = "development"
    operation: str = "write"
    risk_score: int = 0
    now: datetime = field(default_factory=utcnow)


@dataclass(frozen=True)
class PolicyDecision:
    effect: str  # allow | deny | require_approval
    reason: str
    rule: Rule | None = None

    @property
    def matched_policy_id(self) -> str | None:
        return self.rule.id if self.rule else None


def ordered(rules: list[Rule], role: str) -> list[Rule]:
    return sorted(
        (r for r in rules if r.enabled and r.role == role),
        key=lambda r: (r.priority, STRICTNESS[r.effect], r.name, r.id),
    )


def load_rules(db: Session, org_id: str) -> list[Rule]:
    return [Rule.from_model(p) for p in db.scalars(select(Policy).where(Policy.org_id == org_id))]


def current_version(db: Session, org_id: str) -> int:
    return db.scalar(select(func.max(PolicyVersion.version)).where(PolicyVersion.org_id == org_id)) or 0


def evaluate(rules: list[Rule], ctx: CallContext) -> PolicyDecision:
    for rule in ordered(rules, ctx.role):
        if not rule.covers(ctx.server_name, ctx.tool_name):
            continue
        try:
            if not holds(rule.conditions, ctx):
                continue
        except TypeError as exc:
            # An argument the rule cannot judge must not open a hole: restrictive
            # rules apply anyway, permissive ones do not.
            if rule.effect == "allow":
                continue
            return PolicyDecision(rule.effect, f"matched policy '{rule.name}' ({exc})", rule)
        return PolicyDecision(rule.effect, f"matched policy '{rule.name}'", rule)
    return PolicyDecision("deny", "no matching policy: denied by default")


def might_permit(rules: list[Rule], *, role: str, server_name: str, tool_name: str) -> bool:
    """Whether any arguments or circumstances could let this role call the tool. Used to filter tools/list."""
    for rule in ordered(rules, role):
        if not rule.covers(server_name, tool_name):
            continue
        if rule.effect != "deny":
            return True
        if rule.conditions.empty:
            return False
    return False


def consume_limits(decision: PolicyDecision, *, agent_id: str, server_name: str, tool_name: str) -> PolicyDecision:
    """Count this call against the matched rule. Limits are per agent, not per role."""
    rule = decision.rule
    if rule is None or decision.effect == "deny":
        return decision
    key = f"{rule.id}:{agent_id}:{server_name}:{tool_name}"
    for limit, window, label in (
        (rule.rate_limit_per_min, 60, "rate limit exceeded ({}/min)"),
        (rule.budget_per_day, 86400, "daily budget exhausted ({}/day)"),
    ):
        if limit and not get_limiter().hit(f"{key}:{window}", limit, window):
            return PolicyDecision("deny", label.format(limit), rule)
    return decision


# ------------------------------------------------------------ conflicts --
def _pattern_covers(outer: str, inner: str) -> bool:
    if outer == "*" or outer == inner:
        return True
    return not any(c in inner for c in "*?[") and fnmatchcase(inner, outer)


def find_conflicts(rules: list[Rule]) -> list[dict]:
    """Rules that can never take effect, and overlapping rules whose order is only decided by a tie-break."""
    conflicts = []
    for role in sorted({r.role for r in rules}):
        chain = ordered(rules, role)
        for i, later in enumerate(chain):
            for earlier in chain[:i]:
                server_covers = earlier.server_name in ("*", later.server_name)
                servers_overlap = server_covers or later.server_name == "*"
                covers = server_covers and _pattern_covers(earlier.tool_pattern, later.tool_pattern)
                overlaps = servers_overlap and (
                    _pattern_covers(earlier.tool_pattern, later.tool_pattern)
                    or _pattern_covers(later.tool_pattern, earlier.tool_pattern)
                )
                if covers and earlier.conditions.empty:
                    kind = "redundant" if earlier.effect == later.effect else "unreachable"
                    message = f"'{later.name}' never applies: '{earlier.name}' always matches first"
                elif overlaps and earlier.priority == later.priority and earlier.effect != later.effect:
                    kind = "ambiguous"
                    message = (
                        f"'{earlier.name}' and '{later.name}' overlap at priority {later.priority}; "
                        f"the stricter effect ({earlier.effect}) wins"
                    )
                else:
                    continue
                conflicts.append(
                    {"type": kind, "role": role, "policy_ids": [earlier.id, later.id], "message": message}
                )
                break
    return conflicts
