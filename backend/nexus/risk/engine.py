"""
The single source of risk decisions.

Both the registry (what the dashboard shows for a tool) and the gateway (what
decides whether a human must approve) call `assess()`. Scores are additive and
every contribution is recorded, so an assessment can always be explained.

A risk score can only add friction. It never turns a policy denial into an
allow, and a tool's own annotations can lower its class only when the server
comes from the trusted catalog; from any other server they can only raise it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..audit.redaction import contains_sensitive

READ, WRITE, DESTRUCTIVE = "read", "write", "destructive"
_RANK = {READ: 0, WRITE: 1, DESTRUCTIVE: 2}

DESTRUCTIVE_WORDS = {
    "delete", "drop", "remove", "destroy", "purge", "truncate", "wipe", "execute", "exec", "run", "eval", "merge",
    "revoke", "kill", "terminate", "uninstall", "reset", "overwrite", "transfer", "deploy", "shutdown",
}
WRITE_WORDS = {
    "create", "update", "insert", "write", "push", "send", "post", "set", "add", "edit", "put", "patch", "close",
    "open", "upload", "commit", "assign", "move", "rename", "approve", "enable", "disable", "start", "stop",
}
READ_WORDS = {
    "get", "list", "search", "query", "read", "fetch", "describe", "find", "count", "show", "view", "lookup", "status",
}

WEIGHTS = {
    READ: 10,
    WRITE: 35,
    DESTRUCTIVE: 70,
    "production": 20,
    "sensitive_resource": 10,
    "sensitive_arguments": 15,
    "anomalous": 20,
    "open_world": 5,
}
LEVELS = ((80, "critical"), (60, "high"), (30, "medium"), (0, "low"))
APPROVAL_LEVELS = {"high", "critical"}


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str
    operation: str
    factors: list[dict] = field(default_factory=list)

    @property
    def needs_approval(self) -> bool:
        return self.level in APPROVAL_LEVELS


def _words(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


def classify_operation(tool_name: str, annotations: dict | None = None, *, trusted: bool = False) -> str:
    words = _words(tool_name)
    if any(w in DESTRUCTIVE_WORDS for w in words):
        inferred = DESTRUCTIVE
    elif any(w in WRITE_WORDS for w in words):
        inferred = WRITE
    elif words and words[0] in READ_WORDS:
        inferred = READ
    else:
        inferred = WRITE  # unknown verb: assume it changes something

    hints = annotations or {}
    if hints.get("readOnlyHint") is True:
        hinted = READ
    elif hints.get("destructiveHint") is True:
        hinted = DESTRUCTIVE
    elif hints.get("readOnlyHint") is False or hints.get("destructiveHint") is False:
        hinted = WRITE
    else:
        return inferred
    return hinted if trusted else max(inferred, hinted, key=_RANK.__getitem__)


def more_severe(level: str, than: str) -> bool:
    order = [name for _, name in LEVELS]  # most severe first
    return order.index(level) < order.index(than)


def level_for(score: int) -> str:
    return next(level for threshold, level in LEVELS if score >= threshold)


def assess(
    *,
    tool_name: str,
    annotations: dict | None = None,
    trusted: bool = False,
    environment: str = "development",
    sensitive_resource: bool = False,
    arguments: dict | None = None,
    anomalies: list[str] | None = None,
) -> RiskAssessment:
    operation = classify_operation(tool_name, annotations, trusted=trusted)
    factors = [{"factor": f"{operation} operation", "points": WEIGHTS[operation]}]
    if environment == "production":
        factors.append({"factor": "production environment", "points": WEIGHTS["production"]})
    if sensitive_resource:
        factors.append({"factor": "server holds sensitive data", "points": WEIGHTS["sensitive_resource"]})
    if (annotations or {}).get("openWorldHint"):
        factors.append({"factor": "reaches external systems", "points": WEIGHTS["open_world"]})
    if arguments and contains_sensitive(arguments):
        factors.append({"factor": "arguments contain sensitive data", "points": WEIGHTS["sensitive_arguments"]})
    if anomalies:
        factors.append({"factor": "unusual behaviour: " + "; ".join(anomalies), "points": WEIGHTS["anomalous"]})
    score = min(100, sum(f["points"] for f in factors))
    return RiskAssessment(score=score, level=level_for(score), operation=operation, factors=factors)
