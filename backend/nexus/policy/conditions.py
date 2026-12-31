"""Contextual (attribute-based) policy conditions: schema and evaluation."""
from __future__ import annotations

from datetime import datetime, time
from fnmatch import fnmatchcase
from typing import Any, Literal
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MISSING = object()


class ArgumentCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=200)  # dotted path into the tool arguments
    op: Literal["equals", "not_equals", "in", "not_in", "matches", "lte", "gte", "exists"]
    value: Any = None

    @model_validator(mode="after")
    def _check_value(self):
        if self.op in ("in", "not_in") and not isinstance(self.value, list):
            raise ValueError(f"'{self.op}' needs a list value")
        if self.op in ("lte", "gte") and (isinstance(self.value, bool) or not isinstance(self.value, (int, float))):
            raise ValueError(f"'{self.op}' needs a number")
        if self.op == "matches" and not isinstance(self.value, str):
            raise ValueError("'matches' needs a glob pattern string")
        return self


class TimeWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: time
    end: time
    timezone: str = "UTC"
    days: list[int] = Field(default_factory=lambda: list(range(7)))  # Monday is 0

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError(f"unknown time zone '{value}'") from exc
        return value

    @field_validator("days")
    @classmethod
    def _valid_days(cls, value: list[int]) -> list[int]:
        if not value or any(d not in range(7) for d in value):
            raise ValueError("days must be numbers from 0 (Monday) to 6 (Sunday)")
        return value

    def contains(self, now: datetime) -> bool:
        local = now.astimezone(ZoneInfo(self.timezone))
        t = local.time()
        if self.start <= self.end:
            return local.weekday() in self.days and self.start <= t < self.end
        # Overnight window: the hours after midnight belong to the previous day.
        if t >= self.start:
            return local.weekday() in self.days
        return t < self.end and (local.weekday() - 1) % 7 in self.days


class Conditions(BaseModel):
    """All given conditions must hold. An empty object always matches."""

    model_config = ConfigDict(extra="forbid")

    environment: list[Literal["development", "production"]] | None = None
    operation: list[Literal["read", "write", "destructive"]] | None = None
    agents: list[str] | None = None
    max_risk_score: int | None = Field(default=None, ge=0, le=100)
    time_window: TimeWindow | None = None
    arguments: list[ArgumentCondition] | None = None

    @property
    def empty(self) -> bool:
        return not self.model_dump(exclude_none=True)


def _lookup(arguments: Any, path: str) -> Any:
    value = arguments
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return MISSING
        value = value[part]
    return value


def _argument_holds(cond: ArgumentCondition, arguments: dict) -> bool:
    value = _lookup(arguments, cond.path)
    if cond.op == "exists":
        return (value is not MISSING) == (cond.value is not False)
    if value is MISSING:
        return cond.op in ("not_equals", "not_in")
    if cond.op == "equals":
        return value == cond.value
    if cond.op == "not_equals":
        return value != cond.value
    if cond.op == "in":
        return value in cond.value
    if cond.op == "not_in":
        return value not in cond.value
    if cond.op == "matches":
        if not isinstance(value, str):
            raise TypeError(f"argument '{cond.path}' is not text")
        return fnmatchcase(value, cond.value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"argument '{cond.path}' is not a number")
    return value <= cond.value if cond.op == "lte" else value >= cond.value


def holds(cond: Conditions, ctx) -> bool:
    """Raises TypeError when an argument has a type the condition cannot judge."""
    if cond.environment is not None and ctx.environment not in cond.environment:
        return False
    if cond.operation is not None and ctx.operation not in cond.operation:
        return False
    if cond.agents is not None and ctx.agent_name not in cond.agents:
        return False
    if cond.max_risk_score is not None and ctx.risk_score > cond.max_risk_score:
        return False
    if cond.time_window is not None and not cond.time_window.contains(ctx.now):
        return False
    return all(_argument_holds(a, ctx.arguments) for a in cond.arguments or [])
