from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..audit.redaction import redact
from ..policy.conditions import Conditions

Name = Field(min_length=1, max_length=100, pattern=r"^[\w .@/\-]+$")
Effect = Literal["allow", "deny", "require_approval"]
RoleName = Literal["super_admin", "org_admin", "security_analyst", "approver"]
Environment = Literal["development", "production"]
# No double underscore: it separates server and tool names on the MCP endpoint.
SERVER_NAME = r"^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$"


class In(BaseModel):
    """Request bodies reject unknown fields, so a typo cannot silently weaken a rule."""

    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ----------------------------------------------------------- identity --
class LoginIn(In):
    email: str = Field(max_length=320)
    password: str = Field(max_length=1024)


class OrgIn(In):
    slug: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    name: str = Field(min_length=1, max_length=200)


class OrgOut(Out):
    id: str
    slug: str
    name: str
    created_at: datetime


class UserIn(In):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+$")
    name: str = Field(default="", max_length=200)
    role: RoleName
    password: str = Field(min_length=12, max_length=1024)


class UserPatch(In):
    name: str | None = Field(default=None, max_length=200)
    role: RoleName | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=1024)


class UserOut(Out):
    id: str
    email: str
    name: str
    role: RoleName
    active: bool
    created_at: datetime


class CredentialIn(In):
    label: str = Field(default="", max_length=100)
    scopes: list[str] = Field(default_factory=list, max_length=100)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    revoke_others: bool = False

    @field_validator("scopes")
    @classmethod
    def _scope_format(cls, value: list[str]) -> list[str]:
        if any("." not in s or len(s) > 200 for s in value):
            raise ValueError("scopes look like 'server.tool', for example 'github.search_*'")
        return value


class CredentialOut(Out):
    id: str
    label: str
    key_prefix: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class CredentialCreatedOut(CredentialOut):
    api_key: str


class AgentIn(In):
    name: str = Name
    role: str = Name
    description: str = Field(default="", max_length=500)
    scopes: list[str] = Field(default_factory=list, max_length=100)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class AgentPatch(In):
    role: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    active: bool | None = None


class AgentOut(Out):
    id: str
    name: str
    role: str
    description: str
    active: bool
    created_at: datetime
    calls: int = 0
    succeeded: int = 0
    denied: int = 0


class AgentCreatedOut(AgentOut):
    api_key: str


# ----------------------------------------------------------- registry --
class ServerIn(In):
    name: str = Field(min_length=1, max_length=64, pattern=SERVER_NAME)
    description: str = Field(default="", max_length=500)
    template: str | None = None
    url: str | None = Field(default=None, max_length=1000)
    auth_env: str | None = Field(default=None, pattern=r"^NEXUS_MCP_SECRET_[A-Z0-9_]+$")
    command: str | None = Field(default=None, max_length=500)
    args: list[str] = Field(default_factory=list, max_length=50)
    # This organization's own settings for the template, or {"TOKEN": ...} for a url. Never returned.
    config: dict[str, str] | None = Field(default=None, max_length=20)
    environment: Environment | None = None
    sensitive: bool | None = None


class ServerPatch(In):
    config: dict[str, str] | None = Field(default=None, max_length=20)
    description: str | None = Field(default=None, max_length=500)
    environment: Environment | None = None
    sensitive: bool | None = None
    enabled: bool | None = None


class ServerOut(Out):
    id: str
    name: str
    description: str
    transport: str
    template: str | None
    environment: str
    sensitive: bool
    enabled: bool
    own_credentials: bool = Field(default=False, validation_alias="config")
    status: str
    last_error: str | None
    latency_ms: float | None
    last_health_check: datetime | None

    @field_validator("own_credentials", mode="before")
    @classmethod
    def _only_whether(cls, value):
        return bool(value)  # whether there are any; never what they are


class SSOCallbackIn(In):
    code: str = Field(min_length=1, max_length=4096)
    code_verifier: str = Field(min_length=43, max_length=128, pattern=r"^[A-Za-z0-9._~\-]+$")
    nonce: str = Field(min_length=16, max_length=200)
    redirect_uri: str = Field(max_length=1000)


class ToolOut(Out):
    id: str
    server_id: str
    name: str
    description: str
    input_schema: dict
    operation: str
    risk_level: str
    risk_score: int
    definition_version: int
    quarantined: bool
    quarantine_reason: str | None
    available: bool


# ------------------------------------------------------------- policy --
class PolicyIn(In):
    name: str = Name
    role: str = Name
    server_name: str = Field(min_length=1, max_length=64, pattern=r"^(\*|[A-Za-z0-9_\-]+)$")
    tool_pattern: str = Field(min_length=1, max_length=128)
    effect: Effect
    conditions: Conditions = Field(default_factory=Conditions)
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=100_000)
    budget_per_day: int | None = Field(default=None, ge=1, le=1_000_000)
    priority: int = Field(default=100, ge=0, le=10_000)
    enabled: bool = True


class PolicyPatch(In):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    effect: Effect | None = None
    conditions: Conditions | None = None
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=100_000)
    budget_per_day: int | None = Field(default=None, ge=1, le=1_000_000)
    priority: int | None = Field(default=None, ge=0, le=10_000)
    enabled: bool | None = None


class PolicyOut(Out):
    id: str
    name: str
    role: str
    server_name: str
    tool_pattern: str
    effect: Effect
    conditions: dict
    rate_limit_per_min: int | None
    budget_per_day: int | None
    priority: int
    enabled: bool


class PolicyVersionOut(Out):
    version: int
    changed_by: str
    comment: str
    created_at: datetime
    rules: int = 0


class SimulateIn(In):
    """Describe a change to try. Nothing is saved."""

    add: list[PolicyIn] = Field(default_factory=list, max_length=100)
    update: dict[str, PolicyPatch] = Field(default_factory=dict)
    remove: list[str] = Field(default_factory=list)
    replay_limit: int = Field(default=200, ge=1, le=500)


class CheckIn(In):
    """Explain what would happen to one hypothetical call."""

    agent_id: str
    server_name: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------- operations --
class ToolCallIn(In):
    server_name: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    justification: str | None = Field(default=None, max_length=1000)


class PlaygroundIn(ToolCallIn):
    agent_id: str


class ExecutionOut(Out):
    """`arguments` and `result` are always redacted here."""

    id: str
    agent_id: str
    agent_name: str
    server_name: str
    tool_name: str
    arguments: dict | None
    justification: str | None
    status: str
    source: str
    submitted_by: str | None
    correlation_id: str | None
    policy_decision: str | None
    policy_reason: str | None
    policy_version: int | None
    operation: str | None
    risk_score: int | None
    risk_level: str | None
    risk_factors: list[dict]
    result: Any
    error: str | None
    started_at: datetime
    finished_at: datetime | None
    duration_ms: float | None
    gateway_ms: float | None

    @field_validator("arguments", "result", mode="before")
    @classmethod
    def _redact(cls, value):
        return redact(value)

    @field_validator("status", mode="before")
    @classmethod
    def _status(cls, value):
        return getattr(value, "value", value)


class ExecutionPage(BaseModel):
    items: list[ExecutionOut]
    total: int


class VoteOut(Out):
    reviewer: str
    approve: bool
    reason: str | None
    created_at: datetime


class ApprovalOut(BaseModel):
    id: str
    execution_id: str
    agent_name: str
    server_name: str
    tool_name: str
    arguments: dict | None
    justification: str | None
    submitted_by: str | None
    risk_level: str
    risk_score: int | None
    risk_factors: list[dict]
    status: str
    required_approvals: int
    round: int
    votes: list[VoteOut]
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None

    @field_validator("arguments", mode="before")
    @classmethod
    def _redact(cls, value):
        return redact(value)


class DecisionIn(In):
    approve: bool
    reason: str | None = Field(default=None, max_length=1000)


class AuditEventOut(Out):
    id: str
    seq: int
    event_type: str
    actor_type: str
    actor_name: str
    execution_id: str | None
    correlation_id: str | None
    agent_name: str | None
    server_name: str | None
    tool_name: str | None
    detail: dict
    timestamp: datetime
    hash: str


class AuditPage(BaseModel):
    items: list[AuditEventOut]
    next_before_seq: int | None
