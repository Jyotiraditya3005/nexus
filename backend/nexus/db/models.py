"""
NEXUS database models.

Every tenant-owned row carries `org_id`. The schema is managed by Alembic
(see backend/migrations); a test asserts that the migrations and these models
stay identical. The same models run on PostgreSQL and SQLite.
"""
from __future__ import annotations

import enum
import uuid
from datetime import UTC

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, relationship
from sqlalchemy.types import TypeDecorator

from ..crypto import EncryptedJSON
from ..util import utcnow


def gen_id() -> str:
    return uuid.uuid4().hex


class UTCDateTime(TypeDecorator):
    """SQLite drops time zones; this puts UTC back so the API never emits naive timestamps."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else value.astimezone(UTC)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _enum(cls):
    return Enum(cls, native_enum=False, length=32, values_callable=lambda e: [m.value for m in e])


class Base(DeclarativeBase):
    pass


# ----------------------------------------------------------- identity --
class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String(32), primary_key=True, default=gen_id)
    slug = Column(String(64), unique=True, nullable=False)
    name = Column(String(200), nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


class Role(str, enum.Enum):
    super_admin = "super_admin"
    org_admin = "org_admin"
    security_analyst = "security_analyst"
    approver = "approver"


class User(Base):
    __tablename__ = "users"

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False, index=True)
    email = Column(String(320), unique=True, nullable=False)
    name = Column(String(200), default="", nullable=False)
    role = Column(_enum(Role), nullable=False)
    password_hash = Column(String(300), nullable=True)
    oidc_subject = Column(String(500), unique=True, nullable=True)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(String(32), primary_key=True, default=gen_id)
    user_id = Column(String(32), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    expires_at = Column(UTCDateTime, nullable=False)
    revoked_at = Column(UTCDateTime, nullable=True)

    user = relationship("User")


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("org_id", "name", name="uq_agents_org_name"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    name = Column(String(100), nullable=False)
    role = Column(String(100), nullable=False)
    description = Column(String(500), default="", nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    credentials = relationship("AgentCredential", back_populates="agent", cascade="all, delete-orphan")


class AgentCredential(Base):
    __tablename__ = "agent_credentials"

    id = Column(String(32), primary_key=True, default=gen_id)
    agent_id = Column(String(32), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    label = Column(String(100), default="", nullable=False)
    key_prefix = Column(String(20), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False)
    # Patterns such as "github.search_*". An empty list means "whatever policy allows".
    scopes = Column(JSON, default=list, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    expires_at = Column(UTCDateTime, nullable=True)
    revoked_at = Column(UTCDateTime, nullable=True)
    last_used_at = Column(UTCDateTime, nullable=True)

    agent = relationship("Agent", back_populates="credentials")


# ----------------------------------------------------------- registry --
class MCPServer(Base):
    __tablename__ = "mcp_servers"
    __table_args__ = (UniqueConstraint("org_id", "name", name="uq_mcp_servers_org_name"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    name = Column(String(64), nullable=False)
    description = Column(String(500), default="", nullable=False)
    transport = Column(String(16), default="stdio", nullable=False)  # stdio | http
    template = Column(String(64), nullable=True)
    command = Column(String(500), nullable=True)
    args = Column(JSON, default=list, nullable=False)
    url = Column(String(1000), nullable=True)
    auth_env = Column(String(100), nullable=True)
    # This organization's own credentials for the upstream system (encrypted, never returned by the API).
    config = Column(EncryptedJSON, nullable=True)
    environment = Column(String(16), default="development", nullable=False)  # development | production
    sensitive = Column(Boolean, default=False, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    status = Column(String(16), default="unknown", nullable=False)  # unknown|healthy|unhealthy|disabled
    last_error = Column(String(500), nullable=True)
    latency_ms = Column(Float, nullable=True)
    last_health_check = Column(UTCDateTime, nullable=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    tools = relationship("MCPTool", back_populates="server", cascade="all, delete-orphan")


class MCPTool(Base):
    __tablename__ = "mcp_tools"
    __table_args__ = (UniqueConstraint("server_id", "name", name="uq_mcp_tools_server_name"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    server_id = Column(String(32), ForeignKey("mcp_servers.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(128), nullable=False)
    description = Column(Text, default="", nullable=False)
    input_schema = Column(JSON, default=dict, nullable=False)
    annotations = Column(JSON, default=dict, nullable=False)
    operation = Column(String(16), default="write", nullable=False)  # read | write | destructive
    risk_level = Column(String(16), default="low", nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    definition_hash = Column(String(64), nullable=False)
    definition_version = Column(Integer, default=1, nullable=False)
    # Set when a tool changes, appears later, or cannot be validated; calls are blocked meanwhile.
    quarantined = Column(Boolean, default=False, nullable=False)
    quarantine_reason = Column(String(300), nullable=True)
    available = Column(Boolean, default=True, nullable=False)
    discovered_at = Column(UTCDateTime, default=utcnow, nullable=False)

    server = relationship("MCPServer", back_populates="tools")


# ------------------------------------------------------------- policy --
class PolicyEffect(str, enum.Enum):
    allow = "allow"
    deny = "deny"
    require_approval = "require_approval"


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (Index("ix_policies_org_role", "org_id", "role"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    name = Column(String(100), nullable=False)
    role = Column(String(100), nullable=False)
    server_name = Column(String(64), nullable=False)
    tool_pattern = Column(String(128), nullable=False)
    effect = Column(_enum(PolicyEffect), default=PolicyEffect.deny, nullable=False)
    conditions = Column(JSON, default=dict, nullable=False)
    rate_limit_per_min = Column(Integer, nullable=True)
    budget_per_day = Column(Integer, nullable=True)
    priority = Column(Integer, default=100, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


class PolicyVersion(Base):
    """A full snapshot of an organization's rule set, written on every change."""

    __tablename__ = "policy_versions"
    __table_args__ = (UniqueConstraint("org_id", "version", name="uq_policy_versions_org_version"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    version = Column(Integer, nullable=False)
    snapshot = Column(JSON, nullable=False)
    changed_by = Column(String(320), nullable=False)
    comment = Column(String(500), default="", nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


# --------------------------------------------------------- executions --
class ExecutionStatus(str, enum.Enum):
    awaiting_approval = "awaiting_approval"
    approved = "approved"  # durable queue: a human said yes, not yet started
    running = "running"
    success = "success"
    failed = "failed"
    denied = "denied"
    expired = "expired"
    cancelled = "cancelled"
    interrupted = "interrupted"  # process died mid-call; outcome unknown, never retried


class Execution(Base):
    __tablename__ = "executions"
    __table_args__ = (
        UniqueConstraint("agent_id", "idempotency_key", name="uq_executions_agent_idempotency"),
        Index("ix_executions_org_started", "org_id", "started_at"),
        Index("ix_executions_agent_started", "agent_id", "started_at"),
        Index("ix_executions_status", "status"),
    )

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    agent_id = Column(String(32), ForeignKey("agents.id"), nullable=False)
    credential_id = Column(String(32), nullable=True)
    submitted_by = Column(String(320), nullable=True)  # set when a human used the playground
    source = Column(String(16), default="rest", nullable=False)  # rest | mcp | playground
    correlation_id = Column(String(64), nullable=True)
    idempotency_key = Column(String(200), nullable=True)
    request_hash = Column(String(64), nullable=False)
    server_name = Column(String(64), nullable=False)
    tool_name = Column(String(128), nullable=False)
    tool_definition_hash = Column(String(64), nullable=True)
    arguments = Column(EncryptedJSON, nullable=True)
    justification = Column(String(1000), nullable=True)
    status = Column(_enum(ExecutionStatus), nullable=False)
    policy_decision = Column(String(32), nullable=True)
    policy_reason = Column(String(500), nullable=True)
    matched_policy_id = Column(String(32), nullable=True)
    policy_version = Column(Integer, nullable=True)
    operation = Column(String(16), nullable=True)
    risk_score = Column(Integer, nullable=True)
    risk_level = Column(String(16), nullable=True)
    risk_factors = Column(JSON, default=list, nullable=False)
    result = Column(EncryptedJSON, nullable=True)
    error = Column(Text, nullable=True)
    started_at = Column(UTCDateTime, default=utcnow, nullable=False)
    finished_at = Column(UTCDateTime, nullable=True)
    lease_expires_at = Column(UTCDateTime, nullable=True)
    duration_ms = Column(Float, nullable=True)  # upstream MCP time only
    gateway_ms = Column(Float, nullable=True)  # time NEXUS itself added before the call

    agent = relationship("Agent")


class ApprovalStatus(str, enum.Enum):
    pending = "pending"
    approved = "approved"
    denied = "denied"
    expired = "expired"
    cancelled = "cancelled"


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (Index("ix_approvals_org_status", "org_id", "status"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    execution_id = Column(String(32), ForeignKey("executions.id"), unique=True, nullable=False)
    status = Column(_enum(ApprovalStatus), default=ApprovalStatus.pending, nullable=False)
    risk_level = Column(String(16), nullable=False)
    required_approvals = Column(Integer, default=1, nullable=False)
    # Goes up when the call became riskier after approval. Only votes from the current round count.
    round = Column(Integer, default=1, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    expires_at = Column(UTCDateTime, nullable=False)
    resolved_at = Column(UTCDateTime, nullable=True)

    execution = relationship("Execution")
    votes = relationship("ApprovalVote", cascade="all, delete-orphan", order_by="ApprovalVote.created_at")


class ApprovalVote(Base):
    __tablename__ = "approval_votes"
    __table_args__ = (UniqueConstraint("approval_id", "user_id", "round", name="uq_approval_votes_user_round"),)

    id = Column(String(32), primary_key=True, default=gen_id)
    approval_id = Column(String(32), ForeignKey("approvals.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=False)
    reviewer = Column(String(320), nullable=False)
    round = Column(Integer, default=1, nullable=False)
    approve = Column(Boolean, nullable=False)
    reason = Column(String(1000), nullable=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


# -------------------------------------------------------------- audit --
class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("org_id", "seq", name="uq_audit_events_org_seq"),
        Index("ix_audit_events_execution", "execution_id"),
        Index("ix_audit_events_org_type", "org_id", "event_type"),
    )

    id = Column(String(32), primary_key=True, default=gen_id)
    org_id = Column(String(32), ForeignKey("organizations.id"), nullable=False)
    seq = Column(Integer, nullable=False)
    event_type = Column(String(64), nullable=False)
    actor_type = Column(String(16), nullable=False)  # agent | user | service | system
    actor_id = Column(String(32), nullable=True)
    actor_name = Column(String(320), nullable=False)
    execution_id = Column(String(32), nullable=True)
    correlation_id = Column(String(64), nullable=True)
    agent_name = Column(String(100), nullable=True)
    server_name = Column(String(64), nullable=True)
    tool_name = Column(String(128), nullable=True)
    detail = Column(JSON, default=dict, nullable=False)
    timestamp = Column(UTCDateTime, default=utcnow, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    hash = Column(String(64), nullable=False)


class AuditChainHead(Base):
    __tablename__ = "audit_chain_heads"

    org_id = Column(String(32), ForeignKey("organizations.id"), primary_key=True)
    seq = Column(Integer, default=0, nullable=False)
    hash = Column(String(64), nullable=False)
