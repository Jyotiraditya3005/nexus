"""First-run data: the default organization, the first administrator and, in demo mode only, sample data."""
from __future__ import annotations

import json
import logging
import secrets

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .api.auth import DEFAULT_ORG_SLUG, hash_password, issue_agent_key
from .audit.logger import GENESIS, SYSTEM, record
from .config import get_settings, write_private
from .db.models import Agent, AuditChainHead, MCPServer, Organization, Policy, PolicyEffect, Role, User
from .policy.service import snapshot
from .registry.catalog import BUILTIN

logger = logging.getLogger("nexus.bootstrap")

DEMO_USERS = [
    ("admin@demo.local", "Demo Admin", Role.super_admin),
    ("analyst@demo.local", "Demo Analyst", Role.security_analyst),
    ("approver@demo.local", "Demo Approver", Role.approver),
    ("approver2@demo.local", "Second Approver", Role.approver),
]
DEMO_AGENTS = [
    ("code-review-agent", "software_engineer", "Reviews pull requests and searches code"),
    ("analytics-agent", "data_analyst", "Runs read-only reporting queries"),
    ("devops-agent", "devops", "Operates infrastructure; can request destructive actions"),
]
_A, _R = PolicyEffect.allow, PolicyEffect.require_approval
DEMO_POLICIES = [
    dict(name="engineer-github-search", role="software_engineer", server_name="github", tool_pattern="search_code", effect=_A, priority=10),
    dict(name="engineer-github-getfile", role="software_engineer", server_name="github", tool_pattern="get_file", effect=_A, priority=10),
    dict(name="engineer-github-issues", role="software_engineer", server_name="github", tool_pattern="create_issue", effect=_A, priority=10, rate_limit_per_min=5),
    dict(name="engineer-github-pr-create", role="software_engineer", server_name="github", tool_pattern="create_pull_request", effect=_A, priority=10),
    dict(name="engineer-github-merge", role="software_engineer", server_name="github", tool_pattern="merge_pull_request", effect=_R, priority=5),
    dict(name="engineer-docs-read", role="software_engineer", server_name="docs", tool_pattern="*", effect=_A, priority=20),
    dict(
        name="analyst-pg-read", role="data_analyst", server_name="postgres", tool_pattern="query", effect=_A, priority=10,
        rate_limit_per_min=30, conditions={"operation": ["read"], "environment": ["production"]},
    ),
    dict(name="analyst-pg-list", role="data_analyst", server_name="postgres", tool_pattern="list_tables", effect=_A, priority=10),
    dict(name="devops-github-all", role="devops", server_name="github", tool_pattern="*", effect=_R, priority=10),
    dict(name="devops-pg-execute", role="devops", server_name="postgres", tool_pattern="execute", effect=_R, priority=10),
]


def get_or_create_org(db: Session, slug: str, name: str) -> Organization:
    org = db.scalar(select(Organization).where(Organization.slug == slug))
    if org is None:
        org = Organization(slug=slug, name=name)
        db.add(org)
        db.flush()
        db.add(AuditChainHead(org_id=org.id, seq=0, hash=GENESIS))
        record(db, org_id=org.id, event_type="organization.created", actor=SYSTEM)
    return org


def bootstrap(db: Session) -> None:
    s = get_settings()
    org = get_or_create_org(db, DEFAULT_ORG_SLUG, "Default organization")
    no_users = db.scalar(select(func.count(User.id))) == 0
    if no_users and s.bootstrap_email and s.bootstrap_password:
        if len(s.bootstrap_password) < 12:
            raise RuntimeError("NEXUS_BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters")
        db.add(User(org_id=org.id, email=s.bootstrap_email.lower(), role=Role.super_admin, password_hash=hash_password(s.bootstrap_password)))
        record(db, org_id=org.id, event_type="user.created", actor=SYSTEM, detail={"user": s.bootstrap_email, "role": "super_admin"})
    elif no_users and not s.demo_mode:
        logger.warning("there are no users yet; create one with `python -m nexus.cli create-user`")
    if s.demo_mode:
        _seed_demo(db, org)


def _seed_demo(db: Session, org: Organization) -> None:
    path = get_settings().data_dir / "demo-credentials.json"
    if db.scalar(select(User.id).where(User.email == DEMO_USERS[0][0])):
        return
    users, agents = [], {}
    for email, name, role in DEMO_USERS:
        password = secrets.token_urlsafe(12)
        db.add(User(org_id=org.id, email=email, name=name, role=role, password_hash=hash_password(password)))
        users.append({"email": email, "password": password, "role": role.value})
    for name, role, description in DEMO_AGENTS:
        agent = Agent(org_id=org.id, name=name, role=role, description=description)
        db.add(agent)
        db.flush()
        _, agents[name] = issue_agent_key(db, agent, label="demo")
    for name in ("github", "postgres", "docs"):
        t = BUILTIN[name]
        db.add(MCPServer(org_id=org.id, name=name, description=t.description, template=name, environment=t.environment, sensitive=t.sensitive))
    db.add_all(Policy(org_id=org.id, **p) for p in DEMO_POLICIES)
    snapshot(db, org.id, SYSTEM, "demo policies")
    write_private(path, json.dumps({"users": users, "agents": agents}, indent=2))
    logger.info("demo data created; sign-ins are in %s", path)
