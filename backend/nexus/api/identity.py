"""Sign-in, organizations, users, agents and their credentials."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit.logger import Actor, record
from ..config import get_settings
from ..db.models import (
    Agent,
    AgentCredential,
    AuditChainHead,
    Execution,
    ExecutionStatus,
    Organization,
    Role,
    User,
    UserSession,
)
from ..db.session import get_db
from ..policy.limiter import get_limiter
from ..util import utcnow
from .auth import (
    Principal,
    create_session,
    current_principal,
    hash_password,
    issue_agent_key,
    refuse_limited,
    require,
    revoke_sessions,
    verify_password,
)
from .schemas import (
    AgentCreatedOut,
    AgentIn,
    AgentOut,
    AgentPatch,
    CredentialCreatedOut,
    CredentialIn,
    CredentialOut,
    LoginIn,
    OrgIn,
    OrgOut,
    UserIn,
    UserOut,
    UserPatch,
)

router = APIRouter(prefix="/api")



# ------------------------------------------------------------ sessions --
@router.post("/auth/login")
def login(payload: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    ip = request.client.host if request.client else "unknown"
    limiter = get_limiter()
    if not limiter.hit(f"login-ip:{ip}", 60, 300) or not limiter.hit(f"login:{email}", 10, 300):
        refuse_limited()
    user = db.scalar(select(User).where(User.email == email))
    if not verify_password(payload.password, user.password_hash if user else None) or not user.active:
        if user:
            record(db, org_id=user.org_id, event_type="auth.failed", actor=Actor("user", email, user.id))
            db.commit()
        raise HTTPException(401, "wrong email or password")
    # Only wrong guesses count towards the account's limit.
    limiter.forget(f"login:{email}")
    token, session = create_session(db, user)
    record(db, org_id=user.org_id, event_type="auth.login", actor=Actor("user", email, user.id))
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"token": token, "expires_at": session.expires_at}


@router.post("/auth/logout", status_code=204)
def logout(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    if principal.kind == "user" and principal.credential_id:
        db.execute(update(UserSession).where(UserSession.id == principal.credential_id).values(revoked_at=utcnow()))
        db.commit()


@router.get("/auth/me")
def me(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    org = db.get(Organization, principal.org_id)
    return {
        "kind": principal.kind, "name": principal.name, "role": principal.role, "permissions": principal.permissions,
        "organization": {"slug": org.slug, "name": org.name},
    }


# ------------------------------------------------------- organizations --
@router.get("/organizations", response_model=list[OrgOut])
def list_organizations(principal: Principal = Depends(require("orgs:manage")), db: Session = Depends(get_db)):
    return db.scalars(select(Organization).order_by(Organization.name)).all()


@router.post("/organizations", response_model=OrgOut, status_code=201)
def create_organization(payload: OrgIn, principal: Principal = Depends(require("orgs:manage")), db: Session = Depends(get_db)):
    org = Organization(slug=payload.slug, name=payload.name)
    db.add(org)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(409, "an organization with this slug already exists") from exc
    db.add(AuditChainHead(org_id=org.id, seq=0, hash="0" * 64))
    record(db, org_id=org.id, event_type="organization.created", actor=principal.actor)
    db.commit()
    return org


# --------------------------------------------------------------- users --
def _check_role_grant(principal: Principal, role: str) -> None:
    if role == "super_admin" and principal.role != "super_admin":
        raise HTTPException(403, "only a super admin can manage super admins")


@router.get("/users", response_model=list[UserOut])
def list_users(principal: Principal = Depends(require("users:manage")), db: Session = Depends(get_db)):
    return db.scalars(select(User).where(User.org_id == principal.org_id).order_by(User.email)).all()


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserIn, principal: Principal = Depends(require("users:manage")), db: Session = Depends(get_db)):
    _check_role_grant(principal, payload.role)
    user = User(
        org_id=principal.org_id, email=payload.email.lower(), name=payload.name, role=Role(payload.role),
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(409, "this email is already in use") from exc
    record(db, org_id=principal.org_id, event_type="user.created", actor=principal.actor,
           detail={"user": user.email, "role": payload.role})
    db.commit()
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: str, payload: UserPatch, principal: Principal = Depends(require("users:manage")), db: Session = Depends(get_db)
):
    user = db.scalar(select(User).where(User.id == user_id, User.org_id == principal.org_id))
    if user is None:
        raise HTTPException(404, "user not found")
    _check_role_grant(principal, Role(user.role).value)
    if payload.role:
        _check_role_grant(principal, payload.role)
    if user.id == principal.id and (payload.active is False or (payload.role and payload.role != principal.role)):
        raise HTTPException(409, "you cannot deactivate yourself or change your own role")
    if user.oidc_subject and (payload.password or payload.role):
        raise HTTPException(409, "this account is managed by the identity provider")
    if payload.name is not None:
        user.name = payload.name
    if payload.role:
        user.role = Role(payload.role)
    if payload.active is not None:
        user.active = payload.active
    if payload.password:
        user.password_hash = hash_password(payload.password)
    if payload.password or payload.role or payload.active is False:
        revoke_sessions(db, user.id)
    record(db, org_id=principal.org_id, event_type="user.updated", actor=principal.actor,
           detail={"user": user.email, "changed": sorted(payload.model_dump(exclude_none=True))})
    db.commit()
    return user


# -------------------------------------------------------------- agents --
def _agent(db: Session, principal: Principal, agent_id: str) -> Agent:
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.org_id == principal.org_id))
    if agent is None:
        raise HTTPException(404, "agent not found")
    return agent


@router.get("/agents", response_model=list[AgentOut])
def list_agents(principal: Principal = Depends(require("agents:read")), db: Session = Depends(get_db)):
    ok, refused = Execution.status == ExecutionStatus.success, Execution.policy_decision == "deny"
    usage = {
        agent_id: {"calls": n, "succeeded": int(s), "denied": int(d)}
        for agent_id, n, s, d in db.execute(
            select(
                Execution.agent_id, func.count(Execution.id), func.sum(case((ok, 1), else_=0)),
                func.sum(case((refused, 1), else_=0)),
            ).where(Execution.org_id == principal.org_id).group_by(Execution.agent_id)
        )
    }
    agents = db.scalars(select(Agent).where(Agent.org_id == principal.org_id).order_by(Agent.name))
    return [AgentOut.model_validate(a).model_copy(update=usage.get(a.id, {})) for a in agents]


@router.post("/agents", response_model=AgentCreatedOut, status_code=201)
def create_agent(payload: AgentIn, principal: Principal = Depends(require("agents:manage")), db: Session = Depends(get_db)):
    CredentialIn(scopes=payload.scopes)  # same scope rules as key rotation
    agent = Agent(org_id=principal.org_id, name=payload.name, role=payload.role, description=payload.description)
    db.add(agent)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(409, "an agent with this name already exists") from exc
    _, key = issue_agent_key(db, agent, label="initial", scopes=payload.scopes, expires_in_days=payload.expires_in_days)
    record(db, org_id=principal.org_id, event_type="agent.created", actor=principal.actor, agent_name=agent.name,
           detail={"role": agent.role})
    db.commit()
    return AgentCreatedOut(**AgentOut.model_validate(agent).model_dump(), api_key=key)


@router.patch("/agents/{agent_id}", response_model=AgentOut)
def update_agent(
    agent_id: str, payload: AgentPatch, principal: Principal = Depends(require("agents:manage")), db: Session = Depends(get_db)
):
    agent = _agent(db, principal, agent_id)
    changes = payload.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(agent, key, value)
    record(db, org_id=principal.org_id, event_type="agent.updated", actor=principal.actor, agent_name=agent.name, detail=changes)
    db.commit()
    return agent


@router.get("/agents/{agent_id}/credentials", response_model=list[CredentialOut])
def list_credentials(agent_id: str, principal: Principal = Depends(require("agents:read")), db: Session = Depends(get_db)):
    agent = _agent(db, principal, agent_id)
    return db.scalars(
        select(AgentCredential).where(AgentCredential.agent_id == agent.id).order_by(AgentCredential.created_at.desc())
    ).all()


@router.post("/agents/{agent_id}/credentials", response_model=CredentialCreatedOut, status_code=201)
def create_credential(
    agent_id: str, payload: CredentialIn, principal: Principal = Depends(require("agents:manage")), db: Session = Depends(get_db)
):
    """Issue another key. With revoke_others this is an immediate rotation."""
    agent = _agent(db, principal, agent_id)
    if payload.revoke_others:
        db.execute(
            update(AgentCredential)
            .where(AgentCredential.agent_id == agent.id, AgentCredential.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
    credential, key = issue_agent_key(
        db, agent, label=payload.label, scopes=payload.scopes, expires_in_days=payload.expires_in_days
    )
    record(db, org_id=principal.org_id, event_type="credential.issued", actor=principal.actor, agent_name=agent.name,
           detail={"id": credential.id, "scopes": payload.scopes, "rotation": payload.revoke_others})
    db.commit()
    return CredentialCreatedOut(**CredentialOut.model_validate(credential).model_dump(), api_key=key)


@router.delete("/agents/{agent_id}/credentials/{credential_id}", status_code=204)
def revoke_credential(
    agent_id: str, credential_id: str, principal: Principal = Depends(require("agents:manage")), db: Session = Depends(get_db)
):
    agent = _agent(db, principal, agent_id)
    credential = db.scalar(
        select(AgentCredential).where(AgentCredential.id == credential_id, AgentCredential.agent_id == agent.id)
    )
    if credential is None:
        raise HTTPException(404, "credential not found")
    if credential.revoked_at is None:
        credential.revoked_at = utcnow()
        record(db, org_id=principal.org_id, event_type="credential.revoked", actor=principal.actor, agent_name=agent.name,
               detail={"id": credential.id})
        db.commit()


@router.get("/dev/demo-credentials")
def demo_credentials():
    """Sign-ins for the seeded demo users. Exists only in demo mode, which production refuses to start with."""
    path = get_settings().data_dir / "demo-credentials.json"
    if not get_settings().demo_mode or not path.exists():
        raise HTTPException(404, "not found")
    import json

    return {"users": json.loads(path.read_text())["users"]}
