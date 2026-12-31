"""The control plane: MCP servers, tools and policies."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit.logger import record
from ..config import get_settings
from ..db.models import Agent, MCPServer, MCPTool, Organization, Policy, PolicyEffect, PolicyVersion
from ..db.session import db_session, get_db
from ..gateway.core import assess_call, availability_problem, find_tool
from ..policy import service as policies
from ..policy.engine import CallContext, Rule, evaluate, find_conflicts, load_rules
from ..registry.catalog import (
    REMOTE_TOKEN,
    Setting,
    baseline,
    check_command,
    check_config,
    check_remote_url,
    may_share,
    template_access,
    templates,
    weakens,
)
from ..registry.mcp_client import manager
from ..registry.schema import UNUSABLE, argument_problem
from ..registry.service import connect_server, score_tool
from .auth import Principal, require
from .schemas import (
    CheckIn,
    PolicyIn,
    PolicyOut,
    PolicyPatch,
    PolicyVersionOut,
    ServerIn,
    ServerOut,
    ServerPatch,
    SimulateIn,
    ToolOut,
)

router = APIRouter(prefix="/api")


# ------------------------------------------------------------- servers --
def _server(db: Session, principal: Principal, server_id: str) -> MCPServer:
    server = db.scalar(select(MCPServer).where(MCPServer.id == server_id, MCPServer.org_id == principal.org_id))
    if server is None:
        raise HTTPException(404, "server not found")
    return server


@router.get("/mcp/servers", response_model=list[ServerOut])
def list_servers(principal: Principal = Depends(require("servers:read")), db: Session = Depends(get_db)):
    return db.scalars(select(MCPServer).where(MCPServer.org_id == principal.org_id).order_by(MCPServer.name)).all()


def _slug(db: Session, principal: Principal) -> str:
    return db.get(Organization, principal.org_id).slug


def _check_classification(principal: Principal, template: str | None, environment: str | None, sensitive: bool | None) -> None:
    """The operator decides how dangerous a connector is. An organization can only treat it more carefully."""
    if weakens(template, environment, sensitive) and principal.role != "super_admin":
        raise HTTPException(403, "only a super admin can classify this server below the operator's setting")


@router.get("/mcp/templates")
def list_templates(principal: Principal = Depends(require("servers:read")), db: Session = Depends(get_db)):
    s = get_settings()
    slug = _slug(db, principal)
    return {
        "registration_enabled": s.allow_dynamic_servers,
        "raw_commands_enabled": s.allow_dynamic_servers and s.allow_raw_commands,
        "templates": [
            {
                "name": k, "description": t.description, "environment": t.environment, "sensitive": t.sensitive,
                "settings": [{"name": n, **v.model_dump(exclude={"kind"})} for n, v in t.settings.items()],
                "shared_available": may_share(slug) or not t.settings,
            }
            for k, t in templates().items() if template_access(k, t, slug)
        ],
    }


_REMOTE_SETTINGS = {REMOTE_TOKEN: Setting(label="Bearer token", secret=True)}


def _check_settings(settings: dict[str, Setting], config: dict[str, str] | None, slug: str) -> None:
    if config:
        try:
            check_config(settings, config, slug)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc


@router.post("/mcp/servers", response_model=ServerOut, status_code=201)
async def register_server(payload: ServerIn, principal: Principal = Depends(require("servers:manage"))):
    """
    Register and connect a server. Name exactly one source: a catalog `template`,
    the `url` of a remote server on an allowed host, or, only where the operator
    has enabled it, a raw `command`.
    """
    s = get_settings()
    if not s.allow_dynamic_servers:
        raise HTTPException(403, "server registration is disabled (NEXUS_ALLOW_DYNAMIC_SERVERS)")
    if sum(x is not None for x in (payload.template, payload.url, payload.command)) != 1:
        raise HTTPException(422, "give exactly one of template, url or command")

    def _org() -> str:
        with db_session() as db:
            return _slug(db, principal)

    slug = await run_in_threadpool(_org)
    if payload.template:
        template = templates().get(payload.template)
        if template is None or not template_access(payload.template, template, slug):
            raise HTTPException(422, "this template does not exist or is not available to your organization")
        _check_settings(template.settings, payload.config, slug)
        if template.settings and not payload.config and not may_share(slug) and template.organizations is None:
            raise HTTPException(422, "your organization has to supply its own connection settings for this template")
    elif payload.url:
        try:
            check_remote_url(payload.url, slug)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        _check_settings(_REMOTE_SETTINGS, payload.config, slug)
        if payload.auth_env and not may_share(slug):
            raise HTTPException(403, "your organization may not use the deployment's secrets; give its own token instead")
    else:
        if principal.role != "super_admin":
            raise HTTPException(403, "only a super admin can register a raw command")
        if not s.allow_raw_commands:
            raise HTTPException(403, "raw commands are disabled; register a template or a url")
        try:
            check_command(payload.command)
        except ValueError as exc:
            raise HTTPException(403, str(exc)) from exc

    _check_classification(principal, payload.template, payload.environment, payload.sensitive)
    base_environment, base_sensitive = baseline(payload.template)
    environment = payload.environment or base_environment
    sensitive = base_sensitive if payload.sensitive is None else payload.sensitive

    def _create() -> str:
        with db_session() as db:
            server = MCPServer(
                org_id=principal.org_id, name=payload.name, description=payload.description,
                transport="http" if payload.url else "stdio", template=payload.template, url=payload.url,
                auth_env=payload.auth_env, command=payload.command, args=payload.args,
                config=payload.config or None, environment=environment, sensitive=sensitive,
            )
            db.add(server)
            try:
                db.flush()
            except IntegrityError as exc:
                raise HTTPException(409, "a server with this name already exists") from exc
            record(db, org_id=principal.org_id, event_type="server.registered", actor=principal.actor,
                   server_name=server.name, detail={"template": payload.template, "url": payload.url, "command": payload.command,
                           "own_credentials": bool(payload.config)})
            return server.id

    server_id = await run_in_threadpool(_create)
    await connect_server(server_id)  # a failure is reported in `status` and `last_error`
    return await run_in_threadpool(_read, server_id)


def _read(server_id: str) -> MCPServer:
    with db_session() as db:
        return db.get(MCPServer, server_id)


@router.patch("/mcp/servers/{server_id}", response_model=ServerOut)
async def update_server(server_id: str, payload: ServerPatch, principal: Principal = Depends(require("servers:manage"))):
    changes = payload.model_dump(exclude_none=True)

    def _update() -> bool:
        with db_session() as db:
            server = _server(db, principal, server_id)
            was_enabled = server.enabled
            _check_classification(principal, server.template, payload.environment, payload.sensitive)
            if payload.config is not None:
                template = templates().get(server.template or "")
                _check_settings(template.settings if template else _REMOTE_SETTINGS, payload.config, _slug(db, principal))
            for key, value in changes.items():
                setattr(server, key, value)
            if not server.enabled:
                server.status = "disabled"
            for tool in db.scalars(select(MCPTool).where(MCPTool.server_id == server.id)):
                score_tool(server, tool)
            record(db, org_id=principal.org_id, event_type="server.updated", actor=principal.actor,
                   server_name=server.name,
                   detail={k: v for k, v in changes.items() if k != "config"} | ({"config": "replaced"} if "config" in changes else {}))
            return was_enabled

    was_enabled = await run_in_threadpool(_update)
    if payload.enabled is False:
        await manager.disconnect(server_id)
    elif (payload.enabled and not was_enabled) or (payload.config is not None and was_enabled):
        await connect_server(server_id)
    return await run_in_threadpool(_read, server_id)


@router.post("/mcp/servers/{server_id}/reconnect", response_model=ServerOut)
async def reconnect_server(server_id: str, principal: Principal = Depends(require("servers:manage"))):
    def _check() -> None:
        with db_session() as db:
            server = _server(db, principal, server_id)
            if not server.enabled:
                raise HTTPException(409, "the server is disabled")
            record(db, org_id=principal.org_id, event_type="server.reconnect", actor=principal.actor, server_name=server.name)

    await run_in_threadpool(_check)
    await connect_server(server_id)
    return await run_in_threadpool(_read, server_id)


@router.delete("/mcp/servers/{server_id}", status_code=204)
async def delete_server(server_id: str, principal: Principal = Depends(require("servers:manage"))):
    def _delete() -> None:
        with db_session() as db:
            server = _server(db, principal, server_id)
            record(db, org_id=principal.org_id, event_type="server.removed", actor=principal.actor, server_name=server.name)
            db.delete(server)

    await run_in_threadpool(_delete)
    await manager.disconnect(server_id)


@router.get("/mcp/tools", response_model=list[ToolOut])
def list_all_tools(principal: Principal = Depends(require("servers:read")), db: Session = Depends(get_db)):
    return db.scalars(select(MCPTool).join(MCPServer).where(MCPServer.org_id == principal.org_id).order_by(MCPTool.name)).all()


@router.get("/mcp/servers/{server_id}/tools", response_model=list[ToolOut])
def list_server_tools(server_id: str, principal: Principal = Depends(require("servers:read")), db: Session = Depends(get_db)):
    server = _server(db, principal, server_id)
    return db.scalars(select(MCPTool).where(MCPTool.server_id == server.id).order_by(MCPTool.name)).all()


@router.post("/mcp/servers/{server_id}/tools/{tool_id}/accept", response_model=ToolOut)
def accept_tool(
    server_id: str, tool_id: str, principal: Principal = Depends(require("servers:manage")), db: Session = Depends(get_db)
):
    """Accept a tool's changed definition and lift its quarantine."""
    server = _server(db, principal, server_id)
    tool = db.scalar(select(MCPTool).where(MCPTool.id == tool_id, MCPTool.server_id == server.id))
    if tool is None:
        raise HTTPException(404, "tool not found")
    if (tool.quarantine_reason or "").startswith(UNUSABLE):
        raise HTTPException(409, "this tool cannot be accepted: " + tool.quarantine_reason)
    tool.quarantined, tool.quarantine_reason = False, None
    record(db, org_id=principal.org_id, event_type="tool.definition_accepted", actor=principal.actor,
           server_name=server.name, tool_name=tool.name, detail={"version": tool.definition_version})
    db.commit()
    return tool


# ------------------------------------------------------------ policies --
def _policy(db: Session, principal: Principal, policy_id: str) -> Policy:
    policy = db.scalar(select(Policy).where(Policy.id == policy_id, Policy.org_id == principal.org_id))
    if policy is None:
        raise HTTPException(404, "policy not found")
    return policy


def _values(payload: PolicyIn | PolicyPatch, *, partial: bool = False) -> dict:
    # For a patch, an explicit null clears a limit, while an absent field is left alone.
    values = payload.model_dump(exclude_unset=partial, exclude={"conditions"})
    if partial:
        nullable = {"rate_limit_per_min", "budget_per_day"}
        values = {k: v for k, v in values.items() if v is not None or k in nullable}
    if payload.conditions is not None:
        values["conditions"] = payload.conditions.model_dump(mode="json", exclude_none=True)
    return values


@router.get("/policies", response_model=list[PolicyOut])
def list_policies(principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db)):
    return db.scalars(
        select(Policy).where(Policy.org_id == principal.org_id).order_by(Policy.role, Policy.priority, Policy.name)
    ).all()


@router.post("/policies", response_model=PolicyOut, status_code=201)
def create_policy(payload: PolicyIn, principal: Principal = Depends(require("policies:manage")), db: Session = Depends(get_db)):
    policies.lock(db, principal.org_id)
    values = _values(payload)
    policy = Policy(org_id=principal.org_id, **{**values, "effect": PolicyEffect(values["effect"])})
    db.add(policy)
    policies.snapshot(db, principal.org_id, principal.actor, f"added '{policy.name}'")
    db.commit()
    return policy


@router.patch("/policies/{policy_id}", response_model=PolicyOut)
def update_policy(
    policy_id: str, payload: PolicyPatch, principal: Principal = Depends(require("policies:manage")), db: Session = Depends(get_db)
):
    policies.lock(db, principal.org_id)
    policy = _policy(db, principal, policy_id)
    for key, value in _values(payload, partial=True).items():
        setattr(policy, key, PolicyEffect(value) if key == "effect" else value)
    policies.snapshot(db, principal.org_id, principal.actor, f"changed '{policy.name}'")
    db.commit()
    return policy


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: str, principal: Principal = Depends(require("policies:manage")), db: Session = Depends(get_db)):
    policies.lock(db, principal.org_id)
    policy = _policy(db, principal, policy_id)
    db.delete(policy)
    policies.snapshot(db, principal.org_id, principal.actor, f"removed '{policy.name}'")
    db.commit()


@router.get("/policies/versions", response_model=list[PolicyVersionOut])
def policy_versions(principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db), limit: int = 50):
    rows = db.scalars(
        select(PolicyVersion).where(PolicyVersion.org_id == principal.org_id)
        .order_by(PolicyVersion.version.desc()).limit(max(1, min(limit, 200)))
    )
    return [PolicyVersionOut.model_validate(v).model_copy(update={"rules": len(v.snapshot)}) for v in rows]


@router.get("/policies/versions/{version}")
def policy_version(version: int, principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db)):
    row = db.scalar(
        select(PolicyVersion).where(PolicyVersion.org_id == principal.org_id, PolicyVersion.version == version)
    )
    if row is None:
        raise HTTPException(404, "version not found")
    return {"version": row.version, "changed_by": row.changed_by, "comment": row.comment, "policies": row.snapshot}


@router.post("/policies/versions/{version}/rollback")
def rollback_policies(version: int, principal: Principal = Depends(require("policies:manage")), db: Session = Depends(get_db)):
    created = policies.rollback(db, principal.org_id, version, principal.actor)
    if created is None:
        raise HTTPException(404, "version not found")
    db.commit()
    return {"version": created}


@router.get("/policies/conflicts")
def policy_conflicts(principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db)):
    return find_conflicts(load_rules(db, principal.org_id))


@router.post("/policies/simulate")
def simulate_policies(payload: SimulateIn, principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db)):
    """Replay recent real requests against a proposed change, without saving anything."""
    rules = {r.id: r for r in load_rules(db, principal.org_id)}
    if unknown := (set(payload.remove) | set(payload.update)) - set(rules):
        raise HTTPException(404, f"unknown policy id(s): {sorted(unknown)}")
    for policy_id, patch in payload.update.items():
        current = _policy(db, principal, policy_id)
        merged = {k: getattr(current, k) for k in policies.RULE_FIELDS} | _values(patch, partial=True)
        rules[policy_id] = Rule.from_dict(merged)
    for policy_id in payload.remove:
        rules.pop(policy_id, None)
    proposed = [*rules.values(), *(Rule.from_dict({"id": f"new-{i}", **_values(p)}) for i, p in enumerate(payload.add))]
    report = policies.simulate(db, principal.org_id, proposed, payload.replay_limit)
    return {**report, "conflicts": find_conflicts(proposed)}


@router.post("/policies/check")
def check_call(payload: CheckIn, principal: Principal = Depends(require("policies:read")), db: Session = Depends(get_db)):
    """Explain what would happen to one call, without making it."""
    agent = db.scalar(select(Agent).where(Agent.id == payload.agent_id, Agent.org_id == principal.org_id))
    if agent is None:
        raise HTTPException(404, "agent not found")
    server, tool = find_tool(db, principal.org_id, payload.server_name, payload.tool_name)
    risk = assess_call(server, tool, payload.tool_name, payload.arguments)
    decision = evaluate(
        load_rules(db, principal.org_id),
        CallContext(
            agent_name=agent.name, role=agent.role, server_name=payload.server_name, tool_name=payload.tool_name,
            arguments=payload.arguments, environment=server.environment if server else "production",
            operation=risk.operation, risk_score=risk.score,
        ),
    )
    effect, reason = decision.effect, decision.reason
    if effect != "deny" and (problem := availability_problem(server, tool)):
        effect, reason = "deny", problem
    elif effect == "allow" and risk.needs_approval:
        effect, reason = "require_approval", f"{reason}; {risk.level} risk needs a human"
    return {
        "effect": effect, "reason": reason, "policy_id": decision.matched_policy_id,
        "argument_problem": argument_problem(tool.input_schema, payload.arguments) if tool and effect != "deny" else None,
        "risk": {"score": risk.score, "level": risk.level, "operation": risk.operation, "factors": risk.factors},
    }
