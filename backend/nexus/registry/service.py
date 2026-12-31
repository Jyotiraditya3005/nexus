"""Keeps the database's view of servers and tools in step with the live connections."""
from __future__ import annotations

import asyncio
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..audit.logger import SYSTEM, record
from ..audit.redaction import safe_error
from ..db.models import MCPServer, MCPTool, Organization
from ..db.session import db_session
from ..risk.engine import assess
from ..util import canonical_json, sha256_hex, utcnow
from .catalog import is_trusted, spec_for
from .mcp_client import ServerConnection, manager
from .schema import UNUSABLE, schema_defect

logger = logging.getLogger("nexus.registry")


def score_tool(server: MCPServer, tool: MCPTool) -> None:
    risk = assess(
        tool_name=tool.name,
        annotations=tool.annotations,
        trusted=is_trusted(server),
        environment=server.environment,
        sensitive_resource=server.sensitive,
    )
    tool.operation, tool.risk_score, tool.risk_level = risk.operation, risk.score, risk.level


def sync_tools(db: Session, server: MCPServer, discovered: list[dict]) -> None:
    """
    Upsert discovered tools. What was reviewed is what may run, so these are
    quarantined until an administrator accepts them: a known tool whose
    definition changed, a tool that appears after the server was registered,
    and (with no way to accept it) a tool whose schema cannot check arguments.
    """
    known = {t.name: t for t in db.scalars(select(MCPTool).where(MCPTool.server_id == server.id))}
    first_time = not known
    seen = set()
    for item in discovered:
        name = item["name"][:128]
        if name in seen:
            continue
        seen.add(name)
        digest = sha256_hex(canonical_json([item["description"], item["input_schema"], item["annotations"]]))
        tool, event = known.get(name), None
        if tool is None:
            tool = MCPTool(server_id=server.id, name=name, definition_hash=digest, definition_version=1, quarantined=False)
            db.add(tool)
            if not first_time:
                tool.quarantined, tool.quarantine_reason, event = True, "it appeared after the server was registered", "tool.added"
        elif tool.definition_hash != digest:
            tool.definition_hash = digest
            tool.definition_version += 1
            tool.quarantined, tool.quarantine_reason, event = True, "its definition changed", "tool.definition_changed"
        if defect := schema_defect(item["input_schema"]):
            reason = f"{UNUSABLE}: {defect}"[:300]
            if tool.quarantine_reason != reason:
                event = "tool.schema_rejected"
            tool.quarantined, tool.quarantine_reason = True, reason
        if event:
            record(
                db, org_id=server.org_id, event_type=event, actor=SYSTEM, server_name=server.name, tool_name=name,
                detail={"version": tool.definition_version, "reason": tool.quarantine_reason},
            )
        tool.description = item["description"]
        tool.input_schema = item["input_schema"]
        tool.annotations = item["annotations"]
        tool.available = True
        score_tool(server, tool)
    for name, tool in known.items():
        if name not in seen:
            tool.available = False


def _record_state(key: str, healthy: bool, error: str | None, tools: list[dict]) -> None:
    with db_session() as db:
        server = db.get(MCPServer, key)
        if server is None or not server.enabled:
            return
        previous = server.status
        server.status = "healthy" if healthy else "unhealthy"
        server.last_error = error
        server.last_health_check = utcnow()
        if healthy:
            sync_tools(db, server, tools)
        if previous != server.status:
            record(
                db, org_id=server.org_id, event_type="server.health_changed", actor=SYSTEM, server_name=server.name,
                detail={"from": previous, "to": server.status, "error": error},
            )


async def on_change(key: str, connection: ServerConnection) -> None:
    await run_in_threadpool(
        _record_state, key, connection.healthy, None if connection.healthy else connection.error, list(connection.tools)
    )


def _load(server_id: str) -> tuple[MCPServer, str] | None:
    with db_session() as db:
        row = db.execute(select(MCPServer, Organization.slug).join(Organization).where(MCPServer.id == server_id)).first()
        return tuple(row) if row else None


_connecting: set[str] = set()


async def connect_server(server_id: str) -> bool:
    _connecting.add(server_id)
    try:
        return await _connect(server_id)
    finally:
        _connecting.discard(server_id)


async def _connect(server_id: str) -> bool:
    loaded = await run_in_threadpool(_load, server_id)
    if loaded is None or not loaded[0].enabled:
        return False
    server, org_slug = loaded
    try:
        spec = spec_for(server, org_slug)
    except ValueError as exc:
        await manager.disconnect(server_id)
        await run_in_threadpool(_record_state, server_id, False, safe_error(exc, 300), [])
        return False
    return (await manager.connect(server_id, spec, on_change)).healthy


def _enabled_ids() -> set[str]:
    with db_session() as db:
        return set(db.scalars(select(MCPServer.id).where(MCPServer.enabled.is_(True))))


async def reconcile() -> None:
    """
    Make this process's connections match the registry: after a restart, and
    whenever another replica has added, removed, enabled or disabled a server.
    """
    wanted = await run_in_threadpool(_enabled_ids)
    current = {c.key for c in manager.all()}
    await asyncio.gather(*(manager.disconnect(key) for key in current - wanted - _connecting))
    results = await asyncio.gather(*(connect_server(i) for i in wanted - current - _connecting), return_exceptions=True)
    for r in results:
        if isinstance(r, Exception):
            logger.error("could not restore an MCP server: %s", safe_error(r))


def _record_latency(key: str, latency_ms: float | None) -> None:
    with db_session() as db:
        server = db.get(MCPServer, key)
        if server is not None and server.enabled:
            server.last_health_check, server.latency_ms = utcnow(), latency_ms


async def health_check() -> None:
    """Probe live connections. A failed probe makes the supervisor reconnect and record the change."""
    await reconcile()
    for connection in manager.all():
        if connection.healthy and await connection.ping():
            await run_in_threadpool(_record_latency, connection.key, connection.latency_ms)
