"""
The MCP-native entrance: a Streamable HTTP MCP server at /mcp.

Any MCP client can connect here with an agent API key as its bearer token and
use every tool its policies permit, across all upstream servers, as if they
came from one server. `tools/list` is filtered per agent and `tools/call` runs
the same pipeline as the REST endpoint.

Tools are named `<server>__<tool>`. The endpoint is stateless: each request is
authenticated on its own, so there is no session to hijack and any replica can
answer.
"""
from __future__ import annotations

import json

import mcp_types as types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from ..api.auth import Principal, bearer_token, resolve_principal
from ..audit.redaction import redact
from ..config import get_settings
from ..db.models import Execution, ExecutionStatus, MCPServer, MCPTool
from ..db.session import db_session
from ..observability import correlation_id, new_correlation_id
from ..policy.engine import load_rules, might_permit
from .core import GatewayError, ToolCall, submit_tool_call

SEPARATOR = "__"
STATUS_TOOL = f"nexus{SEPARATOR}get_execution"

INSTRUCTIONS = (
    "Tools here are governed by NEXUS. A call may be denied by policy, or held until a human approves it. "
    f"A held call returns status 'awaiting_approval' and an execution_id and has NOT run yet: check it with {STATUS_TOOL} "
    "instead of calling the tool again."
)


def _permitted_tools(principal: Principal) -> list[types.Tool]:
    with db_session() as db:
        rules = load_rules(db, principal.org_id)
        rows = db.execute(
            select(MCPServer, MCPTool)
            .join(MCPTool)
            .where(
                MCPServer.org_id == principal.org_id, MCPServer.enabled.is_(True),
                MCPTool.available.is_(True), MCPTool.quarantined.is_(False),
            )
            .order_by(MCPServer.name, MCPTool.name)
        ).all()
    tools = [
        types.Tool(
            name=f"{server.name}{SEPARATOR}{tool.name}",
            description=tool.description,
            input_schema=tool.input_schema or {"type": "object"},
            annotations=types.ToolAnnotations(
                read_only_hint=tool.operation == "read", destructive_hint=tool.operation == "destructive"
            ),
        )
        for server, tool in rows
        if principal.in_scope(server.name, tool.name)
        and might_permit(rules, role=principal.role, server_name=server.name, tool_name=tool.name)
    ]
    tools.append(
        types.Tool(
            name=STATUS_TOOL,
            description="Check a call that was held for human approval, and fetch its result once it has run.",
            input_schema={
                "type": "object", "properties": {"execution_id": {"type": "string"}}, "required": ["execution_id"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        )
    )
    return tools


def _as_result(ex: Execution) -> types.CallToolResult:
    if ex.status == ExecutionStatus.success:
        value = redact(ex.result)
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)],
            structured_content=value if isinstance(value, dict) else None,
        )
    payload = {"status": ex.status.value, "execution_id": ex.id}
    if ex.status == ExecutionStatus.awaiting_approval:
        payload["message"] = f"This call has not run. A human must approve it first. Check it with {STATUS_TOOL}."
    elif ex.status in (ExecutionStatus.approved, ExecutionStatus.running):
        payload["message"] = "The call is in progress."
    else:
        payload["message"] = ex.error or ex.status.value
    waiting = ex.status in (ExecutionStatus.awaiting_approval, ExecutionStatus.approved, ExecutionStatus.running)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload))], structured_content=payload, is_error=not waiting
    )


def _error(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=True)


async def _on_list_tools(ctx, params) -> types.ListToolsResult:
    return types.ListToolsResult(tools=await run_in_threadpool(_permitted_tools, ctx.request.state.principal))


def _own_execution(principal: Principal, execution_id: str) -> Execution | None:
    with db_session() as db:
        return db.scalar(select(Execution).where(Execution.id == execution_id, Execution.agent_id == principal.id))


async def _on_call_tool(ctx, params) -> types.CallToolResult:
    principal: Principal = ctx.request.state.principal
    arguments = dict(params.arguments or {})
    if params.name == STATUS_TOOL:
        ex = await run_in_threadpool(_own_execution, principal, str(arguments.get("execution_id", "")))
        return _as_result(ex) if ex else _error("execution not found")
    server_name, found, tool_name = params.name.partition(SEPARATOR)
    if not found:
        return _error(f"unknown tool: {params.name[:100]}")
    meta = dict(ctx.meta or {})
    key, why = meta.get("nexus/idempotencyKey"), meta.get("nexus/justification")
    try:
        ex, _ = await submit_tool_call(
            principal,
            ToolCall(
                server_name=server_name[:64], tool_name=tool_name[:128], arguments=arguments, source="mcp",
                idempotency_key=str(key)[:200] if key else None, justification=str(why)[:1000] if why else None,
            ),
        )
    except GatewayError as exc:
        return _error(str(exc))
    return _as_result(ex)


class MCPIngress:
    """ASGI endpoint: authenticates, then hands over to the SDK's Streamable HTTP transport."""

    def __init__(self) -> None:
        server = Server(
            "nexus", version="2.1.0", instructions=INSTRUCTIONS, on_list_tools=_on_list_tools, on_call_tool=_on_call_tool
        )
        # Host checks guard unauthenticated localhost servers against DNS rebinding.
        # Every request here needs a bearer key, and browser origins are checked below.
        self.manager = StreamableHTTPSessionManager(
            server, json_response=True, stateless=True, max_request_body_size=1024 * 1024,
            security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    async def __call__(self, scope, receive, send) -> None:
        request = Request(scope, receive)
        origin, allowed = request.headers.get("origin"), get_settings().allowed_origins
        if origin and origin not in allowed and "*" not in allowed:
            await JSONResponse({"error": "origin not allowed"}, 403)(scope, receive, send)
            return
        principal = await run_in_threadpool(self._authenticate, request.headers.get("authorization"))
        if principal is None:
            await JSONResponse({"error": "an agent API key is required"}, 401, {"WWW-Authenticate": "Bearer"})(
                scope, receive, send
            )
            return
        scope.setdefault("state", {})["principal"] = principal
        if correlation_id.get() is None:
            correlation_id.set(new_correlation_id(request.headers.get("x-request-id")))
        await self.manager.asgi_app(scope, receive, send)

    @staticmethod
    def _authenticate(authorization: str | None) -> Principal | None:
        with db_session() as db:
            principal = resolve_principal(db, bearer_token(authorization))
        return principal if principal and principal.kind == "agent" else None
