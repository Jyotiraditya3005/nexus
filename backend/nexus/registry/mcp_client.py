"""
Upstream MCP connections.

Each registered server gets one supervised connection, owned by one long-lived
task. anyio ties a transport's cancel scope to the task that opened it, so the
task that connects must also be the task that disconnects; giving every
connection its own task satisfies that, keeps a slow server from delaying the
others, and is where reconnection lives.

While a server is down, or after repeated timeouts, it has no session and calls
fail immediately instead of piling up (the circuit breaker). The supervisor
keeps retrying with exponential backoff.
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import httpx2
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from ..audit.redaction import safe_error
from ..config import get_settings
from ..observability import CONNECTIONS

logger = logging.getLogger("nexus.mcp_client")

TIMEOUTS_BEFORE_RECONNECT = 3
MAX_CONCURRENT_CALLS = 16
MAX_TOOLS = 500


class UpstreamError(RuntimeError):
    """The server could not be reached, or the call broke. The tool may or may not have run."""


class ToolError(RuntimeError):
    """The tool ran and reported an error."""


@dataclass(frozen=True)
class ConnectionSpec:
    name: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict, repr=False)
    cwd: str | None = None
    url: str | None = None
    token: str | None = field(default=None, repr=False)


StateCallback = Callable[[str, "ServerConnection"], Awaitable[None]]


def describe(exc: BaseException) -> str:
    """The useful message inside (possibly nested) exception groups."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    if isinstance(exc, TimeoutError):
        return "timed out"
    return safe_error(exc, 300)


class ServerConnection:
    def __init__(self, key: str, spec: ConnectionSpec, on_change: StateCallback | None = None) -> None:
        self.key = key
        self.spec = spec
        self.session: ClientSession | None = None
        self.tools: list[dict] = []
        self.error: str | None = None
        self.latency_ms: float | None = None
        self._on_change = on_change
        self._timeouts = 0
        self._broken = asyncio.Event()
        self._stopping = asyncio.Event()
        self._slots = asyncio.Semaphore(MAX_CONCURRENT_CALLS)
        self._first_attempt: asyncio.Future = asyncio.get_running_loop().create_future()
        self._refreshing: asyncio.Task | None = None
        self._refresh_lock = asyncio.Lock()
        self._task = asyncio.create_task(self._supervise(), name=f"nexus-mcp-{spec.name}")

    @property
    def healthy(self) -> bool:
        return self.session is not None

    async def wait_first_attempt(self) -> bool:
        return await asyncio.shield(self._first_attempt)

    async def stop(self) -> None:
        self._stopping.set()
        self._broken.set()
        await asyncio.gather(self._task, return_exceptions=True)

    # ------------------------------------------------------ supervisor --
    async def _supervise(self) -> None:
        s = get_settings()
        delay = s.reconnect_base_delay
        try:
            while not self._stopping.is_set():
                try:
                    async with AsyncExitStack() as stack:
                        async with asyncio.timeout(s.connect_timeout):
                            session, tools = await self._open(stack)
                        self._broken.clear()
                        self.session, self.tools, self.error, self._timeouts = session, tools, None, 0
                        if self._stopping.is_set():
                            break
                        CONNECTIONS.inc()
                        delay = s.reconnect_base_delay
                        logger.info("connected to MCP server %s (%d tools)", self.spec.name, len(tools))
                        await self._changed()
                        try:
                            await self._broken.wait()
                        finally:
                            self.session = None
                            CONNECTIONS.dec()
                except Exception as exc:  # noqa: BLE001 - any failure means "retry later"
                    self.error = describe(exc)
                if self._stopping.is_set():
                    break
                logger.warning("MCP server %s is unavailable: %s", self.spec.name, self.error)
                await self._changed()
                try:
                    async with asyncio.timeout(delay * random.uniform(0.8, 1.2)):  # noqa: S311 - jitter
                        await self._stopping.wait()
                except TimeoutError:
                    delay = min(delay * 2, s.reconnect_max_delay)
        finally:
            self.session = None
            if not self._first_attempt.done():
                self._first_attempt.set_result(False)

    async def _changed(self) -> bool:
        recorded = True
        if self._on_change:
            try:
                await self._on_change(self.key, self)
            except Exception:  # noqa: BLE001 - bookkeeping must not kill the connection
                recorded = False
                logger.exception("could not record the state of MCP server %s", self.spec.name)
        if not self._first_attempt.done():
            self._first_attempt.set_result(self.healthy)
        return recorded

    async def _on_message(self, message) -> None:
        """The server says its tools changed. Refresh in a task: waiting here would block the reply."""
        if getattr(message, "method", None) != "notifications/tools/list_changed":
            return
        if self._refreshing is None or self._refreshing.done():
            self._refreshing = asyncio.create_task(self.ping())

    async def _refresh_tools(self, session: ClientSession) -> None:
        """Compare what the live server offers now with what was reviewed, and record any difference."""
        async with self._refresh_lock:
            tools = await self._list_tools(session)
            if tools != self.tools and session is self.session:
                previous, self.tools = self.tools, tools
                if not await self._changed():
                    self.tools = previous  # so the next check tries again

    async def _open(self, stack: AsyncExitStack) -> tuple[ClientSession, list[dict]]:
        spec = self.spec
        if spec.url:
            headers = {"Authorization": f"Bearer {spec.token}"} if spec.token else {}
            client = await stack.enter_async_context(
                httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(get_settings().tool_timeout + 5))
            )
            streams = await stack.enter_async_context(streamable_http_client(spec.url, http_client=client))
        else:
            params = StdioServerParameters(command=spec.command, args=spec.args, env=spec.env, cwd=spec.cwd)
            streams = await stack.enter_async_context(stdio_client(params))
        session = await stack.enter_async_context(ClientSession(streams[0], streams[1], message_handler=self._on_message))
        await session.initialize()
        return session, await self._list_tools(session)

    @staticmethod
    async def _list_tools(session: ClientSession) -> list[dict]:
        tools, cursor = [], None
        while len(tools) < MAX_TOOLS:
            page = await session.list_tools(cursor=cursor) if cursor else await session.list_tools()
            for t in page.tools:
                dumped = t.model_dump(by_alias=True, exclude_none=True, mode="json")
                tools.append(
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "input_schema": dumped.get("inputSchema") or {},
                        "annotations": dumped.get("annotations") or {},
                    }
                )
            cursor = page.next_cursor
            if not cursor:
                break
        return tools[:MAX_TOOLS]

    # ------------------------------------------------------------ calls --
    def _fail(self, message: str) -> None:
        self.error = message
        self._broken.set()

    async def call_tool(self, tool: str, arguments: dict) -> Any:
        session = self.session
        if session is None:
            raise UpstreamError(f"MCP server '{self.spec.name}' is unavailable" + (f": {self.error}" if self.error else ""))
        try:
            async with asyncio.timeout(get_settings().tool_timeout):
                async with self._slots:
                    result = await session.call_tool(tool, arguments)
        except TimeoutError as exc:
            self._timeouts += 1
            if self._timeouts >= TIMEOUTS_BEFORE_RECONNECT:
                self._fail(f"{self._timeouts} calls in a row timed out")
            raise UpstreamError("the tool call timed out; it may still have taken effect") from exc
        except Exception as exc:  # noqa: BLE001
            if not await self.ping():
                self._fail(describe(exc))
            raise UpstreamError(describe(exc)) from exc
        self._timeouts = 0
        content = getattr(result, "content", None) or []
        if getattr(result, "is_error", False):
            raise ToolError(getattr(content[0], "text", None) or "the tool reported an error" if content else "the tool reported an error")
        if getattr(result, "structured_content", None) is not None:
            return result.structured_content
        blocks = [self._block(b) for b in content]
        return blocks[0] if len(blocks) == 1 else blocks or None

    @staticmethod
    def _block(block: Any) -> Any:
        text = getattr(block, "text", None)
        if text is None:
            return block.model_dump(by_alias=True, exclude_none=True, mode="json")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    async def ping(self) -> bool:
        """Health check. Also picks up tools that changed while connected."""
        session = self.session
        if session is None:
            return False
        start = time.perf_counter()
        try:
            async with asyncio.timeout(10):
                await self._refresh_tools(session)
        except Exception as exc:  # noqa: BLE001
            self._fail(f"health check failed: {describe(exc)}")
            return False
        self.latency_ms = (time.perf_counter() - start) * 1000
        return True


class MCPClientManager:
    """All upstream connections, keyed by server id. Can be closed and reused."""

    def __init__(self) -> None:
        self._connections: dict[str, ServerConnection] = {}

    async def connect(self, key: str, spec: ConnectionSpec, on_change: StateCallback | None = None) -> ServerConnection:
        """Start supervising a server and wait for its first connection attempt."""
        await self.disconnect(key)
        connection = ServerConnection(key, spec, on_change)
        self._connections[key] = connection
        await connection.wait_first_attempt()
        return connection

    async def disconnect(self, key: str) -> None:
        connection = self._connections.pop(key, None)
        if connection:
            await connection.stop()

    def get(self, key: str) -> ServerConnection | None:
        return self._connections.get(key)

    def all(self) -> list[ServerConnection]:
        return list(self._connections.values())

    async def call_tool(self, key: str, tool: str, arguments: dict) -> Any:
        connection = self._connections.get(key)
        if connection is None:
            raise UpstreamError("the MCP server is not connected")
        return await connection.call_tool(tool, arguments)

    async def refresh(self, key: str | None) -> None:
        connection = self._connections.get(key) if key else None
        if connection:
            await connection.ping()

    async def close(self) -> None:
        connections, self._connections = self.all(), {}
        await asyncio.gather(*(c.stop() for c in connections))


manager = MCPClientManager()
