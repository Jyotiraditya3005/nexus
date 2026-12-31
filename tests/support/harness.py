"""Runs a real NEXUS (uvicorn, real MCP subprocesses) for integration tests, and can restart it."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
import uuid
from pathlib import Path

import httpx
import uvicorn

FLAKY = Path(__file__).with_name("flaky_server.py")

BASE_ENV = {
    "NEXUS_DEMO_MODE": "true",
    "NEXUS_ALLOW_DYNAMIC_SERVERS": "true",
    "NEXUS_HEALTH_CHECK_INTERVAL_SECONDS": "0.5",
    "NEXUS_WORKER_INTERVAL_SECONDS": "0.3",
    "NEXUS_RECONNECT_BASE_SECONDS": "0.2",
    "NEXUS_TOOL_TIMEOUT_SECONDS": "2",
    "NEXUS_ADMIN_API_KEY": "service-key-" + "k" * 40,
    "NEXUS_LOG_LEVEL": "ERROR",
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def eventually(check, timeout: float = 10, interval: float = 0.1):
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError("condition was not met in time")
        time.sleep(interval)


def reset_process_state() -> None:
    from nexus.config import get_settings
    from nexus.db.session import dispose_engine

    dispose_engine()
    get_settings.cache_clear()


class Nexus:
    running = None  # connections and settings are per process, so only one at a time

    def __init__(self, data_dir: Path, **env: str) -> None:
        self.data_dir = data_dir
        self.env = {**BASE_ENV, "NEXUS_DATA_DIR": str(data_dir), **env}
        admin_dsn = os.environ.get("NEXUS_TEST_POSTGRES")
        if admin_dsn and "DATABASE_URL" not in env:
            self.env["DATABASE_URL"] = create_database(admin_dsn)
        if os.environ.get("NEXUS_TEST_REDIS") and "REDIS_URL" not in env:
            self.env["REDIS_URL"] = os.environ["NEXUS_TEST_REDIS"]
        self._saved: dict[str, str | None] = {}
        self.http: httpx.Client | None = None

    # ------------------------------------------------------ lifecycle --
    def start(self) -> Nexus:
        assert Nexus.running is None, "stop the other NEXUS first"
        self._saved = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)
        reset_process_state()
        from nexus.main import app
        from nexus.policy.limiter import get_limiter

        port = free_port()
        self.base = f"http://127.0.0.1:{port}"
        self._server = uvicorn.Server(uvicorn.Config(app, port=port, log_level="error", timeout_graceful_shutdown=1))
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        eventually(lambda: self._server.started or not self._thread.is_alive(), 40)
        assert self._server.started, "NEXUS failed to start"
        get_limiter().clear()
        self.http = httpx.Client(base_url=self.base, timeout=30)
        path = self.data_dir / "demo-credentials.json"
        if path.exists():
            demo = json.loads(path.read_text())
            self.agent_keys = demo["agents"]
            self.passwords = {u["email"].split("@")[0]: (u["email"], u["password"]) for u in demo["users"]}
        self._tokens: dict[str, str] = {}
        Nexus.running = self
        return self

    def stop(self) -> None:
        self.http.close()
        Nexus.running = None
        self._server.should_exit = True
        self._thread.join(40)
        assert not self._thread.is_alive(), "NEXUS did not shut down"
        for key, value in self._saved.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        reset_process_state()

    def restart(self) -> Nexus:
        self.stop()
        return self.start()

    # -------------------------------------------------------- callers --
    def login(self, email: str, password: str) -> dict[str, str]:
        r = self.http.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    def as_user(self, who: str) -> dict[str, str]:
        if who not in self._tokens:
            self._tokens[who] = self.login(*self.passwords[who])
        return self._tokens[who]

    @property
    def admin(self) -> dict[str, str]:
        return self.as_user("admin")

    @property
    def service(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.env['NEXUS_ADMIN_API_KEY']}"}

    def as_agent(self, name: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.agent_keys[name]}"}

    def new_agent(self, role: str = "software_engineer", **extra) -> dict:
        r = self.http.post("/api/agents", headers=self.admin, json={"name": f"a-{uuid.uuid4().hex[:8]}", "role": role, **extra})
        assert r.status_code == 201, r.text
        body = r.json()
        return body | {"headers": {"Authorization": f"Bearer {body['api_key']}"}}

    # -------------------------------------------------------- actions --
    def call(self, headers, server: str, tool: str, arguments: dict | None = None, **extra) -> dict:
        body = {"server_name": server, "tool_name": tool, "arguments": arguments or {}}
        if "justification" in extra:
            body["justification"] = extra.pop("justification")
        r = self.http.post("/api/tools/execute", headers={**headers, **extra.pop("extra_headers", {})}, json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def allow(self, role: str, server: str, tool: str = "*", effect: str = "allow", **extra) -> dict:
        r = self.http.post(
            "/api/policies", headers=self.admin,
            json={"name": f"p-{uuid.uuid4().hex[:8]}", "role": role, "server_name": server, "tool_pattern": tool,
                  "effect": effect, **extra},
        )
        assert r.status_code == 201, r.text
        return r.json()

    def execution(self, execution_id: str) -> dict:
        return self.http.get(f"/api/executions/{execution_id}", headers=self.admin).json()

    def approval_for(self, execution_id: str) -> dict:
        found = self.http.get("/api/approvals", headers=self.admin).json()
        return next(a for a in found if a["execution_id"] == execution_id)

    def decide(self, who: str, approval_id: str, approve: bool = True, reason: str | None = "checked"):
        return self.http.post(
            f"/api/approvals/{approval_id}/decide", headers=self.as_user(who), json={"approve": approve, "reason": reason}
        )

    def server(self, name: str) -> dict:
        return next(s for s in self.http.get("/api/mcp/servers", headers=self.admin).json() if s["name"] == name)

    def tool(self, server: str, name: str) -> dict:
        tools = self.http.get(f"/api/mcp/servers/{self.server(server)['id']}/tools", headers=self.admin).json()
        return next(t for t in tools if t["name"] == name)


def create_database(admin_dsn: str) -> str:
    import psycopg

    name = f"nexus_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    base = admin_dsn.rsplit("/", 1)[0].replace("postgresql://", "postgresql+psycopg://")
    return f"{base}/{name}"


def write_catalog(path: Path, state: Path) -> str:
    """A server catalog with a misbehaving server, the way an operator would add a custom one."""
    import sys

    path.write_text(json.dumps({
        "flaky": {"command": sys.executable, "args": [str(FLAKY), str(state)], "description": "test server"},
        "flaky-auto": {"command": sys.executable, "args": [str(FLAKY), str(state)], "environment": "development"},
    }))
    return str(path)
