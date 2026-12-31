"""
Demo SQL MCP server, backed by a seeded SQLite file. For demos and tests.
For a real database use the `postgresql` template (nexus.mcp_servers.postgres.live).

`query` cannot write, whatever SQL it is given: its connection is opened
read-only by SQLite itself, and an authorizer refuses everything except
reading. No keyword matching is involved.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from nexus.mcp_servers.common import reports

TIMEOUT_SECONDS = 5.0
MAX_ROWS = 1000

server = MCPServer(name="postgres", version="2.1.0")

_data = Path(os.environ.get("NEXUS_DATA_DIR") or Path(__file__).resolve().parents[3] / ".data")
_data.mkdir(parents=True, exist_ok=True)
DB_PATH = _data / "demo.db"

_READ_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
_WRITE_ACTIONS = _READ_ACTIONS | {
    sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_TRANSACTION,
}


def _seed() -> None:
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS transactions "
            "(id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL, status TEXT, created_at TEXT)"
        )
        conn.executemany(
            "INSERT OR IGNORE INTO transactions VALUES (?, ?, ?, ?, ?)",
            [
                (1, 101, 42.50, "completed", "2026-08-01T10:00:00"),
                (2, 102, 199.99, "completed", "2026-08-01T11:15:00"),
                (3, 101, 15.00, "failed", "2026-08-02T09:30:00"),
                (4, 103, 500.00, "flagged", "2026-08-02T14:20:00"),
                (5, 102, 75.25, "completed", "2026-08-03T08:05:00"),
            ],
        )


def _connect(actions: set[int], *, read_only: bool) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{DB_PATH.as_uri()}?mode={'ro' if read_only else 'rw'}", uri=True, timeout=TIMEOUT_SECONDS)
    conn.row_factory = sqlite3.Row
    if read_only:
        conn.execute("PRAGMA query_only = ON")
    deadline = time.monotonic() + TIMEOUT_SECONDS
    conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 10_000)

    def authorize(action, arg1, arg2, _db, _trigger):
        if action not in actions or (action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() == "load_extension"):
            return sqlite3.SQLITE_DENY
        if action != sqlite3.SQLITE_READ and str(arg1 or "").startswith("sqlite_"):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    conn.set_authorizer(authorize)
    return conn


@server.tool(annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False))
@reports(sqlite3.Error, sqlite3.Warning)
def query(sql: str, max_rows: int = 200) -> dict:
    """Run one read-only SQL query. Returns at most max_rows rows (1000 at most)."""
    cap = max(1, min(max_rows, MAX_ROWS))
    with closing(_connect(_READ_ACTIONS, read_only=True)) as conn:
        rows = [dict(r) for r in conn.execute(sql).fetchmany(cap + 1)]
    return {"row_count": min(len(rows), cap), "truncated": len(rows) > cap, "rows": rows[:cap]}


@server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False))
@reports(sqlite3.Error, sqlite3.Warning)
def execute(sql: str) -> dict:
    """Run one INSERT, UPDATE or DELETE statement. Schema changes are refused."""
    with closing(_connect(_WRITE_ACTIONS, read_only=False)) as conn, conn:
        return {"rows_affected": conn.execute(sql).rowcount}


@server.tool(annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False))
@reports(sqlite3.Error, sqlite3.Warning)
def list_tables() -> dict:
    """List the tables in the database."""
    with closing(_connect(_READ_ACTIONS, read_only=True)) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        return {"tables": [r[0] for r in rows]}


if __name__ == "__main__":
    _seed()
    server.run(transport="stdio")
