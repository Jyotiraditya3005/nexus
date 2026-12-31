"""
PostgreSQL MCP server for a real database.

  MCP_POSTGRES_READ_DSN    connection string for a read-only role (required)
  MCP_POSTGRES_WRITE_DSN   connection string for a separate role; without it,
                           the `execute` tool does not exist
  MCP_POSTGRES_SCHEMAS     schemas shown by list_tables (default: public)

The security boundary is the database role: see deploy/postgres/roles.sql.
On top of it every query runs in a READ ONLY transaction, one statement at a
time, with a timeout and a row limit. The server refuses to start with a
superuser or otherwise over-privileged role, because for those roles neither
grants nor READ ONLY mean much (they can read server files, for example).
"""
from __future__ import annotations

import os
from contextlib import contextmanager

import psycopg
from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations
from psycopg.rows import dict_row

from nexus.mcp_servers.common import reports

STATEMENT_TIMEOUT_MS = 10_000
MAX_ROWS = 1000

READ_DSN = os.environ.get("MCP_POSTGRES_READ_DSN")
WRITE_DSN = os.environ.get("MCP_POSTGRES_WRITE_DSN")
SCHEMAS = [s.strip() for s in os.environ.get("MCP_POSTGRES_SCHEMAS", "public").split(",") if s.strip()]

server = MCPServer(name="postgresql", version="2.1.0")


@contextmanager
def _connect(dsn: str, *, read_only: bool):
    options = f"-c statement_timeout={STATEMENT_TIMEOUT_MS} -c lock_timeout=3000 -c idle_in_transaction_session_timeout=15000"
    with psycopg.connect(dsn, connect_timeout=5, options=options, row_factory=dict_row) as conn:
        conn.read_only = read_only
        yield conn


def check_role(dsn: str, *, read_only: bool) -> None:
    with _connect(dsn, read_only=True) as conn:
        role = conn.execute(
            "SELECT current_user AS name, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, "
            "pg_has_role(current_user, 'pg_read_server_files', 'USAGE') AS files_read, "
            "pg_has_role(current_user, 'pg_write_server_files', 'USAGE') AS files_write, "
            "pg_has_role(current_user, 'pg_execute_server_program', 'USAGE') AS programs "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        excess = [k for k, v in role.items() if k != "name" and v]
        if excess:
            raise SystemExit(f"refusing to start: role '{role['name']}' is over-privileged ({', '.join(excess)})")
        if read_only:
            writable = conn.execute(
                "SELECT count(*) AS n FROM information_schema.table_privileges "
                "WHERE grantee IN (current_user, 'PUBLIC') AND privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE') "
                "AND table_schema NOT IN ('pg_catalog', 'information_schema')"
            ).fetchone()["n"]
            if writable:
                raise SystemExit("refusing to start: the role in MCP_POSTGRES_READ_DSN can write to tables")


def _plain(value):
    return value if isinstance(value, (str, int, float, bool, type(None), list, dict)) else str(value)


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
@reports(psycopg.Error, ValueError)
def query(sql: str, max_rows: int = 200) -> dict:
    """Run one read-only SQL query. Returns at most max_rows rows (1000 at most)."""
    cap = max(1, min(max_rows, MAX_ROWS))
    with _connect(READ_DSN, read_only=True) as conn:
        # prepare=True uses the extended protocol, where the server itself rejects
        # more than one statement, so a COMMIT cannot be smuggled in front of a write.
        with conn.cursor() as cur:
            cur.execute(sql, prepare=True)
            if cur.description is None:
                raise ValueError("the statement returned no rows")
            rows = [{k: _plain(v) for k, v in r.items()} for r in cur.fetchmany(cap + 1)]
        conn.rollback()
    return {"row_count": min(len(rows), cap), "truncated": len(rows) > cap, "rows": rows[:cap]}


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
@reports(psycopg.Error, ValueError)
def list_tables() -> dict:
    """List the tables and views this connection can read, with their columns."""
    with _connect(READ_DSN, read_only=True) as conn:
        rows = conn.execute(
            "SELECT c.table_schema, c.table_name, array_agg(c.column_name::text ORDER BY c.ordinal_position) AS columns "
            "FROM information_schema.columns c WHERE c.table_schema = ANY(%s) "
            "AND has_table_privilege(format('%%I.%%I', c.table_schema, c.table_name), 'SELECT') "
            "GROUP BY 1, 2 ORDER BY 1, 2",
            (SCHEMAS,),
        ).fetchall()
    return {"tables": [{"name": f"{r['table_schema']}.{r['table_name']}", "columns": r["columns"]} for r in rows]}


@reports(psycopg.Error, ValueError)
def execute(sql: str) -> dict:
    """Run one data-changing SQL statement in its own transaction."""
    with _connect(WRITE_DSN, read_only=False) as conn:
        cur = conn.execute(sql, prepare=True)
        return {"rows_affected": cur.rowcount}


if WRITE_DSN:
    server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))(execute)


if __name__ == "__main__":
    if not READ_DSN:
        raise SystemExit("MCP_POSTGRES_READ_DSN is not set")
    check_role(READ_DSN, read_only=True)
    if WRITE_DSN:
        check_role(WRITE_DSN, read_only=False)
    server.run(transport="stdio")
