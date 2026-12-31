"""Migrations, and behaviour that needs real PostgreSQL or Redis."""
import os
import sqlite3
import subprocess
import sys
import threading

import pytest

from support.harness import create_database, reset_process_state

POSTGRES, REDIS = os.environ.get("NEXUS_TEST_POSTGRES"), os.environ.get("NEXUS_TEST_REDIS")
needs_postgres = pytest.mark.skipif(not POSTGRES, reason="set NEXUS_TEST_POSTGRES")
needs_redis = pytest.mark.skipif(not REDIS, reason="set NEXUS_TEST_REDIS")


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path))
    reset_process_state()
    yield tmp_path
    reset_process_state()


def assert_matches_models(url):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from nexus.db.models import Base
    from nexus.db.session import make_engine, migrate

    migrate(url)
    migrate(url)  # running it again changes nothing
    engine = make_engine(url)
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata) == []
    engine.dispose()


def test_migrations_match_the_models(fresh):
    assert_matches_models(f"sqlite:///{fresh / 'm.db'}")


@needs_postgres
def test_migrations_match_the_models_on_postgres(fresh):
    assert_matches_models(create_database(POSTGRES))


def test_a_database_from_an_older_version_is_not_touched(fresh):
    from nexus.db.session import migrate

    path = fresh / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE executions (id TEXT)")
    with pytest.raises(RuntimeError, match="older NEXUS"):
        migrate(f"sqlite:///{path}")


def test_cli_first_run(fresh):
    def cli(*args, **kw):
        return subprocess.run([sys.executable, "-m", "nexus.cli", *args], cwd="backend", capture_output=True, text=True, **kw)

    assert cli("create-user", "--email", "Me@x.test", "--role", "super_admin", "--password-stdin", input="short\n").returncode == 1
    assert cli("create-user", "--email", "Me@x.test", "--role", "super_admin", "--password-stdin", input="long-enough-pass\n").returncode == 0
    assert '"valid": true' in cli("verify-audit").stdout
    assert "NEXUS_ENCRYPTION_KEY=" in cli("gen-keys").stdout


def test_an_unsafe_production_process_exits(fresh):
    env = {**os.environ, "NEXUS_ENV": "production", "NEXUS_DEMO_MODE": "true"}
    out = subprocess.run(
        [sys.executable, "-m", "uvicorn", "nexus.main:app", "--port", "0"], cwd="backend", env=env, capture_output=True, text=True,
        timeout=30,
    )
    assert out.returncode != 0 and "NEXUS_DEMO_MODE must be false" in out.stderr


def test_a_database_from_the_previous_release_is_upgraded_with_its_data(fresh):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import text

    from nexus.config import BACKEND_DIR
    from nexus.db.session import make_engine, migrate

    url = f"sqlite:///{fresh / 'previous.db'}"
    engine = make_engine(url)
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0001")
        now = "2026-01-01 00:00:00"
        conn.execute(text(f"INSERT INTO organizations VALUES ('o', 'default', 'D', '{now}')"))
        conn.execute(text(f"INSERT INTO users (id, org_id, email, name, role, active, created_at) VALUES ('u', 'o', 'e', '', 'approver', 1, '{now}')"))
        conn.execute(text(f"INSERT INTO agents VALUES ('a', 'o', 'n', 'r', '', 1, '{now}')"))
        conn.execute(text(
            "INSERT INTO executions (id, org_id, agent_id, source, request_hash, server_name, tool_name, status, risk_factors, started_at) "
            f"VALUES ('e', 'o', 'a', 'rest', 'h', 's', 't', 'awaiting_approval', '[]', '{now}')"))
        conn.execute(text(
            "INSERT INTO approvals (id, org_id, execution_id, status, risk_level, required_approvals, created_at, expires_at) "
            f"VALUES ('p', 'o', 'e', 'pending', 'high', 1, '{now}', '{now}')"))
        conn.execute(text(f"INSERT INTO approval_votes (id, approval_id, user_id, reviewer, approve, created_at) VALUES ('v', 'p', 'u', 'e', 1, '{now}')"))
    migrate(url)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT v.round, p.round FROM approval_votes v JOIN approvals p ON p.id = v.approval_id")).all() == [(1, 1)]
    engine.dispose()


@needs_postgres
def test_the_application_role_cannot_change_the_schema_or_history(fresh, monkeypatch):
    """The setup docker-compose uses: an owner migrates, and the application connects as somebody lesser."""
    import psycopg

    from nexus import cli
    from nexus.config import ConfigError
    from nexus.db.session import check_migrated, check_role
    from support.harness import Nexus

    owner = create_database(POSTGRES)
    plain, role = owner.replace("+psycopg", ""), "app_" + owner.rsplit("_", 1)[1]
    with psycopg.connect(plain, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'pw'")
    app = owner.replace(owner.split("//")[1].split("@")[0], f"{role}:pw")
    monkeypatch.setenv("DATABASE_URL", app)
    monkeypatch.setenv("NEXUS_MIGRATION_DATABASE_URL", owner)
    monkeypatch.setenv("NEXUS_AUTO_MIGRATE", "false")
    reset_process_state()
    with pytest.raises(ConfigError, match="run `python -m nexus.cli migrate`"):
        check_migrated()
    assert cli.main(["migrate"]) == 0 and cli.main(["migrate"]) == 0
    check_migrated()
    check_role()

    nexus = Nexus(fresh / "run", DATABASE_URL=app, NEXUS_AUTO_MIGRATE="false").start()
    try:  # everything the application does still works
        assert nexus.call(nexus.as_agent("analytics-agent"), "postgres", "list_tables")["status"] == "success"
        nexus.allow("x", "docs")
        assert nexus.http.post("/api/policies/versions/1/rollback", headers=nexus.admin).status_code == 200
        assert nexus.http.get("/api/audit/verify", headers=nexus.admin).json()["valid"]
        assert nexus.http.delete(f"/api/mcp/servers/{nexus.server('docs')['id']}", headers=nexus.admin).status_code == 204
    finally:
        nexus.stop()
    with psycopg.connect(app.replace("+psycopg", ""), autocommit=True) as conn:
        for statement in ("UPDATE audit_events SET actor_name = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events",
                          "DELETE FROM policy_versions", "DROP TABLE agents", "ALTER TABLE users ADD x int", "CREATE TABLE t (a int)",
                          "UPDATE alembic_version SET version_num = '0'"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
    monkeypatch.setenv("DATABASE_URL", owner)
    reset_process_state()
    with pytest.raises(ConfigError, match="superuser"):
        check_role()


# ---------------------------------------------------- real postgresql --
@pytest.fixture
def live(monkeypatch):
    """The postgresql MCP server, with the roles from deploy/postgres/roles.sql."""
    import psycopg

    url = create_database(POSTGRES).replace("+psycopg", "")
    name = url.rsplit("/", 1)[1]
    ro, rw = f"ro_{name}", f"rw_{name}"
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("CREATE TABLE items (id int PRIMARY KEY, price numeric)")
        conn.execute("INSERT INTO items SELECT i, i FROM generate_series(1, 3000) i")
        conn.execute("CREATE TABLE private (secret text)")
        for role, grants in ((ro, "SELECT"), (rw, "SELECT, INSERT, UPDATE, DELETE")):
            conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'pw'")
            conn.execute(f"GRANT {grants} ON items TO {role}")
    base = url.replace(url.split("//")[1].split("@")[0], "{}:pw")
    from nexus.mcp_servers.postgres import live as module

    monkeypatch.setattr(module, "READ_DSN", base.format(ro))
    monkeypatch.setattr(module, "WRITE_DSN", base.format(rw))
    module.admin_dsn = url
    yield module
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(f"DROP OWNED BY {ro}, {rw}")
        conn.execute(f"DROP ROLE {ro}")
        conn.execute(f"DROP ROLE {rw}")


@needs_postgres
def test_real_postgres_reads_with_limits(live):
    out = live.query("SELECT id, price FROM items ORDER BY id", max_rows=5000)
    assert out["row_count"] == 1000 and out["truncated"] and out["rows"][0] == {"id": 1, "price": "1"}
    assert live.list_tables() == {"tables": [{"name": "public.items", "columns": ["id", "price"]}]}
    assert live.execute("DELETE FROM items WHERE id > 2999") == {"rows_affected": 1}


@needs_postgres
@pytest.mark.parametrize("statement", [
    "DELETE FROM items", "WITH d AS (DELETE FROM items RETURNING *) SELECT * FROM d", "COMMIT; DELETE FROM items",
    "SET TRANSACTION READ WRITE", "CREATE TABLE t (a int)", "SELECT * FROM private", "SELECT pg_read_file('/etc/passwd')",
    "COPY items TO PROGRAM 'id'", "SELECT 1; SELECT 2",
])
def test_real_postgres_query_cannot_write_or_escape(live, statement):
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError):
        live.query(statement)
    assert live.query("SELECT count(*) AS n FROM items")["rows"] == [{"n": 3000}]


@needs_postgres
def test_real_postgres_refuses_powerful_roles(live):
    with pytest.raises(SystemExit, match="over-privileged"):
        live.check_role(live.admin_dsn, read_only=True)
    with pytest.raises(SystemExit, match="can write"):
        live.check_role(live.WRITE_DSN, read_only=True)
    live.check_role(live.READ_DSN, read_only=True)
    live.check_role(live.WRITE_DSN, read_only=False)


# --------------------------------------------------------------- redis --
@needs_redis
def test_redis_limits_are_shared_and_exact_under_concurrency():
    from nexus.policy.limiter import RedisLimiter

    replicas = [RedisLimiter(REDIS), RedisLimiter(REDIS)]
    replicas[0].clear()
    allowed = []

    def spam(limiter):
        for _ in range(25):
            if limiter.hit("shared", 10, 60):
                allowed.append(1)

    threads = [threading.Thread(target=spam, args=(r,)) for r in replicas * 2]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(allowed) == 10


def test_sign_in_says_so_when_the_limiter_is_down(fresh):
    from support.harness import Nexus

    nexus = Nexus(fresh / "run").start()
    try:
        from nexus.policy import limiter

        limiter.configure("redis://127.0.0.1:1/0")
        r = nexus.http.post("/api/auth/login", json={"email": "admin@demo.local", "password": "x"})
        assert r.status_code == 503 and "rate limiter" in r.text
        assert nexus.http.get("/api/health/ready").status_code == 503 and nexus.http.get("/api/health/live").status_code == 200
    finally:
        limiter.configure(None)
        nexus.stop()


def test_limiter_fails_closed_when_redis_is_down():
    from nexus.policy.limiter import RedisLimiter

    limiter = RedisLimiter("redis://127.0.0.1:1/0")
    assert not limiter.ping() and not limiter.hit("k", 100, 60)
