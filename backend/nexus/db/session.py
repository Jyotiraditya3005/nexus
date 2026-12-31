from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

from ..config import BACKEND_DIR, ConfigError, get_settings

_engine: Engine | None = None
_factory: sessionmaker | None = None


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

        @event.listens_for(engine, "connect")
        def _pragmas(conn, _record):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

        return engine
    return create_engine(url, pool_size=10, max_overflow=20, pool_pre_ping=True, pool_timeout=10)


def get_engine() -> Engine:
    global _engine, _factory
    if _engine is None:
        _engine = make_engine(get_settings().database_url)
        _factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def dispose_engine() -> None:
    global _engine, _factory
    if _engine is not None:
        _engine.dispose()
    _engine = _factory = None


def migrate(url: str | None = None) -> None:
    """Bring the database to the latest Alembic revision."""
    from alembic import command
    from alembic.config import Config

    url = url or get_settings().database_url
    if url.startswith("sqlite:///") and ":memory:" not in url:
        Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    engine = make_engine(url)
    try:
        tables = set(inspect(engine).get_table_names())
        if "executions" in tables and "alembic_version" not in tables:
            raise RuntimeError(
                "this database was created by an older NEXUS without migrations. "
                "Move it aside (or point DATABASE_URL at a new one) and start again."
            )
        cfg = Config()
        cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
    finally:
        engine.dispose()


# The application only ever adds to these.
APPEND_ONLY = ("audit_events", "policy_versions")


def grant_application_role(owner_url: str, role: str) -> None:
    """
    Give the application's own database role what it needs and no more: it can
    read and write rows, but not change the schema, and it cannot update or
    delete history. Run by the schema owner after migrating.
    """
    engine = make_engine(owner_url)
    try:
        with engine.begin() as conn:
            q = engine.dialect.identifier_preparer.quote
            schema = conn.scalar(text("SELECT current_schema()"))
            target, app = q(schema), q(role)
            conn.execute(text(f"GRANT USAGE ON SCHEMA {target} TO {app}"))
            conn.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {target} TO {app}"))
            for table in APPEND_ONLY:
                conn.execute(text(f"REVOKE UPDATE, DELETE, TRUNCATE ON {target}.{q(table)} FROM {app}"))
            conn.execute(text(f"REVOKE INSERT, UPDATE, DELETE ON {target}.alembic_version FROM {app}"))
    finally:
        engine.dispose()


def application_role() -> str | None:
    return make_url(get_settings().database_url).username


def check_migrated() -> None:
    """For a process that may not change the schema: refuse to run against the wrong one."""
    from alembic.config import Config
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    wanted = ScriptDirectory.from_config(cfg).get_current_head()
    with get_engine().connect() as conn:
        found = MigrationContext.configure(conn).get_current_revision()
    if found != wanted:
        raise ConfigError(f"the database is at revision {found}, but this version needs {wanted}; run `python -m nexus.cli migrate`")


def check_role() -> None:
    """In production the application must not connect as a database superuser, for whom no restriction holds."""
    if get_engine().dialect.name != "postgresql":
        return
    with get_engine().connect() as conn:
        powerful = conn.scalar(
            text("SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication FROM pg_roles WHERE rolname = current_user")
        )
    if powerful:
        raise ConfigError("refusing to start in production: DATABASE_URL uses a superuser or administrator role; use a restricted one")


def new_session() -> Session:
    get_engine()
    return _factory()


def get_db():
    db = new_session()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def db_session():
    """One short transaction: commit on success, roll back on error."""
    db = new_session()
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
