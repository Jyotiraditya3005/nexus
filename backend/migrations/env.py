from alembic import context
from nexus.db.models import Base
from nexus.db.session import make_engine


def _run(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


given = context.config.attributes.get("connection")
if given is not None:
    _run(given)
else:
    from nexus.config import get_settings

    with make_engine(get_settings().database_url).begin() as conn:
        _run(conn)
