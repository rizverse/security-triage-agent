"""Configure Alembic with the application's Postgres connection settings."""

from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.pool import NullPool

from app.config import Settings


def run_migrations() -> None:
    """Apply migrations using the direct URL when configured."""
    if context.is_offline_mode():
        context.configure(dialect_name="postgresql", literal_binds=True)
        with context.begin_transaction():
            context.run_migrations()
        return

    provided = context.config.attributes.get("connection")
    if isinstance(provided, Connection):
        context.configure(
            connection=provided,
            version_table_schema=context.config.attributes.get("schema"),
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    url = Settings().migration_url
    if url is None:
        raise RuntimeError("DATABASE_URL_DIRECT or DATABASE_URL is required for migrations")
    try:
        connection_url = make_url(url.get_secret_value()).set(drivername="postgresql+psycopg")
    except ArgumentError:
        raise RuntimeError("DATABASE_URL must be a PostgreSQL connection URL") from None
    engine = create_engine(connection_url, poolclass=NullPool, hide_parameters=True)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


run_migrations()
