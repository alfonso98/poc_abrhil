"""Alembic environment. All objects live in the `file_service` schema, including the version table."""

from alembic import context
from sqlalchemy import create_engine, text

from app.config import DB_SCHEMA, MIGRATION_DATABASE_URL
from app.domain.models import Base

config = context.config
target_metadata = Base.metadata
ADVISORY_LOCK_KEY = 7203903  # arbitrary constant shared by every migration run


def include_name(name: str | None, type_: str, parent_names: dict[str, str | None]) -> bool:
    # Only look at our own schema, so autogenerate and the drift test ignore everything else
    if type_ == "schema":
        return name == DB_SCHEMA
    return True


def run_migrations_online() -> None:
    # A URL set on the Alembic config (used by tests) wins over the environment setting
    engine = create_engine(config.get_main_option("sqlalchemy.url") or MIGRATION_DATABASE_URL)
    with engine.connect() as connection:
        # One migration at a time, even if two jobs start together (also covers the CREATE SCHEMA race)
        connection.execute(text("SELECT pg_advisory_lock(:key)"), {"key": ADVISORY_LOCK_KEY})
        try:
            connection.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{DB_SCHEMA}"'))
            connection.commit()
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                version_table_schema=DB_SCHEMA,
                include_schemas=True,
                include_name=include_name,
            )
            with context.begin_transaction():
                context.run_migrations()
        finally:
            connection.rollback()
            connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": ADVISORY_LOCK_KEY})
            connection.commit()
    engine.dispose()


run_migrations_online()
