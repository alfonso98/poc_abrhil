"""Migration job (APP_MODE=migrate): `python -m app.migrate`.

Runs the Alembic migrations with MIGRATION_DATABASE_URL (a role that may change the schema), then, if
APP_DB_ROLE is set, gives that role only what the API needs. The API itself never changes the schema.
"""

import re
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from .config import APP_DB_ROLE, DB_SCHEMA, MIGRATION_DATABASE_URL

ROOT = Path(__file__).resolve().parent.parent
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def alembic_config(url: str | None = None) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    if url:  # tests point at a throwaway database; "%" must be doubled for Alembic's config parser
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def upgrade(revision: str = "head", url: str | None = None) -> None:
    command.upgrade(alembic_config(url), revision)


def downgrade(revision: str = "base", url: str | None = None) -> None:
    command.downgrade(alembic_config(url), revision)


def apply_app_role_grants(role: str, url: str = MIGRATION_DATABASE_URL) -> None:
    """Idempotent. The role must already exist (Infra creates it); this only sets what it may do.

    - files and file_grants: read, insert, update. Rows are never deleted.
    - audit_log: read and insert only, so the log is append-only for the API.
    - alembic_version and anything else: no access.
    """
    if not _IDENTIFIER.match(role):
        raise ValueError(f"APP_DB_ROLE must be a plain identifier, got {role!r}")
    engine = create_engine(url)
    try:
        r = engine.dialect.identifier_preparer.quote(role)
        s = engine.dialect.identifier_preparer.quote(DB_SCHEMA)
        statements = [
            f"GRANT USAGE ON SCHEMA {s} TO {r}",
            f"REVOKE ALL ON ALL TABLES IN SCHEMA {s} FROM {r}",
            f"GRANT SELECT, INSERT, UPDATE ON {s}.files, {s}.file_grants TO {r}",
            f"GRANT SELECT, INSERT ON {s}.audit_log TO {r}",
            f"GRANT USAGE ON SEQUENCE {s}.audit_log_id_seq TO {r}",
        ]
        with engine.begin() as conn:
            exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar()
            if not exists:
                raise RuntimeError(f"Database role {role!r} does not exist. Ask Infra to create it first.")
            for statement in statements:
                conn.execute(text(statement))
    finally:
        engine.dispose()


def main() -> None:
    upgrade()
    print("migrations: up to date")
    if APP_DB_ROLE:
        apply_app_role_grants(APP_DB_ROLE)
        print(f"grants: applied for role {APP_DB_ROLE}")
    else:
        print("grants: skipped (APP_DB_ROLE not set)")


if __name__ == "__main__":
    main()
