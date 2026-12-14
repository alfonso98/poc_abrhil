"""Migration job (APP_MODE=migrate): `python -m app.migrate`.

Runs the Alembic migrations with MIGRATION_DATABASE_URL (a role that may change the schema), then, if
APP_DB_ROLE is set, gives that role only what the API needs. The API itself never changes the schema.
"""

import re
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from .config import APP_DB_ROLE, APP_DB_ROLE_PASSWORD, DB_SCHEMA, MIGRATION_DATABASE_URL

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


def ensure_app_role(role: str, password: str, url: str = MIGRATION_DATABASE_URL) -> bool:
    """Create the API's login role if it is missing, or reset its password if it exists. Returns True when created.

    The statement is built by the database (`format` with %I and %L), so neither the name nor the password is ever
    pasted into SQL by this code. The role gets no privileges here: `apply_app_role_grants` does that.
    """
    if not _IDENTIFIER.match(role):
        raise ValueError(f"APP_DB_ROLE must be a plain identifier, got {role!r}")
    if len(password) < 16:
        raise ValueError("APP_DB_ROLE_PASSWORD must be at least 16 characters.")
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            exists = bool(conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar())
            verb = "ALTER" if exists else "CREATE"
            options = "LOGIN PASSWORD %L" if exists else "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L"
            statement = conn.execute(
                text("SELECT format(:template, CAST(:r AS text), CAST(:p AS text))"),
                {"template": f"{verb} ROLE %I {options}", "r": role, "p": password},
            ).scalar_one()
            conn.exec_driver_sql(statement.replace("%", "%%"))
        return not exists
    finally:
        engine.dispose()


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
    if APP_DB_ROLE and APP_DB_ROLE_PASSWORD:
        created = ensure_app_role(APP_DB_ROLE, APP_DB_ROLE_PASSWORD)
        print(f"role: {'created' if created else 'password reset'} for {APP_DB_ROLE}")
    if APP_DB_ROLE:
        apply_app_role_grants(APP_DB_ROLE)
        print(f"grants: applied for role {APP_DB_ROLE}")
    else:
        print("grants: skipped (APP_DB_ROLE not set)")


if __name__ == "__main__":
    main()
