"""Story 03 test plan, against real PostgreSQL: migrations, constraints, concurrency and role grants."""

import os
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from app.config import DB_SCHEMA
from app.domain import service
from app.domain.models import AuditLog, Base, FileGrant, FileRecord, FileState, new_id
from app.migrate import apply_app_role_grants, downgrade, ensure_app_role, upgrade

TABLES = {"files", "audit_log", "file_grants"}


@pytest.fixture
def fresh_db(database: str) -> Iterator[str]:
    """A throwaway empty database on the same server, so migration tests never touch the shared schema."""
    name = f"files_mig_{uuid.uuid4().hex[:8]}_test"
    admin = create_engine(database, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield make_url(database).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _version(url: str) -> list[str]:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return [r[0] for r in conn.execute(text(f"SELECT version_num FROM {DB_SCHEMA}.alembic_version"))]
    finally:
        engine.dispose()


def test_upgrade_on_an_empty_database_creates_the_schema(fresh_db: str) -> None:
    upgrade(url=fresh_db)
    engine = create_engine(fresh_db)
    try:
        insp = inspect(engine)
        assert DB_SCHEMA in insp.get_schema_names()
        assert set(insp.get_table_names(schema=DB_SCHEMA)) >= TABLES
        assert "alembic_version" in insp.get_table_names(schema=DB_SCHEMA)  # version table lives in our schema
        assert insp.get_table_names(schema="public") == []  # nothing leaks into public
    finally:
        engine.dispose()


def test_running_the_migration_twice_changes_nothing(fresh_db: str) -> None:
    upgrade(url=fresh_db)
    first = _version(fresh_db)
    upgrade(url=fresh_db)
    assert _version(fresh_db) == first == ["0003"]


def test_two_migration_jobs_starting_together_both_succeed(fresh_db: str) -> None:
    """Two real job processes (as two Kubernetes Jobs would be) racing on an empty database."""
    env = {**os.environ, "MIGRATION_DATABASE_URL": fresh_db, "DATABASE_URL": fresh_db}
    jobs = [
        subprocess.Popen(
            [sys.executable, "-m", "app.migrate"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        for _ in range(2)
    ]
    outputs = [job.communicate(timeout=60)[0] for job in jobs]
    assert [job.returncode for job in jobs] == [0, 0], outputs
    assert _version(fresh_db) == ["0003"]


def test_downgrade_to_base_and_upgrade_again(fresh_db: str) -> None:
    upgrade(url=fresh_db)
    downgrade(url=fresh_db)
    engine = create_engine(fresh_db)
    try:
        assert TABLES.isdisjoint(inspect(engine).get_table_names(schema=DB_SCHEMA))
    finally:
        engine.dispose()
    upgrade(url=fresh_db)
    assert _version(fresh_db) == ["0003"]


def test_models_and_migrations_agree(fresh_db: str) -> None:
    """If someone edits a model without adding a migration, this fails (drift check)."""
    upgrade(url=fresh_db)
    engine = create_engine(fresh_db)
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(
                conn,
                opts={
                    "include_schemas": True,
                    "version_table_schema": DB_SCHEMA,
                    "include_name": lambda name, type_, parents: name == DB_SCHEMA if type_ == "schema" else True,
                },
            )
            assert compare_metadata(ctx, Base.metadata) == []
    finally:
        engine.dispose()


# --- constraints and concurrency, on the shared migrated schema -------------------------------------------------


def _new_file(tenant: str = "acme", uploader: str = "ana", key: str | None = None, **extra: Any) -> FileRecord:
    fid = new_id()
    return FileRecord(
        id=fid,
        tenant_id=tenant,
        uploader_id=uploader,
        idempotency_key=key or str(uuid.uuid4()),
        purpose="general",
        original_name="a.txt",
        blob_path=f"{tenant}/{fid}",
        state=FileState.UPLOADING.value,
        **extra,
    )


def test_concurrent_inserts_with_the_same_idempotency_key_create_one_row(database: str) -> None:
    from app.db import SessionLocal

    key = str(uuid.uuid4())
    workers = 8
    barrier = threading.Barrier(workers)
    outcomes: list[str] = []

    def insert() -> None:
        with SessionLocal() as db:
            db.add(_new_file(key=key, tenant="race"))
            barrier.wait()
            try:
                db.commit()
                outcomes.append("inserted")
            except IntegrityError:
                db.rollback()
                outcomes.append("duplicate")

    threads = [threading.Thread(target=insert) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert outcomes.count("inserted") == 1
    assert outcomes.count("duplicate") == workers - 1
    with SessionLocal() as db:
        rows = db.query(FileRecord).filter_by(tenant_id="race", idempotency_key=key).count()
    assert rows == 1


def test_concurrent_state_updates_only_one_wins(database: str) -> None:
    from app.db import SessionLocal

    with SessionLocal() as db:
        rec = _new_file(tenant="race2", state_reason=None)
        rec.state = FileState.PENDING_SCAN.value
        db.add(rec)
        db.commit()
        file_id = rec.id

    workers = 8
    barrier = threading.Barrier(workers)
    wins: list[bool] = []

    def move() -> None:
        with SessionLocal() as db:
            f = db.get(FileRecord, file_id)
            assert f is not None and f.revision == 1  # everyone read the same revision
            barrier.wait()
            wins.append(service._transition(db, f, FileState.CLEAN, "OK", "No threats found", None))

    threads = [threading.Thread(target=move) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert wins.count(True) == 1
    assert wins.count(False) == workers - 1
    with SessionLocal() as db:
        f = db.get(FileRecord, file_id)
        assert f is not None and f.state == "CLEAN" and f.revision == 2
        changes = db.query(AuditLog).filter_by(file_id=file_id, action="STATE_CHANGE").count()
    assert changes == 1  # only the winner wrote an audit row


def test_grants_allow_tenant_wide_and_file_grants_and_block_duplicates(database: str) -> None:
    from app.db import SessionLocal

    with SessionLocal() as db:
        f = _new_file(tenant="grants")
        db.add(f)
        db.commit()
        db.add(FileGrant(tenant_id="grants", file_id=None, grantee_user_id="beto", granted_by="admin"))  # tenant-wide
        db.add(FileGrant(tenant_id="grants", file_id=f.id, grantee_user_id="beto", granted_by="admin"))  # one file
        db.commit()

        db.add(FileGrant(tenant_id="grants", file_id=f.id, grantee_user_id="beto", granted_by="admin"))
        with pytest.raises(IntegrityError):  # same active grant twice
            db.commit()
        db.rollback()

        db.add(FileGrant(tenant_id="grants", file_id=None, grantee_user_id="beto", granted_by="admin"))
        with pytest.raises(IntegrityError):  # same active tenant-wide grant twice
            db.commit()
        db.rollback()


def test_a_revoked_grant_can_be_granted_again(database: str) -> None:
    from app.db import SessionLocal
    from app.domain.models import utcnow

    with SessionLocal() as db:
        first = FileGrant(tenant_id="grants2", file_id=None, grantee_user_id="beto", granted_by="admin")
        db.add(first)
        db.commit()
        first.revoked_at = utcnow()
        db.commit()
        db.add(FileGrant(tenant_id="grants2", file_id=None, grantee_user_id="beto", granted_by="admin"))
        db.commit()  # allowed: the old one is revoked
        assert db.query(FileGrant).filter_by(tenant_id="grants2").count() == 2


def test_a_grant_cannot_point_at_a_file_of_another_tenant(database: str) -> None:
    from app.db import SessionLocal

    with SessionLocal() as db:
        f = _new_file(tenant="owner-tenant")
        db.add(f)
        db.commit()
        db.add(FileGrant(tenant_id="other-tenant", file_id=f.id, grantee_user_id="beto", granted_by="admin"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


# --- the API database role --------------------------------------------------------------------------------------


@pytest.fixture
def app_role(fresh_db: str, database: str) -> Iterator[str]:
    role = f"abrhil_app_{uuid.uuid4().hex[:8]}"
    admin = create_engine(database, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
    try:
        yield role
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{make_url(fresh_db).database}" WITH (FORCE)'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        admin.dispose()


def _as_role(url: str, role: str) -> Session:
    engine = create_engine(url)
    session = sessionmaker(engine)()
    session.execute(text(f'SET ROLE "{role}"'))
    return session


def test_the_api_role_can_append_to_the_audit_log_but_not_change_it(fresh_db: str, app_role: str) -> None:
    upgrade(url=fresh_db)
    apply_app_role_grants(app_role, url=fresh_db)
    apply_app_role_grants(app_role, url=fresh_db)  # idempotent

    db = _as_role(fresh_db, app_role)
    try:
        db.execute(
            text(
                f"INSERT INTO {DB_SCHEMA}.audit_log (tenant_id, actor_id, action, result, created_at) "
                "VALUES ('acme', 'ana', 'UPLOAD', 'ok', now())"
            )
        )
        db.commit()
        assert db.execute(text(f"SELECT count(*) FROM {DB_SCHEMA}.audit_log")).scalar() == 1
        for statement in (
            f"UPDATE {DB_SCHEMA}.audit_log SET result = 'changed'",
            f"DELETE FROM {DB_SCHEMA}.audit_log",
            f"TRUNCATE {DB_SCHEMA}.audit_log",
        ):
            with pytest.raises((ProgrammingError, DBAPIError), match="permission denied"):
                db.execute(text(statement))
            db.rollback()
            db.execute(text(f'SET ROLE "{app_role}"'))
    finally:
        db.close()


def test_the_api_role_can_use_files_but_not_delete_them_or_touch_other_tables(fresh_db: str, app_role: str) -> None:
    upgrade(url=fresh_db)
    apply_app_role_grants(app_role, url=fresh_db)

    db = _as_role(fresh_db, app_role)
    try:
        db.execute(
            text(
                f"INSERT INTO {DB_SCHEMA}.files (id, tenant_id, uploader_id, idempotency_key, purpose, original_name, "
                "blob_path, state, deletion_state, revision, created_at, updated_at) VALUES "
                "('f1', 'acme', 'ana', 'k1', 'general', 'a.txt', 'acme/f1', 'UPLOADING', 'NONE', 1, now(), now())"
            )
        )
        db.execute(text(f"UPDATE {DB_SCHEMA}.files SET state = 'PENDING_SCAN' WHERE id = 'f1'"))
        db.commit()
        for statement in (
            f"DELETE FROM {DB_SCHEMA}.files",
            f"SELECT * FROM {DB_SCHEMA}.alembic_version",
            f"CREATE TABLE {DB_SCHEMA}.sneaky (id int)",
        ):
            with pytest.raises((ProgrammingError, DBAPIError), match="permission denied"):
                db.execute(text(statement))
            db.rollback()
            db.execute(text(f'SET ROLE "{app_role}"'))
    finally:
        db.close()


def test_granting_to_a_role_that_does_not_exist_fails_clearly(fresh_db: str) -> None:
    upgrade(url=fresh_db)
    with pytest.raises(RuntimeError, match="does not exist"):
        apply_app_role_grants("abrhil_missing_role", url=fresh_db)
    with pytest.raises(ValueError, match="plain identifier"):
        apply_app_role_grants('bad"; DROP SCHEMA x; --', url=fresh_db)


def test_the_migrate_job_can_create_the_api_role_and_later_reset_its_password(fresh_db: str) -> None:
    role = f"abrhil_mk_{uuid.uuid4().hex[:8]}"
    first, second = "first-Pa55'word\"with%odd;chars", "second-Pa55word-123456"  # quotes and % must survive intact
    admin = create_engine(fresh_db, isolation_level="AUTOCOMMIT")
    try:
        upgrade(url=fresh_db)
        assert ensure_app_role(role, first, url=fresh_db) is True
        apply_app_role_grants(role, url=fresh_db)
        with admin.connect() as conn:
            row = conn.execute(
                text("SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = :r"),
                {"r": role},
            ).one()
            assert tuple(row) == (True, False, False, False)
            assert conn.execute(
                text("SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = :r"), {"r": role}
            ).scalar()
        assert ensure_app_role(role, second, url=fresh_db) is False  # exists: the password is rotated, nothing else
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        admin.dispose()


def test_creating_the_api_role_refuses_a_bad_name_or_a_short_password(fresh_db: str) -> None:
    with pytest.raises(ValueError, match="plain identifier"):
        ensure_app_role('bad"; DROP SCHEMA x; --', "long-enough-password-1", url=fresh_db)
    with pytest.raises(ValueError, match="16 characters"):
        ensure_app_role("abrhil_ok", "short", url=fresh_db)
