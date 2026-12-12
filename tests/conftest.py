"""Test setup: a real PostgreSQL test database, migrated with Alembic, and fast fake scans.

Needs PostgreSQL. Locally: `docker compose up -d db` (creates `files_test`). In CI a service container runs it.
Point at another server with TEST_DATABASE_URL. The database name must end in `_test`: the tests drop the
`file_service` schema, so they refuse to touch anything else.
"""

import os
import tempfile
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "postgresql+psycopg://files:files@localhost:5432/files_test")
_TMP = tempfile.mkdtemp(prefix="abrhil-tests-")

if not (make_url(TEST_DATABASE_URL).database or "").endswith("_test"):
    pytest.exit("TEST_DATABASE_URL must point at a database whose name ends in '_test'.", returncode=2)

os.environ.update(
    {
        "ENVIRONMENT": "test",
        "IDENTITY_JWT_SECRET": "dev-tests-only-secret-0123456789abcdef",
        "DATABASE_URL": TEST_DATABASE_URL,
        "MIGRATION_DATABASE_URL": TEST_DATABASE_URL,
        "BLOB_ROOT": f"{_TMP}/blobs",
        "MOCK_SCAN_DELAY_SECONDS": "0.3",
        "SCAN_WAIT_SECONDS": "1.5",
    }
)
os.environ.pop("APP_DB_ROLE", None)


@pytest.fixture(scope="session")
def database() -> str:
    """Empty `file_service` schema, then every migration applied. Shared by the API and database tests."""
    from app.config import DB_SCHEMA
    from app.migrate import upgrade

    engine = create_engine(TEST_DATABASE_URL)
    try:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{DB_SCHEMA}" CASCADE'))
    except Exception as exc:
        pytest.exit(
            f"PostgreSQL is not reachable at the test URL ({type(exc).__name__}). "
            "Start it with: docker compose up -d db",
            returncode=2,
        )
    finally:
        engine.dispose()
    upgrade()
    return TEST_DATABASE_URL


@pytest.fixture(scope="session")
def client(database: str) -> Iterator[TestClient]:
    from app.main import app

    with TestClient(app) as c:
        yield c
