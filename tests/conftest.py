"""Test setup: temporary SQLite and blob folders, fast fake scans, set before the app is imported."""

import os
import tempfile
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

_TMP = tempfile.mkdtemp(prefix="abrhil-tests-")
os.environ.update(
    {
        "ENVIRONMENT": "test",
        "DATABASE_URL": f"sqlite:///{_TMP}/test.db",
        "BLOB_ROOT": f"{_TMP}/blobs",
        "MOCK_SCAN_DELAY_SECONDS": "0.3",
        "SCAN_WAIT_SECONDS": "1.5",
    }
)


@pytest.fixture(scope="session")
def client() -> Iterator[TestClient]:
    from app.main import app

    with TestClient(app) as c:
        yield c
