"""The reconcile job resolves pending scans without anyone asking (US-11)."""

import time

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.domain.models import FileRecord
from app.domain.service import reconcile

from .helpers import ANA, upload


def test_reconcile_resolves_pending_files(client: TestClient) -> None:
    fid = upload(client, ANA, "budget.pdf", b"reconcile me").json()["file_id"]
    time.sleep(0.5)  # fake scan delay is 0.3 s
    ports = client.app.state.ports  # type: ignore[attr-defined]
    with SessionLocal() as db:
        result = reconcile(db, ports)
        assert result["synced"] >= 1
        assert db.get(FileRecord, fid).state == "CLEAN"  # type: ignore[union-attr]
