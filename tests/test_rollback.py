"""The rollback switch (story 20): new uploads stop, everything already issued keeps its meaning."""

import uuid

import pytest
from fastapi.testclient import TestClient

from app import config
from app.db import SessionLocal
from app.domain.models import FileRecord, FileState

from .helpers import ANA, BASE, CARLA, EICAR, upload, wait_for_state


@pytest.fixture
def uploads_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "UPLOADS_ENABLED", False)


def test_the_switch_is_on_by_default_and_reads_common_false_words(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib

    for value, expected in (("", True), ("true", True), ("false", False), ("0", False), ("No", False), ("OFF", False)):
        monkeypatch.setenv("UPLOADS_ENABLED", value)
        if value == "":
            monkeypatch.delenv("UPLOADS_ENABLED")
        assert importlib.reload(config).UPLOADS_ENABLED is expected
    monkeypatch.delenv("UPLOADS_ENABLED", raising=False)
    importlib.reload(config)


def test_with_uploads_off_a_new_upload_is_refused_clearly_and_nothing_is_created(
    client: TestClient, uploads_off: None
) -> None:
    key = str(uuid.uuid4())
    r = upload(client, ANA, "blocked.txt", b"data", key=key)
    assert r.status_code == 503 and r.json()["error"]["code"] == "UPLOADS_DISABLED"
    with SessionLocal() as db:
        assert db.query(FileRecord).filter(FileRecord.idempotency_key == key).count() == 0


def test_issued_references_keep_working_while_uploads_are_off(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    ok = upload(client, ANA, "kept.txt", b"still readable").json()["file_id"]
    assert wait_for_state(client, ANA, ok, "CLEAN")["usable"]
    bad = upload(client, ANA, "kept-bad.txt", EICAR).json()["file_id"]
    assert wait_for_state(client, ANA, bad, "MALICIOUS")["state"] == "MALICIOUS"
    pending = upload(client, ANA, "late.txt", b"scan not finished yet").json()["file_id"]

    monkeypatch.setattr(config, "UPLOADS_ENABLED", False)

    got = client.get(f"{BASE}/{ok}/download", headers=ANA)
    assert got.status_code == 200 and got.content == b"still readable"
    assert client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [ok]}).json()["all_usable"] is True
    blocked = client.get(f"{BASE}/{bad}/download", headers=ANA)
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "FILE_NOT_USABLE"
    assert client.get(f"{BASE}/{ok}/download", headers=CARLA).status_code == 404  # tenants still isolated
    # a file still waiting for its scan is resolved as before: the switch does not freeze the pipeline
    assert wait_for_state(client, ANA, pending, "CLEAN")["usable"]


def test_a_file_in_review_stays_blocked_while_uploads_are_off(client: TestClient, uploads_off: None) -> None:
    fid = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(
            FileRecord(
                id=fid,
                tenant_id="acme",
                uploader_id="ana",
                idempotency_key=str(uuid.uuid4()),
                purpose="general",
                module="presupuestos",
                original_name="r.pdf",
                blob_path=f"acme/{fid}",
                state=FileState.SCAN_REVIEW_REQUIRED.value,
                size_bytes=1,
            )
        )
        db.commit()
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.status_code == 409 and r.json()["error"]["code"] == "FILE_NOT_USABLE"
    assert client.get(f"{BASE}/{fid}/status", headers=ANA).json()["usable"] is False


def test_the_contract_lists_the_new_error_for_upload() -> None:
    from app.main import app

    codes = str(app.openapi()["paths"]["/api/v1/files"]["post"]["responses"])
    assert "UPLOADS_DISABLED" in codes
