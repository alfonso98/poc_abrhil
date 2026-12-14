"""Batch verify (story 13)."""

import threading
import time
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import config
from app.db import SessionLocal
from app.domain.models import AuditLog, FileRecord, utcnow
from app.domain.ports import StorageError

from .helpers import ANA, BASE, CARLA, EICAR, upload, wait_for_state


def clean(client: TestClient, headers: dict[str, str] = ANA) -> str:
    fid = str(upload(client, headers, f"{uuid.uuid4().hex[:8]}.txt", b"fine").json()["file_id"])
    assert wait_for_state(client, headers, fid, "CLEAN")["usable"]
    return fid


def verify(client: TestClient, ids: list[str], headers: dict[str, str] = ANA) -> Any:
    return client.post(f"{BASE}/verify", headers=headers, json={"file_ids": ids})


def ports(client: TestClient) -> Any:
    return client.app.state.ports  # type: ignore[attr-defined]


# ------------------------------------------------------------------------------------------------ the answer
def test_all_clean_files_are_usable(client: TestClient) -> None:
    ids = [clean(client) for _ in range(3)]
    body = verify(client, ids).json()
    assert body["all_usable"] is True
    assert [f["file_id"] for f in body["files"]] == ids and all(
        f["usable"] and f["reason"] == "OK" for f in body["files"]
    )


def test_one_bad_file_makes_the_whole_answer_not_usable(client: TestClient) -> None:
    good = clean(client)
    pending = upload(client, ANA, "stuck.txt", b"x").json()["file_id"]
    bad = upload(client, ANA, "virus.txt", EICAR).json()["file_id"]
    wait_for_state(client, ANA, bad, "MALICIOUS")
    body = verify(client, [good, pending, bad, str(uuid.uuid4())]).json()
    assert body["all_usable"] is False
    by_id = {f["file_id"]: f for f in body["files"]}
    assert by_id[good]["usable"] is True
    assert by_id[pending]["usable"] is False and by_id[pending]["state"] in ("PENDING_SCAN", "SCAN_REVIEW_REQUIRED")
    assert by_id[bad]["state"] == "MALICIOUS" and not by_id[bad]["usable"]
    unknown = body["files"][3]
    assert unknown["state"] == "UNKNOWN" and unknown["reason"] == "FILE_NOT_FOUND"


def test_a_file_of_another_company_looks_like_an_unknown_one(client: TestClient) -> None:
    theirs = clean(client, CARLA)
    ghost = str(uuid.uuid4())
    items = verify(client, [theirs, ghost]).json()["files"]
    assert items[0] == {**items[1], "file_id": theirs}


def test_duplicates_are_answered_once_in_the_order_first_seen(client: TestClient) -> None:
    a, b = clean(client), clean(client)
    body = verify(client, [a, b, a, a, b]).json()
    assert [f["file_id"] for f in body["files"]] == [a, b]


def test_the_size_limits(client: TestClient) -> None:
    assert verify(client, []).json()["error"]["code"] == "VERIFY_EMPTY"
    one_too_many = [str(uuid.uuid4()) for _ in range(config.MAX_VERIFY_REFS + 1)]
    r = verify(client, one_too_many)
    assert r.status_code == 400 and r.json()["error"]["code"] == "VERIFY_TOO_MANY"
    exactly = verify(client, one_too_many[: config.MAX_VERIFY_REFS])
    assert exactly.status_code == 200 and len(exactly.json()["files"]) == config.MAX_VERIFY_REFS


def test_clean_files_are_checked_for_changed_content(client: TestClient) -> None:
    fid = clean(client)
    with SessionLocal() as db:
        db.execute(update(FileRecord).where(FileRecord.id == fid).values(etag="something-else"))
        db.commit()
    item = verify(client, [fid]).json()["files"][0]
    assert item["state"] == "SCAN_REVIEW_REQUIRED" and item["usable"] is False


# ------------------------------------------------------------------------------------------------ denials and failures
def test_denials_are_audited_and_odd_ids_do_not_break_anything(client: TestClient) -> None:
    theirs = clean(client, CARLA)
    started = utcnow()
    junk = "x" * 500  # longer than any id we hand out
    r = verify(client, [theirs, junk, "'; drop table files;--"])
    assert r.status_code == 200 and all(f["state"] == "UNKNOWN" for f in r.json()["files"])
    with SessionLocal() as db:
        denied = db.scalars(
            select(AuditLog).where(
                AuditLog.tenant_id == "acme",
                AuditLog.actor_id == "ana",
                AuditLog.action == "ACCESS",
                AuditLog.detail == "verify",
                AuditLog.correlation_id.is_not(None),
                AuditLog.created_at > started,
            )
        ).all()
    assert len(denied) == 3  # the other company's file, the 500-character id and the injection attempt
    assert theirs in {d.file_id for d in denied}
    assert not any(d.file_id == junk for d in denied)  # an id that cannot be ours is not copied into the log


def test_a_storage_outage_never_confirms_a_clean_file(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = clean(client), clean(client)

    def down(path: str) -> None:
        raise StorageError("503")

    monkeypatch.setattr(ports(client).storage, "get_properties", down)
    body = verify(client, [a, b]).json()
    assert body["all_usable"] is False
    for item in body["files"]:
        assert item["state"] == "CLEAN" and item["usable"] is False and item["reason"] == "STORAGE_UNAVAILABLE"
    monkeypatch.undo()
    assert verify(client, [a, b]).json()["all_usable"] is True  # recovers by itself, nothing was changed


def test_one_failing_file_does_not_fail_the_others(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    good, broken = clean(client), clean(client)
    with SessionLocal() as db:
        broken_path = db.get(FileRecord, broken).blob_path  # type: ignore[union-attr]
    real = ports(client).storage.get_properties

    def flaky(path: str) -> Any:
        if path == broken_path:
            raise RuntimeError("a bug, not an outage")
        return real(path)

    monkeypatch.setattr(ports(client).storage, "get_properties", flaky)
    r = verify(client, [good, broken])
    assert r.status_code == 200
    items = {f["file_id"]: f for f in r.json()["files"]}
    assert items[good]["usable"] is True
    assert items[broken]["usable"] is False and items[broken]["reason"] == "STORAGE_UNAVAILABLE"


# ------------------------------------------------------------------------------------------------ speed
def test_a_hundred_pending_files_are_checked_in_parallel_but_bounded(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = [str(upload(client, ANA, "stuck.txt", f"file {i}".encode()).json()["file_id"]) for i in range(100)]
    real = ports(client).storage.get_properties
    lock, running, peak = threading.Lock(), [0], [0]

    def slow(path: str) -> Any:  # stands in for the network round trip of a real storage account
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        try:
            return real(path)
        finally:
            with lock:
                running[0] -= 1

    monkeypatch.setattr(ports(client).storage, "get_properties", slow)
    started = time.perf_counter()
    r = verify(client, ids)
    elapsed = time.perf_counter() - started
    assert r.status_code == 200 and len(r.json()["files"]) == 100
    assert 2 <= peak[0] <= config.VERIFY_WORKERS
    assert elapsed < 100 * 0.05 / 2, f"took {elapsed:.1f}s, one after another would be about 5s"
