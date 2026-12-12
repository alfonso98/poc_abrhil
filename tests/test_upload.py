"""Upload with safe retries (story 08)."""

import contextlib
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app import config
from app.api.body_limit import upload_body_cap
from app.db import SessionLocal
from app.domain import service, uploads
from app.domain.models import DeletionState, FileRecord, FileState, new_id, utcnow
from app.domain.ports import StorageError
from app.main import app

from .helpers import ANA, BASE, headers_for, status, upload, wait_for_state

MB = 1024 * 1024


def _row(key: str, user: str = "ana", tenant: str = "acme") -> FileRecord | None:
    with SessionLocal() as db:
        row = db.scalar(
            select(FileRecord).where(
                FileRecord.tenant_id == tenant, FileRecord.uploader_id == user, FileRecord.idempotency_key == key
            )
        )
        if row:
            db.expunge(row)
        return row


def _ports(client: TestClient) -> Any:
    return client.app.state.ports  # type: ignore[attr-defined]


def _insert(key: str, state: FileState, age_seconds: float = 0, **extra: Any) -> FileRecord:
    fid = new_id()
    with SessionLocal() as db:
        rec = FileRecord(
            id=fid,
            tenant_id="acme",
            uploader_id="ana",
            idempotency_key=key,
            purpose="general",
            module="presupuestos",
            original_name="budget.pdf",
            blob_path=f"acme/{fid}",
            state=state.value,
            updated_at=utcnow() - timedelta(seconds=age_seconds),
            **extra,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        db.expunge(rec)
    return rec


# ------------------------------------------------------------------------------------------------ idempotent retries
def test_same_key_and_same_content_is_one_file_and_one_transfer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = str(uuid.uuid4())
    first = upload(client, ANA, "budget.pdf", b"same bytes", key)
    calls = []
    real = _ports(client).storage.write_stream

    def counting(*a: Any, **k: Any) -> Any:
        calls.append(1)
        return real(*a, **k)

    monkeypatch.setattr(_ports(client).storage, "write_stream", counting)
    again = upload(client, ANA, "budget.pdf", b"same bytes", key)
    assert again.status_code == 202
    assert again.json()["file_id"] == first.json()["file_id"]
    assert calls == []  # no second transfer


def test_same_key_with_different_content_is_a_conflict_not_a_silent_success(client: TestClient) -> None:
    """The POC bug: same key and same name but different bytes used to return 202 for the old file."""
    key = str(uuid.uuid4())
    first = upload(client, ANA, "budget.pdf", b"version one", key)
    same_size = upload(client, ANA, "budget.pdf", b"version two", key)  # same length, different bytes
    longer = upload(client, ANA, "budget.pdf", b"version one plus more", key)
    for r in (same_size, longer):
        assert r.status_code == 409 and r.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
    # and it also holds once the scan has finished
    wait_for_state(client, ANA, first.json()["file_id"], "CLEAN")
    assert upload(client, ANA, "budget.pdf", b"version two", key).status_code == 409
    assert upload(client, ANA, "budget.pdf", b"version one", key).status_code == 202


def test_same_key_with_another_name_purpose_or_module_is_a_conflict(client: TestClient) -> None:
    key = str(uuid.uuid4())
    assert upload(client, ANA, "budget.pdf", b"x", key).status_code == 202
    assert upload(client, ANA, "other.pdf", b"x", key).status_code == 409
    assert upload(client, ANA, "budget.pdf", b"x", key, module="cursos").status_code == 409
    key2 = str(uuid.uuid4())
    assert upload(client, ANA, "pic.png", b"x", key2, purpose="general", module="cursos").status_code == 202
    assert upload(client, ANA, "pic.png", b"x", key2, purpose="onboarding_image", module="cursos").status_code == 409


def test_the_same_key_for_another_user_or_company_is_a_different_file(client: TestClient) -> None:
    key = str(uuid.uuid4())
    a = upload(client, ANA, "budget.pdf", b"x", key).json()["file_id"]
    b = upload(client, headers_for("luis", "user", ("acme",)), "budget.pdf", b"x", key).json()["file_id"]
    c = upload(client, headers_for("ana", "user", ("globex",)), "budget.pdf", b"x", key).json()["file_id"]
    assert len({a, b, c}) == 3


def test_a_running_upload_blocks_a_second_attempt_until_it_is_old(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = str(uuid.uuid4())
    rec = _insert(key, FileState.UPLOADING)  # a request that is still transferring
    r = upload(client, ANA, "budget.pdf", b"x", key)
    assert r.status_code == 409 and r.json()["error"]["code"] == "UPLOAD_IN_PROGRESS"

    monkeypatch.setattr(config, "UPLOAD_TRANSFER_TIMEOUT_SECONDS", 0)  # now it counts as dead
    r2 = upload(client, ANA, "budget.pdf", b"x", key)
    assert r2.status_code == 202 and r2.json()["file_id"] == rec.id  # same row, restarted


def test_a_failed_upload_can_be_retried_on_the_same_row(client: TestClient) -> None:
    key = str(uuid.uuid4())
    rec = _insert(key, FileState.UPLOAD_FAILED, state_reason="STORAGE_ERROR", deletion_state=DeletionState.DONE.value)
    r = upload(client, ANA, "budget.pdf", b"second try", key)
    assert r.status_code == 202 and r.json()["file_id"] == rec.id
    row = _row(key)
    assert row is not None and row.state == "PENDING_SCAN" and row.deletion_state == "NONE" and row.state_reason is None
    assert wait_for_state(client, ANA, rec.id, "CLEAN")["usable"]


def test_two_identical_requests_at_the_same_time_make_one_file(client: TestClient) -> None:
    key = str(uuid.uuid4())
    data = b"x" * 200_000
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: upload(client, ANA, "budget.pdf", data, key), range(2)))
    codes = sorted(r.status_code for r in results)
    assert codes in ([202, 202], [202, 409]), codes
    ok = [r.json()["file_id"] for r in results if r.status_code == 202]
    assert len(set(ok)) == 1
    with SessionLocal() as db:
        assert len(db.scalars(select(FileRecord).where(FileRecord.idempotency_key == key)).all()) == 1


# ------------------------------------------------------------------------------------------------ failures and cleanup
def test_a_storage_error_marks_the_row_failed_and_the_retry_works(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = str(uuid.uuid4())
    store = _ports(client).storage
    real = store.write_stream

    def broken(*a: Any, **k: Any) -> Any:
        raise StorageError("down")

    monkeypatch.setattr(store, "write_stream", broken)
    r = upload(client, ANA, "budget.pdf", b"x", key)
    assert r.status_code == 500 and r.json()["error"]["code"] == "STORAGE_ERROR"
    row = _row(key)
    assert row is not None and row.state == "UPLOAD_FAILED" and row.state_reason == "STORAGE_ERROR"

    monkeypatch.setattr(store, "write_stream", real)
    again = upload(client, ANA, "budget.pdf", b"x", key)
    assert again.status_code == 202 and again.json()["file_id"] == row.id


def test_when_cleanup_fails_the_deletion_stays_pending_and_reconcile_finishes_it(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = str(uuid.uuid4())
    store = _ports(client).storage
    real_write, real_delete = store.write_stream, store.delete

    written = []

    def write_then_fail(path: str, *a: Any, **k: Any) -> Any:
        real_write(path, *a, **k)
        written.append(path)
        raise StorageError("died after writing")

    def delete_down(path: str) -> None:
        if written:  # the cleanup after the failed write is what breaks
            raise StorageError("delete is down")
        real_delete(path)

    monkeypatch.setattr(store, "write_stream", write_then_fail)
    monkeypatch.setattr(store, "delete", delete_down)
    assert upload(client, ANA, "budget.pdf", b"leftover", key).status_code == 500
    row = _row(key)
    assert row is not None and row.state == "UPLOAD_FAILED" and row.deletion_state == "PENDING"
    assert store.get_properties(row.blob_path) is not None  # the blob is still there

    monkeypatch.setattr(store, "delete", real_delete)
    with SessionLocal() as db:
        service.reconcile(db, _ports(client))
    assert store.get_properties(row.blob_path) is None
    done = _row(key)
    assert done is not None and done.deletion_state == "DONE"


def test_the_database_failing_after_the_blob_write_is_cleaned_up_later(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = str(uuid.uuid4())
    real_audit = service.audit

    def audit_fails_on_success(db: Any, ident: Any, tenant: str, file_id: str, action: str, *a: Any, **k: Any) -> None:
        if action == "UPLOAD" and not a:  # the success audit written in the same transaction as PENDING_SCAN
            raise OperationalError("INSERT", {}, Exception("database went away"))
        real_audit(db, ident, tenant, file_id, action, *a, **k)

    monkeypatch.setattr(service, "audit", audit_fails_on_success)
    with TestClient(app, raise_server_exceptions=False) as c:
        r = upload(c, ANA, "budget.pdf", b"written but not recorded", key)
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    monkeypatch.setattr(service, "audit", real_audit)

    row = _row(key)
    assert row is not None and row.state == "UPLOADING"  # the database never heard about the finished write
    store = _ports(client).storage
    assert store.get_properties(row.blob_path) is not None  # but the blob exists

    # While it is young the client is told to wait; reconcile (after the 1 h timeout) fails it and removes the blob.
    assert upload(client, ANA, "budget.pdf", b"written but not recorded", key).status_code == 409
    monkeypatch.setattr(config, "UPLOAD_TIMEOUT_SECONDS", 0)
    with SessionLocal() as db:
        service.reconcile(db, _ports(client))
    assert store.get_properties(row.blob_path) is None
    failed = _row(key)
    assert failed is not None and failed.state == "UPLOAD_FAILED" and failed.state_reason == "UPLOAD_TIMEOUT"
    # and the retry now goes through on the same row
    retry = upload(client, ANA, "budget.pdf", b"written but not recorded", key)
    assert retry.status_code == 202 and retry.json()["file_id"] == row.id


# ------------------------------------------------------------------------------------------------ limits
@pytest.mark.parametrize(
    ("purpose", "module", "limit"),
    [
        ("onboarding_image", "cursos", 5 * MB),
        ("general", "presupuestos", 50 * MB),
        ("onboarding_video", "cursos", 100 * MB),
    ],
)
def test_the_size_limit_is_exact(client: TestClient, purpose: str, module: str, limit: int) -> None:
    name = "clip.mp4" if purpose == "onboarding_video" else ("pic.png" if purpose == "onboarding_image" else "doc.pdf")
    exact = upload(client, ANA, name, b"\0" * limit, purpose=purpose, module=module)
    assert exact.status_code == 202, exact.text
    key = str(uuid.uuid4())
    over = upload(client, ANA, name, b"\0" * (limit + 1), key, purpose=purpose, module=module)
    assert over.status_code == 413 and over.json()["error"]["code"] == "FILE_TOO_LARGE"
    assert _row(key) is None  # refused before any row or blob existed


def test_the_limit_is_also_enforced_while_streaming_to_storage(client: TestClient) -> None:
    """If the size is not known from the multipart parse, the storage write itself stops at the limit."""
    key = str(uuid.uuid4())
    rec = _insert(key, FileState.UPLOADING)
    import io

    with SessionLocal() as db:
        db_rec = db.get(FileRecord, rec.id)
        assert db_rec is not None
        with pytest.raises(Exception, match="FILE_TOO_LARGE"):
            uploads.store(db, _ports(client), _ident(), db_rec, io.BytesIO(b"x" * (5 * MB + 1)), 5 * MB, "corr")
        db.refresh(db_rec)
        assert db_rec.state == "UPLOAD_FAILED" and db_rec.state_reason == "FILE_TOO_LARGE"


def _ident() -> Any:
    from app.domain.identity import Identity

    return Identity("ana", "acme", "user", frozenset({"acme"}))


def test_purposes_are_tied_to_modules(client: TestClient) -> None:
    ok = upload(client, ANA, "pic.png", b"x", purpose="onboarding_image", module="cursos")
    assert ok.status_code == 202
    bad = upload(client, ANA, "clip.mp4", b"x", purpose="onboarding_video", module="presupuestos")
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "PURPOSE_NOT_ALLOWED"


# ------------------------------------------------------------------------------------------------ the request body
def _scope(headers: list[tuple[bytes, bytes]]) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "path": BASE,
        "raw_path": BASE.encode(),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 1),
        "server": ("test", 80),
        "scheme": "http",
    }


def _call(client: TestClient, headers: list[tuple[bytes, bytes]], receive: Any) -> tuple[int, bytes]:
    """Drive the real app directly at ASGI level, so we control exactly what bytes arrive and when."""
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async def run() -> None:
        with contextlib.suppress(Exception):  # an aborted request has no response to read
            await app(_scope(headers), receive, send)  # type: ignore[arg-type]

    assert client.portal is not None
    client.portal.call(run)
    start = next((m for m in sent if m["type"] == "http.response.start"), None)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return (start["status"] if start else 0), body


def _auth() -> list[tuple[bytes, bytes]]:
    return [(k.lower().encode(), v.encode()) for k, v in ANA.items()] + [
        (b"idempotency-key", str(uuid.uuid4()).encode())
    ]


def test_a_declared_body_over_the_cap_is_refused_without_reading_it(client: TestClient) -> None:
    async def receive() -> dict[str, Any]:
        raise AssertionError("the body must not be read")

    headers = [
        *_auth(),
        (b"content-type", b"multipart/form-data; boundary=x"),
        (b"content-length", str(upload_body_cap() + 1).encode()),
    ]
    status_code, body = _call(client, headers, receive)
    assert status_code == 413 and b"FILE_TOO_LARGE" in body


def test_a_body_without_a_length_is_cut_off_when_it_passes_the_cap(client: TestClient) -> None:
    head = (
        b'--x\r\nContent-Disposition: form-data; name="module"\r\n\r\npresupuestos\r\n'
        b'--x\r\nContent-Disposition: form-data; name="file"; filename="budget.pdf"\r\n\r\n'
    )
    chunk = b"a" * MB
    read = 0

    async def receive() -> dict[str, Any]:
        nonlocal read
        read += 1
        return {"type": "http.request", "body": head + chunk if read == 1 else chunk, "more_body": True}

    headers = [*_auth(), (b"content-type", b"multipart/form-data; boundary=x")]  # no content-length at all
    status_code, body = _call(client, headers, receive)
    assert status_code == 413 and b"FILE_TOO_LARGE" in body
    assert read <= upload_body_cap() // MB + 2  # stopped right after the cap, did not drain an endless stream


def test_a_connection_cut_mid_upload_leaves_no_row_and_no_blob(client: TestClient) -> None:
    key = str(uuid.uuid4())
    boundary = "bbb"
    head = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="module"\r\n\r\npresupuestos\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="budget.pdf"\r\n'
        "Content-Type: application/pdf\r\n\r\n"
    ).encode()
    messages: Iterator[dict[str, Any]] = iter(
        [
            {"type": "http.request", "body": head + b"%PDF-1.4 only the first part", "more_body": True},
            {"type": "http.disconnect"},
        ]
    )

    async def receive() -> dict[str, Any]:
        return next(messages, {"type": "http.disconnect"})

    headers = [(k, v) for k, v in _auth() if k != b"idempotency-key"] + [
        (b"idempotency-key", key.encode()),
        (b"content-type", f"multipart/form-data; boundary={boundary}".encode()),
    ]
    _call(client, headers, receive)
    assert _row(key) is None
    root = config.BLOB_ROOT / "acme"
    assert not root.exists() or all(not p.name.startswith(key) for p in root.iterdir())


def test_status_of_a_new_upload_is_never_uploading_forever(client: TestClient) -> None:
    r = upload(client, ANA, "budget.pdf", b"hi")
    assert status(client, ANA, r.json()["file_id"])["state"] in ("PENDING_SCAN", "CLEAN")
