"""Secure download (story 12)."""

import uuid
from typing import Any
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.api.routes import content_disposition
from app.db import SessionLocal
from app.domain.models import AuditLog, FileRecord, FileState
from app.domain.ports import StorageError

from .helpers import ANA, BASE, DANI, status, upload, wait_for_state


def clean(client: TestClient, name: str = "ok.txt", data: bytes = b"fine", content_type: str | None = None) -> str:
    files = {"file": (name, data, content_type)} if content_type else {"file": (name, data)}
    r = client.post(
        BASE,
        headers={**ANA, "Idempotency-Key": str(uuid.uuid4())},
        files=files,
        data={"purpose": "general", "module": "presupuestos"},
    )
    fid = str(r.json()["file_id"])
    assert wait_for_state(client, ANA, fid, "CLEAN")["usable"]
    return fid


def ports(client: TestClient) -> Any:
    return client.app.state.ports  # type: ignore[attr-defined]


def set_state(file_id: str, state: FileState) -> None:
    with SessionLocal() as db:
        db.execute(update(FileRecord).where(FileRecord.id == file_id).values(state=state.value))
        db.commit()


# ------------------------------------------------------------------------------------------------ what is refused
@pytest.mark.parametrize(
    "state",
    [
        FileState.UPLOADING,
        FileState.PENDING_SCAN,
        FileState.SCAN_REVIEW_REQUIRED,
        FileState.MALICIOUS,
        FileState.REJECTED,
        FileState.UPLOAD_FAILED,
    ],
)
def test_every_state_but_clean_is_refused_even_for_an_admin(client: TestClient, state: FileState) -> None:
    if state in (FileState.PENDING_SCAN, FileState.SCAN_REVIEW_REQUIRED):
        fid = upload(client, ANA, "stuck.txt", b"fine").json()["file_id"]  # a file the scanner never answers for
    else:
        fid = clean(client)
    set_state(fid, state)
    for who in (ANA, DANI):
        r = client.get(f"{BASE}/{fid}/download", headers=who)
        assert r.status_code == 409 and r.json()["error"]["code"] == "FILE_NOT_USABLE", (state, r.text)
        assert b"fine" not in r.content


def test_a_file_that_is_not_yours_looks_like_it_does_not_exist(client: TestClient) -> None:
    fid = clean(client)
    from .helpers import CARLA

    assert client.get(f"{BASE}/{fid}/download", headers=CARLA).status_code == 404


# ------------------------------------------------------------------------------------------------ names and headers
@pytest.mark.parametrize(
    "name", ["presupuesto año 2026.pdf", "niño.txt", "報告書.txt", "ñandú ü.csv", "Привет мир.txt", "plain.txt"]
)
def test_names_with_accents_and_other_scripts_download_correctly(client: TestClient, name: str) -> None:
    fid = clean(client, name, name.encode())
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.status_code == 200 and r.content == name.encode()
    disp = r.headers["content-disposition"]
    assert disp.startswith("attachment;")
    encoded = disp.split("filename*=UTF-8''", 1)[1]
    assert unquote(encoded) == name  # the real name travels intact in the UTF-8 form
    ascii_part = disp.split('filename="', 1)[1].split('"', 1)[0]
    assert ascii_part.isascii() and ascii_part  # and old clients get a plain one
    disp.encode("ascii")  # the header itself is ASCII only, as HTTP requires


def test_the_download_headers_cannot_be_used_to_run_content_in_the_browser(client: TestClient) -> None:
    fid = clean(client, "page.txt", b"<script>alert(1)</script>", content_type="text/html")  # the client lies
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-length"] == str(len(b"<script>alert(1)</script>"))


@pytest.mark.parametrize("name", ['a"b.txt', "a;b.txt", "a\\b.txt", "x\r\nSet-Cookie: x=1.txt", "..\\..\\evil.txt"])
def test_hostile_names_cannot_break_the_header(name: str) -> None:
    header = content_disposition(name)
    assert "\r" not in header and "\n" not in header
    plain = header.split('filename="', 1)[1].split('"; filename*', 1)[0]
    assert '"' not in plain and "\\" not in plain and ";" not in plain


def test_a_download_is_audited_and_has_no_public_url(client: TestClient) -> None:
    fid = clean(client)
    assert client.get(f"{BASE}/{fid}/download", headers=DANI).status_code == 200
    with SessionLocal() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.file_id == fid, AuditLog.action == "DOWNLOAD")).all()
    assert [(r.actor_id, r.result) for r in rows] == [("dani", "ok")]
    body = client.get(f"{BASE}/{fid}/status", headers=ANA).text
    assert "http" not in body and "sas" not in body.lower()  # nothing in the contract hands out a link to the bytes


# ------------------------------------------------------------------------------------------------ changed content
def test_changed_content_is_refused_and_the_file_stops_being_usable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bytes change between the status check and the read: the conditional read refuses them."""
    fid = clean(client)
    monkeypatch.setattr(ports(client).storage, "open_if_etag", lambda path, etag: None)
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONTENT_CHANGED"
    with SessionLocal() as db:  # blocked right away, in the same request
        row = db.get(FileRecord, fid)
        assert row is not None and (row.state, row.state_reason) == ("SCAN_REVIEW_REQUIRED", "CONTENT_MISMATCH")
    with SessionLocal() as db:
        incidents = db.scalars(select(AuditLog).where(AuditLog.file_id == fid, AuditLog.action == "INCIDENT")).all()
    assert [i.detail for i in incidents] == ["ETAG_MISMATCH_ON_DOWNLOAD"]


def test_content_changed_before_the_request_is_caught_by_the_status_check(client: TestClient) -> None:
    fid = clean(client)
    with SessionLocal() as db:
        db.execute(update(FileRecord).where(FileRecord.id == fid).values(etag="not-the-real-etag"))
        db.commit()
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.status_code == 409
    assert status(client, ANA, fid)["state"] == "SCAN_REVIEW_REQUIRED"


def test_a_storage_outage_is_not_a_content_change(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    fid = clean(client)

    def down(path: str, etag: str) -> None:
        raise StorageError("503")

    monkeypatch.setattr(ports(client).storage, "open_if_etag", down)
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert r.status_code == 503 and r.json()["error"]["code"] == "STORAGE_UNAVAILABLE"
    monkeypatch.undo()
    assert status(client, ANA, fid)["state"] == "CLEAN"  # untouched, and it works again right away
    assert client.get(f"{BASE}/{fid}/download", headers=ANA).status_code == 200
