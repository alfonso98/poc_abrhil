"""Safety scenarios against a live deployment (story 19)."""

import io
import os
import subprocess
import uuid
import zipfile

import py7zr
import pytest

from .conftest import EICAR, SCAN_WAIT, Api

pytestmark = pytest.mark.live


def test_a_clean_file_becomes_usable_and_downloads_byte_for_byte(api: Api, clean_file: dict) -> None:  # type: ignore[type-arg]
    assert clean_file["final"]["state"] == "CLEAN", clean_file["final"]
    assert clean_file["seconds"] <= SCAN_WAIT + 60
    r = api.download(api.ana, clean_file["id"])
    assert r.status_code == 200 and r.content == clean_file["data"]


def test_a_test_virus_is_blocked_and_cannot_be_downloaded(api: Api) -> None:
    fid = api.upload(api.ana, "eicar.txt", EICAR).json()["file_id"]
    final = api.wait_for(api.ana, fid, {"MALICIOUS", "CLEAN", "REJECTED"})
    assert final["state"] == "MALICIOUS" and final["usable"] is False
    r = api.download(api.ana, fid)
    assert r.status_code == 409 and r.json()["error"]["code"] == "FILE_NOT_USABLE"
    assert api.verify(api.ana, [fid]).json()["all_usable"] is False


def test_an_encrypted_zip_is_refused_before_anything_is_stored(api: Api) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "x")
    raw = bytearray(buf.getvalue())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        raw[raw.find(sig) + off] |= 1
    r = api.upload(api.ana, "locked.zip", bytes(raw))
    assert r.status_code >= 400 and r.json()["error"]["code"] == "ENCRYPTED_ARCHIVE"


@pytest.mark.skipif(bool(os.getenv("LIVE_MOCK")), reason="the mock scanner does not report unscannable files")
def test_an_encrypted_7z_is_accepted_then_ends_rejected_by_the_scanner_never_usable(
    api: Api, tmp_path: pytest.TempPathFactory
) -> None:
    """7z encryption cannot be judged at upload (decision log, story 09); Defender reports it unscannable."""
    path = tmp_path / "x.7z"  # type: ignore[operator]
    with py7zr.SevenZipFile(path, "w", password="secret", header_encryption=True) as z:
        z.writestr("hello", "a.txt")
    r = api.upload(api.ana, "locked.7z", path.read_bytes())
    assert r.status_code == 202, r.text
    final = api.wait_for(api.ana, r.json()["file_id"], {"REJECTED", "SCAN_REVIEW_REQUIRED", "MALICIOUS", "CLEAN"})
    assert final["state"] in ("REJECTED", "SCAN_REVIEW_REQUIRED") and final["usable"] is False
    assert api.download(api.ana, r.json()["file_id"]).status_code == 409


def test_a_nested_zip_is_accepted_and_ends_in_a_final_state_never_stuck(api: Api) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("a.txt", "inside")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("inner.zip", inner.getvalue())
    r = api.upload(api.ana, "nested.zip", outer.getvalue())
    assert r.status_code == 202, r.text
    final = api.wait_for(api.ana, r.json()["file_id"], {"CLEAN", "MALICIOUS", "REJECTED", "SCAN_REVIEW_REQUIRED"})
    assert final["state"] in {"CLEAN", "REJECTED", "SCAN_REVIEW_REQUIRED"}  # never usable by accident, never stuck
    assert final["usable"] is (final["state"] == "CLEAN")


def test_the_same_idempotency_key_returns_the_same_file_and_a_different_body_is_refused(api: Api) -> None:
    key = str(uuid.uuid4())
    a = api.upload(api.ana, "twice.txt", b"same bytes", key=key)
    b = api.upload(api.ana, "twice.txt", b"same bytes", key=key)
    assert a.status_code == 202 and b.status_code in (200, 202)
    assert a.json()["file_id"] == b.json()["file_id"]
    c = api.upload(api.ana, "twice.txt", b"other bytes", key=key)
    assert c.status_code == 409 and c.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"


def test_another_company_sees_nothing_not_even_that_the_file_exists(api: Api, clean_file: dict) -> None:  # type: ignore[type-arg]
    fid = clean_file["id"]
    assert api.status(api.other, fid).status_code == 404
    assert api.download(api.other, fid).status_code == 404
    unknown = api.status(api.other, str(uuid.uuid4()))
    assert unknown.status_code == 404 and unknown.json() == api.status(api.other, fid).json()
    item = api.verify(api.other, [fid]).json()["files"][0]
    assert item["state"] == "UNKNOWN" and item["usable"] is False


def test_an_admin_of_the_same_company_may_read_but_a_missing_token_may_not(api: Api, clean_file: dict) -> None:  # type: ignore[type-arg]
    assert api.status(api.admin, clean_file["id"]).status_code == 200
    assert api.http.get(f"/api/v1/files/{clean_file['id']}/status").status_code == 401


# ------------------------------------------------------------------------------------------------ with the az CLI
az = pytest.mark.skipif(not (os.getenv("LIVE_AZ") and os.getenv("LIVE_STORAGE_ACCOUNT")), reason="LIVE_AZ not set")


def _az(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["az", *args], capture_output=True, text=True, timeout=120)


@az
def test_a_forged_clean_tag_does_not_unblock_a_virus(api: Api) -> None:
    """Needs a login that may write tags (not the service identity). The tag alone must never make a file usable."""
    fid = api.upload(api.ana, "forged.txt", EICAR).json()["file_id"]
    assert api.wait_for(api.ana, fid, {"MALICIOUS"})["state"] == "MALICIOUS"
    account = os.environ["LIVE_STORAGE_ACCOUNT"]
    blob = f"live-acme/{fid}"
    done = _az(
        "storage",
        "blob",
        "tag",
        "set",
        "--account-name",
        account,
        "--container-name",
        "quarantine",
        "--name",
        blob,
        "--auth-mode",
        "login",
        "--tags",
        "Malware Scanning scan result=No threats found",
    )
    assert done.returncode == 0, done.stderr[-300:]
    after = api.status(api.ana, fid).json()
    assert after["state"] == "MALICIOUS" and after["usable"] is False
    assert api.download(api.ana, fid).status_code == 409


@az
def test_overwriting_a_clean_blob_is_noticed_and_the_file_stops_being_usable(api: Api, clean_file: dict) -> None:  # type: ignore[type-arg]
    account = os.environ["LIVE_STORAGE_ACCOUNT"]
    fid = clean_file["id"]
    f = api.status(api.admin, fid).json()
    assert f["state"] == "CLEAN"
    path = f"/tmp/overwrite-{uuid.uuid4()}.bin"
    with open(path, "wb") as fh:
        fh.write(b"someone replaced the bytes")
    done = _az(
        "storage",
        "blob",
        "upload",
        "--account-name",
        account,
        "--container-name",
        "quarantine",
        "--name",
        f"live-acme/{fid}",
        "--file",
        path,
        "--overwrite",
        "--auth-mode",
        "login",
    )
    os.unlink(path)
    assert done.returncode == 0, done.stderr[-300:]
    r = api.download(api.ana, fid)
    assert r.status_code in (409, 503) and r.content != b"someone replaced the bytes"
    assert api.status(api.ana, fid).json()["usable"] is False
