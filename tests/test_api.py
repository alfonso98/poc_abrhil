"""End-to-end API tests against the fake adapters (ported from the POC smoke test)."""

import uuid

from fastapi.testclient import TestClient

from .helpers import ANA, BASE, BETO, CARLA, DANI, EICAR, encrypted_zip, status, upload, wait_for_state


def test_upload_returns_202_pending_and_is_blocked_until_scanned(client: TestClient) -> None:
    r = upload(client, ANA, "budget.pdf", b"hello budget")
    assert r.status_code == 202
    assert r.json()["state"] == "PENDING_SCAN"
    fid = r.json()["file_id"]

    s = status(client, ANA, fid)
    assert s["state"] == "PENDING_SCAN" and not s["usable"]
    assert client.get(f"{BASE}/{fid}/download", headers=ANA).status_code == 409
    v = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [fid]}).json()
    assert v["all_usable"] is False

    assert wait_for_state(client, ANA, fid, "CLEAN")["usable"] is True


def test_same_idempotency_key_returns_same_file_and_other_upload_conflicts(client: TestClient) -> None:
    key = str(uuid.uuid4())
    first = upload(client, ANA, "budget.pdf", b"hello budget", key)
    again = upload(client, ANA, "budget.pdf", b"hello budget", key)
    assert again.status_code == 202
    assert again.json()["file_id"] == first.json()["file_id"]
    assert upload(client, ANA, "other.pdf", b"x", key).status_code == 409


def test_invalid_uploads_are_rejected_with_stable_codes(client: TestClient) -> None:
    assert upload(client, ANA, "secret.zip", encrypted_zip()).status_code == 422
    bad_ext = upload(client, ANA, "run.exe", b"x")
    assert bad_ext.status_code == 415
    assert bad_ext.json()["error"]["code"] == "EXTENSION_NOT_ALLOWED"
    big = upload(client, ANA, "big.png", b"0" * (5 * 1024 * 1024 + 1), purpose="onboarding_image", module="cursos")
    assert big.status_code == 413
    assert big.json()["error"]["code"] == "FILE_TOO_LARGE"
    no_key = client.post(BASE, headers=ANA, files={"file": ("a.txt", b"x")})
    assert no_key.status_code == 400
    assert no_key.json()["error"]["code"] == "IDEMPOTENCY_KEY_MISSING"


def test_access_control_between_users_and_companies(client: TestClient) -> None:
    fid = upload(client, ANA, "budget.pdf", b"hello budget").json()["file_id"]
    assert client.get(f"{BASE}/{fid}/status", headers=DANI).status_code == 200  # admin of the tenant
    assert client.get(f"{BASE}/{fid}/status", headers=BETO).status_code == 404  # approver: no grant yet (story 11)
    mismatch = client.get(f"{BASE}/{fid}/status", headers={**CARLA, "x-tenant-id": "acme"})
    assert mismatch.status_code == 403
    assert client.get(f"{BASE}/{fid}/status", headers=CARLA).status_code == 404  # other company
    bad = client.get(f"{BASE}/{fid}/status", headers={"Authorization": "Bearer nope", "x-tenant-id": "acme"})
    assert bad.status_code == 401
    missing = client.get(f"{BASE}/{fid}/status", headers={"x-tenant-id": "acme"})
    assert missing.status_code == 401


def test_scan_verdicts_download_and_verify(client: TestClient) -> None:
    clean_id = upload(client, ANA, "budget.pdf", b"hello budget").json()["file_id"]
    eicar_id = upload(client, ANA, "eicar.com", EICAR).json()["file_id"]

    assert wait_for_state(client, ANA, clean_id, "CLEAN")["usable"]
    e = wait_for_state(client, ANA, eicar_id, "MALICIOUS")
    assert e["state"] == "MALICIOUS" and not e["usable"]

    d = client.get(f"{BASE}/{clean_id}/download", headers=DANI)
    assert d.status_code == 200 and d.content == b"hello budget"

    v = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [clean_id, eicar_id]}).json()
    assert v["all_usable"] is False
    assert v["files"][0]["usable"] is True


def test_verify_limits_and_unknown_files(client: TestClient) -> None:
    assert client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": []}).status_code == 400
    too_many = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [str(i) for i in range(101)]})
    assert too_many.status_code == 400
    unknown = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": ["nope"]}).json()
    assert unknown["all_usable"] is False
    assert unknown["files"][0]["reason"] == "FILE_NOT_FOUND"


def test_no_verdict_past_the_wait_needs_review(client: TestClient) -> None:
    stuck_id = upload(client, ANA, "stuck.txt", b"never scanned").json()["file_id"]
    s = wait_for_state(client, ANA, stuck_id, "SCAN_REVIEW_REQUIRED", timeout=8)
    assert s["state"] == "SCAN_REVIEW_REQUIRED" and not s["usable"]


def test_audit_trail_is_for_admins_only(client: TestClient) -> None:
    fid = upload(client, ANA, "budget.pdf", b"hello budget").json()["file_id"]
    wait_for_state(client, ANA, fid, "CLEAN")
    assert client.get(f"{BASE}/{fid}/download", headers=ANA).status_code == 200
    actions = {row["action"] for row in client.get(f"{BASE}/{fid}/audit", headers=DANI).json()}
    assert {"UPLOAD", "STATE_CHANGE", "DOWNLOAD"} <= actions
    assert client.get(f"{BASE}/{fid}/audit", headers=ANA).status_code == 403
