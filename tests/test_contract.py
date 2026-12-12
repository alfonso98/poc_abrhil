"""API contract (story 04): one error shape, a frozen OpenAPI file, a generated error catalogue."""

import ast
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api.openapi import render_error_catalogue, render_openapi_json
from app.domain.errors import ERRORS, ApiError
from app.domain.models import FileState
from app.main import app

from .contract import assert_matches_contract
from .helpers import ANA, BASE, EICAR, encrypted_zip, upload, wait_for_state

ROOT = Path(__file__).parents[1]


def test_openapi_file_is_up_to_date() -> None:
    """The contract is frozen in docs/openapi.json. After an intended change run `python -m app.export_docs`."""
    assert (ROOT / "docs" / "openapi.json").read_text(encoding="utf-8") == render_openapi_json(app)


def test_error_catalogue_doc_is_up_to_date() -> None:
    assert (ROOT / "docs" / "error-catalogue.md").read_text(encoding="utf-8") == render_error_catalogue()


def test_every_code_used_in_the_source_is_in_the_catalogue() -> None:
    used: set[str] = set()
    for path in (ROOT / "app").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ("ApiError", "fail")
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                used.add(node.args[0].value)
    assert used, "the scan found no error codes: the test itself is broken"
    assert used <= set(ERRORS), f"codes not in the catalogue: {sorted(used - set(ERRORS))}"


def test_catalogue_entries_are_complete_and_in_spanish_style() -> None:
    for code, spec in ERRORS.items():
        assert code == code.upper() and " " not in code
        assert spec.message and spec.action
        assert 400 <= spec.status <= 599


def test_unknown_code_is_a_bug_not_a_response() -> None:
    with pytest.raises(KeyError):
        ApiError("NOT_IN_THE_CATALOGUE")


def test_states_in_the_contract_match_the_code() -> None:
    schema: dict[str, Any] = app.openapi()["components"]["schemas"]["FileState"]
    assert set(schema["enum"]) == {s.value for s in FileState}
    assert "REJECTED" in schema["enum"]


def test_success_responses_match_the_contract(client: TestClient) -> None:
    r = upload(client, ANA, "budget.pdf", b"hello budget")
    assert r.status_code == 202
    assert_matches_contract(r, "post", "/api/v1/files")
    fid = r.json()["file_id"]

    s = client.get(f"{BASE}/{fid}/status", headers=ANA)
    assert_matches_contract(s, "get", "/api/v1/files/{file_id}/status")
    wait_for_state(client, ANA, fid, "CLEAN")

    v = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [fid, "nope"]})
    assert v.status_code == 200
    assert_matches_contract(v, "post", "/api/v1/files/verify")
    assert [f["state"] for f in v.json()["files"]] == ["CLEAN", "UNKNOWN"]

    d = client.get(f"{BASE}/{fid}/download", headers=ANA)
    assert d.status_code == 200
    assert_matches_contract(d, "get", "/api/v1/files/{file_id}/download")


def _expect(r: Any, status: int, code: str, method: str, path: str) -> None:
    assert r.status_code == status, r.text
    assert set(r.json()) == {"error"} and set(r.json()["error"]) == {"code", "message"}
    assert r.json()["error"]["code"] == code
    assert_matches_contract(r, method, path)


def test_every_upload_error_has_the_one_shape_and_is_documented(client: TestClient) -> None:
    p = "/api/v1/files"
    key = {"Idempotency-Key": str(uuid.uuid4())}
    _expect(client.post(BASE, headers=ANA, files={"file": ("a.txt", b"x")}), 400, "IDEMPOTENCY_KEY_MISSING", "post", p)
    _expect(upload(client, ANA, "a.txt", b"x", module=None), 400, "MODULE_REQUIRED", "post", p)
    _expect(upload(client, ANA, "a.txt", b"x", module="finanzas"), 400, "MODULE_UNKNOWN", "post", p)
    _expect(upload(client, ANA, "a.txt", b"x", purpose="video"), 400, "PURPOSE_UNKNOWN", "post", p)
    _expect(upload(client, ANA, "run.exe", b"x"), 415, "EXTENSION_NOT_ALLOWED", "post", p)
    big = upload(client, ANA, "big.png", b"0" * (5 * 1024 * 1024 + 1), purpose="onboarding_image", module="cursos")
    _expect(big, 413, "FILE_TOO_LARGE", "post", p)
    _expect(upload(client, ANA, "secret.zip", encrypted_zip()), 422, "ENCRYPTED_ARCHIVE", "post", p)
    first = client.post(BASE, headers={**ANA, **key}, files={"file": ("a.txt", b"x")}, data={"module": "cursos"})
    assert first.status_code == 202
    other = client.post(BASE, headers={**ANA, **key}, files={"file": ("b.txt", b"x")}, data={"module": "cursos"})
    _expect(other, 409, "IDEMPOTENCY_KEY_REUSED", "post", p)
    # Framework validation (no file part at all) uses the same shape
    no_file = client.post(BASE, headers={**ANA, **key}, data={"module": "cursos"})
    _expect(no_file, 400, "VALIDATION_ERROR", "post", p)
    assert "file" in no_file.json()["error"]["message"]


def test_auth_and_lookup_errors_have_the_one_shape(client: TestClient) -> None:
    sp = "/api/v1/files/{file_id}/status"
    _expect(client.get(f"{BASE}/x/status"), 401, "AUTH_MISSING_TOKEN", "get", sp)
    bad = {"Authorization": "Bearer nope", "x-tenant-id": "acme"}
    _expect(client.get(f"{BASE}/x/status", headers=bad), 401, "AUTH_INVALID_TOKEN", "get", sp)
    _expect(
        client.get(f"{BASE}/x/status", headers={"Authorization": ANA["Authorization"]}),
        400,
        "TENANT_MISSING",
        "get",
        sp,
    )
    wrong_tenant = {**ANA, "x-tenant-id": "globex"}
    _expect(client.get(f"{BASE}/x/status", headers=wrong_tenant), 403, "TENANT_MISMATCH", "get", sp)
    _expect(client.get(f"{BASE}/{uuid.uuid4()}/status", headers=ANA), 404, "FILE_NOT_FOUND", "get", sp)
    _expect(
        client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": []}), 400, "VERIFY_EMPTY", "post", BASE + "/verify"
    )
    many = client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [str(i) for i in range(101)]})
    _expect(many, 400, "VERIFY_TOO_MANY", "post", BASE + "/verify")
    _expect(
        client.post(f"{BASE}/verify", headers=ANA, json={"nope": 1}), 400, "VALIDATION_ERROR", "post", BASE + "/verify"
    )


def test_download_of_a_file_that_is_not_usable_is_documented(client: TestClient) -> None:
    fid = upload(client, ANA, "eicar.txt", EICAR).json()["file_id"]
    r = client.get(f"{BASE}/{fid}/download", headers=ANA)
    _expect(r, 409, "FILE_NOT_USABLE", "get", "/api/v1/files/{file_id}/download")


def test_unknown_routes_and_methods_use_the_same_shape(client: TestClient) -> None:
    assert client.get("/api/v1/nothing").json()["error"]["code"] == "NOT_FOUND"
    r = client.put(f"{BASE}/verify", headers=ANA)
    assert r.status_code == 405 and r.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_unexpected_failures_do_not_leak_details(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.domain import service

    fid = upload(client, ANA, "budget.pdf", b"hello").json()["file_id"]

    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("secret detail: postgres://user:pw@host/db")

    monkeypatch.setattr(service, "sync_status", boom)
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get(f"{BASE}/{fid}/status", headers=ANA)
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "secret" not in r.text and "postgres" not in r.text
    assert_matches_contract(r, "get", "/api/v1/files/{file_id}/status")
