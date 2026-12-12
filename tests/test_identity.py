"""Simplified identity and tenancy (story 05): signed tokens, roles, tenant list on every endpoint."""

import time
from collections.abc import Callable
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient

from app.adapters.jwt_identity import LocalJwtIdentityProvider, issue_token
from app.domain.errors import ApiError
from app.issue_token import main as issue_token_main

from .helpers import ANA, BASE, SECRET, headers_for, upload, wait_for_state

provider = LocalJwtIdentityProvider(SECRET)


def _token(**claims: Any) -> str:
    base: dict[str, Any] = {"sub": "ana", "role": "user", "tenants": ["acme"], "exp": int(time.time()) + 600}
    return jwt.encode({**base, **claims}, SECRET, algorithm="HS256")


def _code(fn: Callable[[], object]) -> str:
    with pytest.raises(ApiError) as exc:
        fn()
    return exc.value.code


def test_valid_token_gives_the_identity() -> None:
    ident = provider.validate(issue_token(SECRET, "ana", "admin", ["acme", "globex"]), "globex")
    assert (ident.user_id, ident.tenant_id, ident.role) == ("ana", "globex", "admin")
    assert ident.allowed_tenants == {"acme", "globex"}


def test_bad_tokens_are_all_rejected_the_same_way() -> None:
    other = jwt.encode({"sub": "ana", "role": "user", "tenants": ["acme"], "exp": int(time.time()) + 600}, "x" * 40)
    none_alg = jwt.encode(
        {"sub": "ana", "role": "admin", "tenants": ["acme"], "exp": int(time.time()) + 600}, None, "none"
    )
    bad = {
        "wrong signature": other,
        "alg none": none_alg,
        "expired": _token(exp=int(time.time()) - 5),
        "no expiry": jwt.encode({"sub": "ana", "role": "user", "tenants": ["acme"]}, SECRET),
        "unknown role": _token(role="superuser"),
        "no role": _token(role=None),
        "no tenants": _token(tenants=[]),
        "tenants not a list": _token(tenants="acme"),
        "tenant not a string": _token(tenants=[1]),
        "weird tenant id": _token(tenants=["acme/../x"]),
        "no subject": jwt.encode({"role": "user", "tenants": ["acme"], "exp": int(time.time()) + 600}, SECRET),
        "garbage": "not-a-token",
        "empty": "",
    }
    for name, token in bad.items():
        assert _code(lambda t=token: provider.validate(t, "acme")) == "AUTH_INVALID_TOKEN", name  # type: ignore[misc]


def test_tenant_must_be_in_the_token_list() -> None:
    token = issue_token(SECRET, "ana", "user", ["acme"])
    assert _code(lambda: provider.validate(token, "globex")) == "TENANT_MISMATCH"
    assert _code(lambda: provider.validate(token, "")) == "TENANT_MISMATCH"


def test_issuer_refuses_what_the_validator_would_refuse() -> None:
    with pytest.raises(ValueError):
        issue_token(SECRET, "ana", "root", ["acme"])
    with pytest.raises(ValueError):
        issue_token(SECRET, "ana", "user", [])
    with pytest.raises(ValueError):
        issue_token(SECRET, "ana", "user", ["a b"])


def test_admin_with_two_tenants_sees_files_of_each_one_only_by_choosing_the_tenant(client: TestClient) -> None:
    ana_acme = headers_for("ana2", "user", ("acme",))
    ana_globex = headers_for("ana3", "user", ("globex",))
    in_acme = upload(client, ana_acme, "a.txt", b"acme file").json()["file_id"]
    in_globex = upload(client, ana_globex, "g.txt", b"globex file").json()["file_id"]

    boss_acme = headers_for("boss", "admin", ("acme", "globex"), tenant="acme")
    boss_globex = headers_for("boss", "admin", ("acme", "globex"), tenant="globex")
    assert client.get(f"{BASE}/{in_acme}/status", headers=boss_acme).status_code == 200
    assert client.get(f"{BASE}/{in_globex}/status", headers=boss_acme).status_code == 404  # wrong tenant for this call
    assert client.get(f"{BASE}/{in_globex}/status", headers=boss_globex).status_code == 200
    assert client.get(f"{BASE}/{in_acme}/status", headers=boss_globex).status_code == 404

    third = headers_for("boss", "admin", ("acme", "globex"), tenant="initech")
    assert client.get(f"{BASE}/{in_acme}/status", headers=third).status_code == 403


def test_no_role_gets_past_another_tenant_on_any_endpoint(client: TestClient) -> None:
    owner = headers_for("owner", "user", ("acme",))
    fid = upload(client, owner, "budget.pdf", b"private").json()["file_id"]
    wait_for_state(client, owner, fid, "CLEAN")
    for role in ("user", "admin", "approver"):
        outsider = headers_for("eve", role, ("globex",))
        assert client.get(f"{BASE}/{fid}/status", headers=outsider).status_code == 404, role
        assert client.get(f"{BASE}/{fid}/download", headers=outsider).status_code == 404, role
        v = client.post(f"{BASE}/verify", headers=outsider, json={"file_ids": [fid]}).json()
        assert v["files"][0]["state"] == "UNKNOWN" and v["all_usable"] is False, role
        # claiming the other tenant in the header does not help: the token does not list it
        claim = {**outsider, "x-tenant-id": "acme"}
        for method, url in (("get", f"{BASE}/{fid}/status"), ("get", f"{BASE}/{fid}/download")):
            assert client.request(method, url, headers=claim).status_code == 403, role
        assert upload(client, claim, "x.txt", b"x").status_code == 403, role
        assert client.post(f"{BASE}/verify", headers=claim, json={"file_ids": [fid]}).status_code == 403, role


def test_a_user_cannot_open_a_colleagues_file_but_an_admin_can(client: TestClient) -> None:
    ana = headers_for("ana", "user", ("acme",))
    fid = upload(client, ana, "budget.pdf", b"mine").json()["file_id"]
    wait_for_state(client, ana, fid, "CLEAN")
    luis = headers_for("luis", "user", ("acme",))
    assert client.get(f"{BASE}/{fid}/download", headers=luis).status_code == 404
    admin = headers_for("root", "admin", ("acme",))
    assert client.get(f"{BASE}/{fid}/download", headers=admin).content == b"mine"
    # even an admin cannot use a file that is not CLEAN
    eicar = upload(client, ana, "e.com", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    assert client.get(f"{BASE}/{eicar.json()['file_id']}/download", headers=admin).status_code == 409


def test_tokens_never_appear_in_responses_or_logs(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    token = ANA["Authorization"].removeprefix("Bearer ")
    caplog.set_level("DEBUG")
    r = client.get(f"{BASE}/x/status", headers={"Authorization": "Bearer " + token + "tampered", "x-tenant-id": "acme"})
    assert r.status_code == 401
    r2 = upload(client, ANA, "a.txt", b"x")
    assert token not in r.text and token not in r2.text
    assert token not in caplog.text and token + "tampered" not in caplog.text


def test_token_script_prints_a_token_the_service_accepts(
    client: TestClient, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import config

    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", SECRET)
    assert issue_token_main(["--user", "ana", "--role", "admin", "--tenants", "acme, globex", "--hours", "1"]) == 0
    token = capsys.readouterr().out.strip()
    ident = provider.validate(token, "globex")
    assert ident.role == "admin" and ident.allowed_tenants == {"acme", "globex"}
    assert issue_token_main(["--user", "ana", "--tenants", "bad tenant"]) == 2
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", None)
    assert issue_token_main(["--user", "ana", "--tenants", "acme"]) == 2
