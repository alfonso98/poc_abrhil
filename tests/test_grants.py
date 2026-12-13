"""Roles and access grants (story 11)."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.db import SessionLocal
from app.domain.models import AuditLog, FileGrant

from .helpers import ANA, BASE, BETO, CARLA, DANI, headers_for, status, upload, wait_for_state

GRANTS = "/api/v1/grants"
GLOBEX_ADMIN = headers_for("gina", "admin", ("globex",))
USER_ACME_2 = headers_for("ugo", "user", ("acme",))  # another plain user of acme


def clean_file(client: TestClient, headers: dict[str, str] = ANA, name: str | None = None) -> str:
    fid = upload(client, headers, name or f"{uuid.uuid4().hex[:8]}.txt", b"fine").json()["file_id"]
    assert wait_for_state(client, headers, fid, "CLEAN")["usable"]
    return str(fid)


def grant(
    client: TestClient,
    grantee: str = "beto",
    file_id: str | None = None,
    expires: datetime | None = None,
    by: Any = None,
) -> dict[str, object]:
    body: dict[str, object] = {"grantee_user_id": grantee}
    if file_id:
        body["file_id"] = file_id
    if expires:
        body["expires_at"] = expires.isoformat()
    r = client.post(GRANTS, headers=by or DANI, json=body)
    assert r.status_code == 201, r.text
    out: dict[str, object] = r.json()
    return out


def can_see(client: TestClient, headers: dict[str, str], fid: str) -> bool:
    r = client.get(f"{BASE}/{fid}/status", headers=headers)
    assert r.status_code in (200, 404), r.text
    return bool(r.status_code == 200)


def revoke(client: TestClient, grant_id: str, by: Any = None) -> int:
    return int(client.delete(f"{GRANTS}/{grant_id}", headers=by or DANI).status_code)


# ------------------------------------------------------------------------------------------------ the access matrix
def test_without_a_grant_only_the_uploader_and_an_admin_open_a_file(client: TestClient) -> None:
    fid = clean_file(client)
    assert can_see(client, ANA, fid)  # uploader
    assert can_see(client, DANI, fid)  # admin of the tenant
    assert not can_see(client, BETO, fid)  # approver, no grant
    assert not can_see(client, USER_ACME_2, fid)  # another user
    assert not can_see(client, CARLA, fid)  # another company


def test_a_tenant_wide_grant_opens_every_file_of_the_tenant(client: TestClient) -> None:
    a, b = clean_file(client), clean_file(client)
    g = grant(client, "beto")
    assert can_see(client, BETO, a) and can_see(client, BETO, b)
    assert revoke(client, str(g["grant_id"])) == 204


def test_a_file_grant_opens_that_file_and_no_other(client: TestClient) -> None:
    a, b = clean_file(client), clean_file(client)
    g = grant(client, "beto", file_id=a)
    assert can_see(client, BETO, a)
    assert not can_see(client, BETO, b)
    revoke(client, str(g["grant_id"]))


def test_a_revoked_grant_stops_working_right_away(client: TestClient) -> None:
    fid = clean_file(client)
    g = grant(client, "beto", file_id=fid)
    assert can_see(client, BETO, fid)
    assert revoke(client, str(g["grant_id"])) == 204
    assert not can_see(client, BETO, fid)
    assert revoke(client, str(g["grant_id"])) == 204  # same answer the second time


def test_an_expired_grant_stops_working(client: TestClient) -> None:
    fid = clean_file(client)
    g = grant(client, "beto", file_id=fid, expires=datetime.now(UTC) + timedelta(hours=1))
    assert can_see(client, BETO, fid)
    with SessionLocal() as db:  # the hour passes
        db.execute(
            update(FileGrant)
            .where(FileGrant.id == g["grant_id"])
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        db.commit()
    assert not can_see(client, BETO, fid)


def test_an_expired_grant_does_not_block_a_new_one(client: TestClient) -> None:
    fid = clean_file(client)
    g = grant(client, "beto", file_id=fid, expires=datetime.now(UTC) + timedelta(hours=1))
    with SessionLocal() as db:
        db.execute(
            update(FileGrant)
            .where(FileGrant.id == g["grant_id"])
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        db.commit()
    grant(client, "beto", file_id=fid)
    assert can_see(client, BETO, fid)


def test_grants_only_count_for_approvers(client: TestClient) -> None:
    fid = clean_file(client)
    grant(client, "ugo", file_id=fid)  # ugo is a plain user
    assert not can_see(client, USER_ACME_2, fid)


def test_a_grant_in_one_tenant_gives_nothing_in_another(client: TestClient) -> None:
    both = headers_for("bea", "approver", ("acme", "globex"), tenant="acme")
    in_globex = headers_for("bea", "approver", ("acme", "globex"), tenant="globex")
    fid = clean_file(client)
    grant(client, "bea")  # tenant-wide, in acme
    assert can_see(client, both, fid)
    other = clean_file(client, CARLA)  # a globex file
    assert not can_see(client, in_globex, other)  # the acme grant does not reach globex
    assert not can_see(client, both, other)  # and acting as acme, a globex file is simply not there


def test_the_grant_does_not_skip_the_scan(client: TestClient) -> None:
    fid = upload(client, ANA, "stuck.txt", b"never scanned").json()["file_id"]
    grant(client, "beto", file_id=fid)
    s = status(client, BETO, fid)
    assert not s["usable"] and s["state"] in ("PENDING_SCAN", "SCAN_REVIEW_REQUIRED")
    r = client.get(f"{BASE}/{fid}/download", headers=BETO)
    assert r.status_code == 409 and r.json()["error"]["code"] == "FILE_NOT_USABLE"


def test_an_approver_downloads_a_clean_file_with_a_grant(client: TestClient) -> None:
    fid = clean_file(client)
    assert client.get(f"{BASE}/{fid}/download", headers=BETO).status_code == 404  # no grant yet
    grant(client, "beto", file_id=fid)
    r = client.get(f"{BASE}/{fid}/download", headers=BETO)
    assert r.status_code == 200 and r.content == b"fine"


def test_verify_follows_the_same_rule(client: TestClient) -> None:
    a, b = clean_file(client), clean_file(client)
    grant(client, "beto", file_id=a)
    r = client.post(f"{BASE}/verify", headers=BETO, json={"file_ids": [a, b]})
    items = {i["file_id"]: i for i in r.json()["files"]}
    assert items[a]["usable"] and items[b]["state"] == "UNKNOWN" and not r.json()["all_usable"]


def test_unknown_and_forbidden_files_look_the_same(client: TestClient) -> None:
    fid = clean_file(client)
    forbidden = client.get(f"{BASE}/{fid}/status", headers=BETO)
    unknown = client.get(f"{BASE}/{uuid.uuid4()}/status", headers=BETO)
    assert forbidden.status_code == unknown.status_code == 404
    assert forbidden.json() == unknown.json()


# ------------------------------------------------------------------------------------------------ the grants API
def test_only_admins_manage_grants(client: TestClient) -> None:
    fid = clean_file(client)
    g = grant(client, "beto", file_id=fid)
    for who in (ANA, BETO, USER_ACME_2):
        assert client.post(GRANTS, headers=who, json={"grantee_user_id": "beto"}).status_code == 403
        assert client.get(GRANTS, headers=who).status_code == 403
        assert revoke(client, str(g["grant_id"]), by=who) == 403
    assert can_see(client, BETO, fid)  # none of that changed anything


def test_an_admin_cannot_touch_another_tenants_grants(client: TestClient) -> None:
    g = grant(client, "beto")
    assert revoke(client, str(g["grant_id"]), by=GLOBEX_ADMIN) == 404
    assert all(x["grant_id"] != g["grant_id"] for x in client.get(GRANTS, headers=GLOBEX_ADMIN).json())
    other_file = clean_file(client, CARLA)
    r = client.post(GRANTS, headers=DANI, json={"grantee_user_id": "beto", "file_id": other_file})
    assert r.status_code == 404 and r.json()["error"]["code"] == "FILE_NOT_FOUND"  # a file of another tenant
    revoke(client, str(g["grant_id"]))


def test_bad_grant_requests_are_refused(client: TestClient) -> None:
    fid = clean_file(client)
    assert (
        client.post(GRANTS, headers=DANI, json={"grantee_user_id": "beto", "file_id": str(uuid.uuid4())}).status_code
        == 404
    )
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    r = client.post(GRANTS, headers=DANI, json={"grantee_user_id": "beto", "file_id": fid, "expires_at": past})
    assert r.status_code == 400 and r.json()["error"]["code"] == "GRANT_EXPIRY_IN_PAST"
    for bad in ("", "a b", "x" * 65, "beto'; drop table files;--"):
        assert client.post(GRANTS, headers=DANI, json={"grantee_user_id": bad}).status_code == 400, bad
    assert client.delete(f"{GRANTS}/{uuid.uuid4()}", headers=DANI).status_code == 404


def test_the_same_grant_twice_is_a_conflict_and_a_revoked_one_can_be_given_again(client: TestClient) -> None:
    fid = clean_file(client)
    g = grant(client, "beto", file_id=fid)
    r = client.post(GRANTS, headers=DANI, json={"grantee_user_id": "beto", "file_id": fid})
    assert r.status_code == 409 and r.json()["error"]["code"] == "GRANT_EXISTS"
    revoke(client, str(g["grant_id"]))
    grant(client, "beto", file_id=fid)
    assert can_see(client, BETO, fid)


def test_listing_shows_active_grants_and_optionally_the_history(client: TestClient) -> None:
    fid = clean_file(client)
    kept = grant(client, "lola", file_id=fid)
    gone = grant(client, "lola")
    revoke(client, str(gone["grant_id"]))
    active = {x["grant_id"] for x in client.get(GRANTS, headers=DANI, params={"grantee_user_id": "lola"}).json()}
    assert active == {kept["grant_id"]}
    everything = {
        x["grant_id"]
        for x in client.get(GRANTS, headers=DANI, params={"grantee_user_id": "lola", "include_inactive": True}).json()
    }
    assert everything == {kept["grant_id"], gone["grant_id"]}


def test_every_grant_revoke_and_denied_access_is_audited(client: TestClient) -> None:
    fid = clean_file(client)
    assert not can_see(client, BETO, fid)
    g = grant(client, "beto", file_id=fid)
    revoke(client, str(g["grant_id"]))
    with SessionLocal() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.file_id == fid).order_by(AuditLog.id)).all()
    actions = [(r.actor_id, r.action, r.result) for r in rows]
    assert ("beto", "ACCESS", "denied") in actions
    assert ("dani", "GRANT_CREATED", "ok") in actions and ("dani", "GRANT_REVOKED", "ok") in actions
    created = next(r for r in rows if r.action == "GRANT_CREATED")
    assert "beto" in (created.detail or "") and str(g["grant_id"]) in (created.detail or "")


def test_the_uploader_keeps_access_whatever_the_role(client: TestClient) -> None:
    mine = clean_file(client, BETO)  # an approver who uploads a file can open it without any grant
    assert can_see(client, BETO, mine)
    assert not can_see(client, USER_ACME_2, mine)
