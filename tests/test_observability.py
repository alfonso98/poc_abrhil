"""Structured logs, correlation ids and operational numbers (story 16)."""

import json
import logging
import subprocess
import sys
import uuid
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import observability
from app import reconcile as job
from app.db import SessionLocal
from app.domain import service
from app.domain.models import FileState, utcnow
from app.domain.ops import snapshot

from .helpers import ANA, BASE, EICAR, upload, wait_for_state
from .test_scan import Script, make, verdict

pytestmark = pytest.mark.usefixtures("database")

fmt = observability.JsonFormatter()


def lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [json.loads(fmt.format(r)) for r in caplog.records if r.name.startswith("app")]  # not the test client's


def events(caplog: pytest.LogCaptureFixture, name: str) -> list[dict[str, Any]]:
    return [line for line in lines(caplog) if line["event"] == name]


# ------------------------------------------------------------------------------------------------ correlation id
def test_every_response_carries_a_correlation_id_and_a_plain_one_from_the_caller_is_kept(client: TestClient) -> None:
    mine = client.get("/health", headers={"X-Correlation-Id": "req-123.abc_X"})
    assert mine.headers["x-correlation-id"] == "req-123.abc_X"
    made = client.get("/health").headers["x-correlation-id"]
    assert uuid.UUID(made)


@pytest.mark.parametrize("bad", ["a b", "x" * 65, "line\\nbreak", "<script>", "ñandú"])
def test_an_odd_correlation_id_is_replaced_not_logged(client: TestClient, bad: str) -> None:
    try:
        r = client.get("/health", headers={"X-Correlation-Id": bad})
    except (UnicodeEncodeError, ValueError):
        return  # the HTTP client itself refused the header
    assert r.headers["x-correlation-id"] != bad and uuid.UUID(r.headers["x-correlation-id"])


def test_the_same_id_reaches_the_audit_log_and_the_log_lines(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    corr = f"obs-{uuid.uuid4().hex[:10]}"
    r = client.post(
        BASE,
        headers={**ANA, "Idempotency-Key": str(uuid.uuid4()), "X-Correlation-Id": corr},
        files={"file": ("a.txt", b"fine")},
        data={"purpose": "general", "module": "presupuestos"},
    )
    assert r.status_code == 202
    mine = [line for line in lines(caplog) if line["correlation_id"] == corr]
    assert {"request", "audit"} <= {str(line["event"]) for line in mine}
    with SessionLocal() as db:
        rows = db.execute(text("SELECT count(*) FROM file_service.audit_log WHERE correlation_id = :c"), {"c": corr})
        assert rows.scalar_one() >= 1


def test_the_request_line_has_the_route_template_and_never_the_path_values_or_query(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    fid = str(uuid.uuid4())
    client.get(f"{BASE}/{fid}/status?token=SECRET-IN-QUERY", headers=ANA)
    req = [line for line in events(caplog, "request") if line.get("route") == "/api/v1/files/{file_id}/status"]
    assert req and req[-1]["status"] == 404 and req[-1]["method"] == "GET"
    dumped = json.dumps([line for line in lines(caplog) if line["event"] == "request"])
    assert fid not in dumped and "SECRET-IN-QUERY" not in dumped
    assert "SECRET-IN-QUERY" not in json.dumps(lines(caplog))


# ------------------------------------------------------------------------------------------------ nothing sensitive
def test_logs_never_contain_tokens_file_bytes_or_original_names(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    name = "presupuesto-confidencial-Ñandú-7731.txt"
    payload = b"CONTENIDO-SECRETO-" + uuid.uuid4().hex.encode()
    token = ANA["Authorization"].split(" ", 1)[1]
    up = upload(client, ANA, name, payload)
    wait_for_state(client, ANA, up.json()["file_id"], "CLEAN")
    client.get(f"{BASE}/{up.json()['file_id']}/download", headers=ANA)
    bad = upload(client, ANA, "malware-name-5521.txt", EICAR)
    wait_for_state(client, ANA, bad.json()["file_id"], "MALICIOUS")
    client.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [up.json()["file_id"], str(uuid.uuid4())]})
    dumped = "\n".join(fmt.format(r) for r in caplog.records if r.name.startswith("app"))
    assert len(lines(caplog)) > 10  # the flow really logged something
    for secret in (token, payload.decode(), "CONTENIDO-SECRETO", "confidencial", "7731", "malware-name-5521", "Bearer"):
        assert secret not in dumped


def test_emit_drops_any_field_that_is_not_on_the_allowed_list(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    observability.emit(logging.getLogger("t"), "x", file_id="f1", original_name="secret.pdf", token="abc", status=200)
    out = json.loads(fmt.format(caplog.records[-1]))
    assert out["file_id"] == "f1" and out["status"] == 200
    assert "original_name" not in out and "token" not in out


# ------------------------------------------------------------------------------------------------ events
def test_a_verdict_event_has_the_time_to_verdict_and_a_blocked_file_is_not_called_clean(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    ok = upload(client, ANA, "v.txt", b"fine").json()["file_id"]
    wait_for_state(client, ANA, ok, "CLEAN")
    bad = upload(client, ANA, "v2.txt", EICAR).json()["file_id"]
    wait_for_state(client, ANA, bad, "MALICIOUS")
    v = {str(e["file_id"]): e for e in events(caplog, "verdict")}
    assert v[ok]["state_to"] == "CLEAN" and float(str(v[ok]["verdict_seconds"])) >= 0
    assert v[bad]["state_to"] == "MALICIOUS"


def test_an_incident_is_logged_as_a_warning_with_its_code(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    f = make(FileState.PENDING_SCAN)
    s = Script()
    s.etag = "other"  # the bytes are not the ones we scanned
    with SessionLocal() as db:
        fresh = db.get(type(f), f.id)
        assert fresh is not None
        service.sync_status(db, fresh, s.ports)
    incidents = [e for e in events(caplog, "audit") if e["action"] == "INCIDENT" and e["file_id"] == f.id]
    assert incidents and incidents[0]["level"] == "WARNING" and "ETAG_MISMATCH" in str(incidents[0]["reason"])


def test_a_storage_outage_is_logged_as_an_event_the_alerts_can_count(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    f = make(FileState.PENDING_SCAN)
    s = Script()
    s.down = True
    with SessionLocal() as db:
        fresh = db.get(type(f), f.id)
        assert fresh is not None
        service.sync_status(db, fresh, s.ports)
    out = [e for e in events(caplog, "storage_error") if e["file_id"] == f.id]
    assert out and out[0]["level"] == "WARNING" and out[0]["code"] == "STORAGE_UNREACHABLE"


# ------------------------------------------------------------------------------------------------ numbers
def test_the_snapshot_counts_every_state_and_ages_the_oldest_waiting_file() -> None:
    before = snapshot_now()
    assert set(before["counts"]) == {s.value for s in FileState}  # every state present, even with 0
    old = make(FileState.PENDING_SCAN)
    with SessionLocal() as db:
        db.execute(
            text("UPDATE file_service.files SET created_at = :t WHERE id = :i"),
            {"t": utcnow() - timedelta(hours=3), "i": old.id},
        )
        db.commit()
    after = snapshot_now()
    assert after["counts"]["PENDING_SCAN"] == before["counts"]["PENDING_SCAN"] + 1
    assert after["oldest_pending_seconds"] >= 3 * 3600 - 5
    assert after["uploads_last_hour"] >= 0 and after["scanned_bytes_month"] >= before["scanned_bytes_month"] + 10 - 1


def test_pending_deletes_stuck_uploads_and_incidents_are_counted() -> None:
    before = snapshot_now()
    pending = make(FileState.MALICIOUS)
    stuck = make(FileState.UPLOADING)
    with SessionLocal() as db:
        db.execute(text("UPDATE file_service.files SET deletion_state = 'PENDING' WHERE id = :i"), {"i": pending.id})
        db.execute(
            text("UPDATE file_service.files SET updated_at = :t WHERE id = :i"),
            {"t": utcnow() - timedelta(hours=2), "i": stuck.id},
        )
        db.commit()
        service.audit(db, None, "acme", pending.id, "INCIDENT", "error", "TEST_CODE")
        db.commit()
    after = snapshot_now()
    assert after["pending_deletes"] == before["pending_deletes"] + 1
    assert after["stuck_uploads"] == before["stuck_uploads"] + 1
    assert after["incidents_last_hour"] == before["incidents_last_hour"] + 1


def test_the_time_to_verdict_p95_covers_files_decided_in_the_last_hour() -> None:
    f = make(FileState.PENDING_SCAN)
    s = Script()
    s.verdict = verdict("clean")
    with SessionLocal() as db:
        db.execute(
            text("UPDATE file_service.files SET created_at = :t WHERE id = :i"),
            {"t": utcnow() - timedelta(seconds=40), "i": f.id},
        )
        db.commit()
        fresh = db.get(type(f), f.id)
        assert fresh is not None
        service.sync_status(db, fresh, s.ports)
    assert snapshot_now()["verdict_p95_seconds"] >= 0  # a number, never an error, even with few samples


def snapshot_now() -> dict[str, Any]:
    with SessionLocal() as db:
        return snapshot(db)


# ---------------------------------------------------------------------------------------------- the job and report
def test_every_reconcile_run_logs_one_ops_snapshot_the_alerts_read(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.INFO)
    make(FileState.PENDING_SCAN)
    assert job.run(Script().ports, tenant_id="acme") in (0, 1)
    snaps = events(caplog, "ops_snapshot")
    assert len(snaps) == 1
    snap = snaps[0]
    for key in ("counts", "oldest_pending_seconds", "pending_deletes", "stuck_uploads", "synced", "errors"):
        assert key in snap
    assert "synced" in capsys.readouterr().out  # the old print stays for people reading the job log


def test_a_skipped_run_does_not_claim_to_be_a_snapshot(caplog: pytest.LogCaptureFixture) -> None:
    from sqlalchemy import text as t

    from app.db import engine

    caplog.set_level(logging.INFO)
    with engine.connect() as other:
        other.execute(t("SELECT pg_advisory_lock(:k)"), {"k": job.LOCK_KEY})
        try:
            assert job.run(Script().ports, tenant_id="acme") == 0
        finally:
            other.execute(t("SELECT pg_advisory_unlock(:k)"), {"k": job.LOCK_KEY})
            other.commit()
    assert not events(caplog, "ops_snapshot")  # silence is how the "reconcile stopped" alert sees a stuck lock


def test_the_ops_report_prints_valid_json() -> None:
    out = subprocess.run([sys.executable, "-m", "app.ops_report"], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-500:]
    data = json.loads(out.stdout)
    assert "counts" in data and "oldest_pending_seconds" in data
