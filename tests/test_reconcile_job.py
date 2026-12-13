"""Reconcile job (story 14): resolves pending files, retries deletes and rotates through a backlog."""

import json
import math
import threading
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text

from app import config
from app import reconcile as job
from app.db import SessionLocal, engine
from app.domain import service
from app.domain.models import AuditLog, DeletionState, FileRecord, FileState, utcnow
from app.domain.ports import StorageError

from .test_scan import Script, make, verdict

pytestmark = pytest.mark.usefixtures("database")  # a migrated PostgreSQL, whichever test file runs first


def tenant_rows(tenant: str) -> list[FileRecord]:
    with SessionLocal() as db:
        return list(db.scalars(select(FileRecord).where(FileRecord.tenant_id == tenant)).all())


def row(file_id: str) -> FileRecord:
    with SessionLocal() as db:
        f = db.get(FileRecord, file_id)
        assert f is not None
        db.expunge(f)
        return f


def run(s: Script, batch: int = 100, tenant: str = "acme") -> dict[str, int]:
    with SessionLocal() as db:
        return service.reconcile(db, s.ports, batch=batch, tenant_id=tenant)


# ------------------------------------------------------------------------------------------------ late verdicts
def test_a_late_clean_verdict_resolves_a_file_nobody_asked_about() -> None:
    f = make(FileState.PENDING_SCAN)
    s = Script()
    s.verdict = verdict("clean")
    run(s)
    assert row(f.id).state == "CLEAN"


def test_a_late_malicious_verdict_blocks_and_deletes_with_no_api_call() -> None:
    f = make(FileState.PENDING_SCAN)
    s = Script()
    s.verdict = verdict("malicious")
    run(s)
    done = row(f.id)
    assert (done.state, done.deletion_state) == ("MALICIOUS", "DONE") and s.deleted == [f.blob_path]


def test_files_in_review_are_looked_at_again_and_never_deleted() -> None:
    waiting = make(FileState.SCAN_REVIEW_REQUIRED, deadline_in=-1)
    s = Script()
    run(s)  # still no verdict
    kept = row(waiting.id)
    assert kept.state == "SCAN_REVIEW_REQUIRED" and kept.deletion_state == DeletionState.NONE.value and s.deleted == []
    s.verdict = verdict("clean")  # the verdict finally arrives
    run(s)
    assert row(waiting.id).state == "CLEAN"


def test_pending_files_past_the_wait_go_to_review_not_to_deletion() -> None:
    f = make(FileState.PENDING_SCAN, deadline_in=-1)
    s = Script()
    run(s)
    assert row(f.id).state == "SCAN_REVIEW_REQUIRED" and s.deleted == []


# ----------------------------------------------------------------------------------------- stuck uploads and deletes
def test_uploads_stuck_for_over_an_hour_fail_and_their_bytes_are_removed() -> None:
    old = make(FileState.UPLOADING)
    fresh = make(FileState.UPLOADING)
    with SessionLocal() as db:
        db.execute(
            text("UPDATE file_service.files SET updated_at = :t WHERE id = :i"),
            {"t": utcnow() - timedelta(seconds=config.UPLOAD_TIMEOUT_SECONDS + 60), "i": old.id},
        )
        db.commit()
    s = Script()
    counts = run(s)
    assert counts["uploads_failed"] == 1
    assert (row(old.id).state, row(old.id).state_reason) == ("UPLOAD_FAILED", "UPLOAD_TIMEOUT")
    assert row(fresh.id).state == "UPLOADING" and s.deleted == [old.blob_path]


@pytest.mark.parametrize("state", [FileState.MALICIOUS, FileState.REJECTED, FileState.UPLOAD_FAILED])
def test_a_delete_that_failed_is_retried_and_both_tries_are_recorded(state: FileState) -> None:
    f = make(state)
    with SessionLocal() as db:
        db.get(FileRecord, f.id).deletion_state = DeletionState.PENDING.value  # type: ignore[union-attr]
        db.commit()
    s = Script()
    s.delete_fails = True
    assert run(s)["deletes_retried"] >= 1
    assert row(f.id).deletion_state == "FAILED"
    s.delete_fails = False
    run(s)
    assert row(f.id).deletion_state == "DONE" and s.deleted == [f.blob_path]
    with SessionLocal() as db:
        tries = db.scalars(select(AuditLog).where(AuditLog.file_id == f.id, AuditLog.action == "CONTENT_DELETED")).all()
    assert sorted(t.result for t in tries) == ["error", "ok"]
    s.deleted.clear()
    run(s)
    assert s.deleted == []  # done is done: no more attempts


# ------------------------------------------------------------------------------------------------ batches and failures
def test_a_backlog_bigger_than_one_batch_is_fully_covered_over_several_runs() -> None:
    tenant = f"backlog-{uuid.uuid4().hex[:8]}"
    ids = []
    for _ in range(11):
        f = make(FileState.PENDING_SCAN)
        with SessionLocal() as db:
            db.execute(
                text("UPDATE file_service.files SET tenant_id = :t, blob_path = :p WHERE id = :i"),
                {"t": tenant, "p": f"{tenant}/{f.id}", "i": f.id},
            )
            db.commit()
        ids.append(f.id)
    s = Script()
    started = utcnow()
    batch = 4
    for _ in range(math.ceil(len(ids) / batch)):
        assert run(s, batch=batch, tenant=tenant)["synced"] <= batch
    checked = {f.id: f.last_checked_at for f in tenant_rows(tenant)}
    assert len(checked) == 11
    assert all(t is not None and t >= started for t in checked.values())


def test_the_files_not_seen_for_longest_go_first() -> None:
    tenant = f"rotate-{uuid.uuid4().hex[:8]}"
    ids = []
    for i in range(3):
        f = make(FileState.PENDING_SCAN)
        with SessionLocal() as db:
            db.execute(
                text(
                    "UPDATE file_service.files SET tenant_id = :t, blob_path = :p, last_checked_at = :c WHERE id = :i"
                ),
                {
                    "t": tenant,
                    "p": f"{tenant}/{f.id}",
                    "i": f.id,
                    "c": None if i == 0 else utcnow() - timedelta(minutes=i),
                },
            )
            db.commit()
        ids.append(f.id)
    run(Script(), batch=1, tenant=tenant)
    seen = {f.id: f.last_checked_at for f in tenant_rows(tenant)}
    first_seen, third_seen = seen[ids[0]], seen[ids[2]]
    assert first_seen is not None and first_seen > utcnow() - timedelta(seconds=30)  # never checked: first
    run(Script(), batch=1, tenant=tenant)
    again = row(ids[2]).last_checked_at
    assert third_seen is not None and again is not None and again > third_seen  # then the one checked longest ago


def test_looking_at_a_file_is_not_a_change() -> None:
    f = make(FileState.PENDING_SCAN)
    before = row(f.id)
    run(Script())
    after = row(f.id)
    assert after.updated_at == before.updated_at and after.revision == before.revision and after.last_checked_at


def test_one_failing_file_does_not_stop_the_batch() -> None:
    bad, good = make(FileState.PENDING_SCAN), make(FileState.PENDING_SCAN)

    class Flaky(Script):
        def get_properties(self, path: str):  # type: ignore[no-untyped-def]
            if path == bad.blob_path:
                raise RuntimeError("a bug, not an outage")
            return super().get_properties(path)

    s = Flaky()
    s.verdict = verdict("clean")
    counts = run(s)
    assert counts["errors"] >= 1
    assert row(good.id).state == "CLEAN"
    assert row(bad.id).state == "PENDING_SCAN" and row(bad.id).last_checked_at  # and it does not block the rotation


def test_a_storage_outage_leaves_every_file_as_it_was() -> None:
    f = make(FileState.PENDING_SCAN, deadline_in=-1)
    s = Script()
    s.down = True
    s.verdict = verdict("malicious")
    counts = run(s)
    assert counts["errors"] == 0 and row(f.id).state == "PENDING_SCAN" and s.deleted == []


# ------------------------------------------------------------------------------------------------ the job itself
def test_two_runs_never_overlap(capsys: pytest.CaptureFixture[str]) -> None:
    s = Script()
    with engine.connect() as other:  # another job holds the lock
        other.execute(text("SELECT pg_advisory_lock(:k)"), {"k": job.LOCK_KEY})
        try:
            assert job.run(s.ports, tenant_id="acme") == 0
            assert "another reconcile run is in progress" in capsys.readouterr().out
        finally:
            other.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": job.LOCK_KEY})
            other.commit()
    assert job.run(s.ports, tenant_id="acme") == 0  # the lock is free again after the other one is gone
    assert "synced" in capsys.readouterr().out


def test_the_lock_is_released_even_when_the_run_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(job, "reconcile", boom)
    with pytest.raises(RuntimeError):
        job.run(Script().ports)
    monkeypatch.undo()
    assert job.run(Script().ports, tenant_id="acme") == 0


def test_the_exit_code_tells_the_cronjob_how_it_went(capsys: pytest.CaptureFixture[str]) -> None:
    bad = make(FileState.PENDING_SCAN)

    class Flaky(Script):
        def get_properties(self, path: str):  # type: ignore[no-untyped-def]
            if path == bad.blob_path:
                raise RuntimeError("a bug, not an outage")
            return super().get_properties(path)

    assert job.run(Flaky().ports, tenant_id="acme") == 1
    out = json.loads(capsys.readouterr().out)
    assert out["errors"] >= 1 and set(out) == {"synced", "uploads_failed", "deletes_retried", "errors"}
    assert job.run(Script().ports, tenant_id="acme") in (0, 1)  # the other rows of the shared test database
    assert func  # silence unused import in strict editors


def test_the_job_works_through_the_command_line_entry_point(client: object, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as exit_info:
        job.main(["--tenant", f"nobody-{uuid.uuid4().hex[:6]}", "--batch", "5"])
    assert exit_info.value.code == 0
    monkeypatch.setattr(job, "build_ports", lambda: (_ for _ in ()).throw(StorageError("no")))
    with pytest.raises(SystemExit) as failed:
        job.main([])
    assert failed.value.code == 2


def test_threads_cannot_both_hold_the_lock() -> None:
    results: list[int] = []
    gate = threading.Barrier(2)

    def worker() -> None:
        with engine.connect() as c:
            gate.wait(timeout=10)
            got = bool(c.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": job.LOCK_KEY + 1}).scalar())
            results.append(1 if got else 0)
            gate.wait(timeout=10)  # both have tried before either lets go
            if got:
                c.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": job.LOCK_KEY + 1})
                c.commit()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert sorted(results) == [0, 1]
