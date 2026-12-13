"""Scan results and status (story 10): every transition, with the values Defender really wrote in the spike."""

import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import SessionLocal
from app.domain import service
from app.domain.models import AuditLog, DeletionState, FileRecord, FileState, new_id, utcnow
from app.domain.ports import BlobProps, Ports, ScanLogError, StorageError
from app.domain.scan import (
    RESULT_TAG,
    TIME_TAG,
    ScanLogEntry,
    ScanResult,
    Verdict,
    is_stale,
    normalize_etag,
    parse_scan_tags,
)

from .helpers import ANA, status, upload, wait_for_state

pytestmark = pytest.mark.usefixtures("database")  # a migrated PostgreSQL, whichever test file runs first

# Real tag values observed in the Defender spike (2026-12-06)
OBSERVED = {
    "clean": {RESULT_TAG: "No threats found", TIME_TAG: "2026-12-06 23:56:29Z"},
    "malicious": {RESULT_TAG: "Malicious", TIME_TAG: "2026-12-06 23:58:02Z"},
    "password": {
        RESULT_TAG: "SAM259210: Scan failed - blob is protected by password.",
        TIME_TAG: "2026-12-07 00:03:41Z",
    },
}
T0 = datetime(2026, 12, 6, 23, 56, 0, tzinfo=UTC)


# ------------------------------------------------------------------------------------------------ normalizing tags
def test_observed_tag_values_are_normalized() -> None:
    clean = parse_scan_tags(OBSERVED["clean"])
    assert clean == ScanResult(Verdict.CLEAN, None, datetime(2026, 12, 6, 23, 56, 29, tzinfo=UTC))
    assert parse_scan_tags(OBSERVED["malicious"]) == ScanResult(
        Verdict.MALICIOUS, None, datetime(2026, 12, 6, 23, 58, 2, tzinfo=UTC)
    )
    pw = parse_scan_tags(OBSERVED["password"])
    assert pw is not None and pw.verdict == Verdict.ENCRYPTED_ARCHIVE and pw.code == "SAM259210"


def test_other_scanner_messages_are_not_scanned_or_unknown_never_clean() -> None:
    other = parse_scan_tags({RESULT_TAG: "SAM100001: Scan failed - blob is too large."})
    assert other is not None and other.verdict == Verdict.NOT_SCANNED and other.code == "SAM100001"
    for weird in ("Looks fine", "", "no threats found", "No threats found!", "Clean", "SAM259210 without colon"):
        r = parse_scan_tags({RESULT_TAG: weird})
        assert r is not None and r.verdict == Verdict.UNKNOWN, weird


def test_no_tag_means_no_verdict_and_a_bad_time_is_tolerated() -> None:
    assert parse_scan_tags({}) is None
    assert parse_scan_tags({TIME_TAG: "2026-12-06 23:56:29Z"}) is None
    r = parse_scan_tags({RESULT_TAG: "No threats found", TIME_TAG: "yesterday"})
    assert r is not None and r.scanned_at is None


def test_the_label_fits_the_database_column() -> None:
    for tags in OBSERVED.values():
        r = parse_scan_tags(tags)
        assert r is not None and len(r.label) <= 64


def test_a_verdict_older_than_the_blob_is_stale() -> None:
    r = parse_scan_tags(OBSERVED["clean"])
    assert r is not None
    assert is_stale(r, datetime(2026, 12, 6, 23, 56, 30, tzinfo=UTC))  # blob rewritten a second after the scan
    assert not is_stale(r, datetime(2026, 12, 6, 23, 56, 29, 700000, tzinfo=UTC))  # same second: not stale
    assert not is_stale(r, T0)
    assert not is_stale(r, None)  # no last-modified to compare with
    assert is_stale(ScanResult(Verdict.CLEAN, None, None), T0)  # no scan time: cannot prove it is fresh


# ------------------------------------------------------------------------------------------------ state machine
class Script:
    """Scripted storage and scanner: the test decides what the storage says at each moment."""

    def __init__(self, etag: str = "e1", modified: datetime = T0) -> None:
        self.etag: str | None = etag
        self.modified = modified
        self.verdict: ScanResult | None = None
        self.down = False
        self.deleted: list[str] = []
        self.delete_fails = False
        self.log_on = False  # story 10 cross-check: off for the tag-only tests, on in test_scan_log.py
        self.log: list[ScanLogEntry] = []
        self.log_down = False

    # scan log
    def find_scans(self, blob_path: str, etag: str) -> list[ScanLogEntry]:
        if self.log_down:
            raise ScanLogError("503")
        return [e for e in self.log if e.etag == normalize_etag(etag)]

    # storage
    def get_properties(self, path: str) -> BlobProps | None:
        if self.down:
            raise StorageError("503")
        return None if self.etag is None else BlobProps(self.etag, 10, "", self.modified)

    def delete(self, path: str) -> None:
        if self.delete_fails:
            raise StorageError("503")
        self.deleted.append(path)

    # scanner
    def get_scan_result(self, path: str) -> ScanResult | None:
        if self.down:
            raise StorageError("503")
        return self.verdict

    @property
    def ports(self) -> Ports:
        return Ports(
            identity=cast(Any, None), storage=cast(Any, self), scan=self, scan_log=self if self.log_on else None
        )


def verdict(kind: str, at: datetime | None = None) -> ScanResult:
    r = parse_scan_tags(OBSERVED[kind])
    assert r is not None
    return ScanResult(r.verdict, r.code, at or r.scanned_at)


def make(state: FileState = FileState.PENDING_SCAN, deadline_in: float = 60) -> FileRecord:
    fid = new_id()
    with SessionLocal() as db:
        rec = FileRecord(
            id=fid,
            tenant_id="acme",
            uploader_id="ana",
            idempotency_key=str(uuid.uuid4()),
            purpose="general",
            module="presupuestos",
            original_name="budget.pdf",
            blob_path=f"acme/{fid}",
            state=state.value,
            etag="e1",
            size_bytes=10,
            scan_deadline_at=utcnow() + timedelta(seconds=deadline_in),
        )
        db.add(rec)
        db.commit()
    return rec


def sync(rec: FileRecord, s: Script) -> FileRecord:
    with SessionLocal() as db:
        f = db.get(FileRecord, rec.id)
        assert f is not None
        service.sync_status(db, f, s.ports)
        db.refresh(f)
        db.expunge(f)
        return f


def test_no_verdict_yet_keeps_waiting() -> None:
    f = sync(make(), Script())
    assert f.state == "PENDING_SCAN"


def test_clean_verdict_makes_the_file_usable() -> None:
    s = Script()
    s.verdict = verdict("clean")
    f = sync(make(), s)
    assert f.state == "CLEAN" and f.scan_result == "CLEAN" and f.scanned_at is not None
    assert s.deleted == []


def test_malicious_verdict_blocks_and_deletes_the_content() -> None:
    s = Script()
    s.verdict = verdict("malicious")
    rec = make()
    f = sync(rec, s)
    assert (f.state, f.state_reason, f.deletion_state) == ("MALICIOUS", "FILE_REJECTED", "DONE")
    assert s.deleted == [rec.blob_path]


def test_password_protected_verdict_ends_rejected_and_deletes_the_content() -> None:
    s = Script()
    s.verdict = verdict("password")
    rec = make()
    f = sync(rec, s)
    assert (f.state, f.state_reason, f.deletion_state) == ("REJECTED", "ENCRYPTED_ARCHIVE", "DONE")
    assert f.scan_result == "ENCRYPTED_ARCHIVE(SAM259210)" and s.deleted == [rec.blob_path]


def test_delete_failure_after_a_verdict_is_retried_by_reconcile() -> None:
    s = Script()
    s.verdict = verdict("malicious")
    s.delete_fails = True
    f = sync(make(), s)
    assert f.state == "MALICIOUS" and f.deletion_state == DeletionState.FAILED.value
    s.delete_fails = False
    with SessionLocal() as db:
        service.reconcile(db, s.ports)
        row = db.get(FileRecord, f.id)
        assert row is not None
        db.refresh(row)
        assert row.deletion_state == "DONE"


def test_an_unscannable_result_waits_then_needs_review() -> None:
    s = Script()
    s.verdict = ScanResult(Verdict.NOT_SCANNED, "SAM100001", T0 + timedelta(seconds=5))
    assert sync(make(deadline_in=60), s).state == "PENDING_SCAN"  # still inside the wait
    f = sync(make(deadline_in=-1), s)
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "SCAN_NOT_COMPLETED")
    assert f.scan_result == "NOT_SCANNED(SAM100001)"
    assert s.deleted == []  # never deleted automatically


def test_an_unknown_value_is_never_clean() -> None:
    s = Script()
    s.verdict = ScanResult(Verdict.UNKNOWN, None, T0 + timedelta(seconds=5))
    f = sync(make(deadline_in=-1), s)
    assert f.state == "SCAN_REVIEW_REQUIRED"


def test_no_verdict_after_the_wait_needs_review() -> None:
    f = sync(make(deadline_in=-1), Script())
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "SCAN_TIMEOUT")


def test_late_clean_resolves_a_file_waiting_for_review() -> None:
    f = sync(make(deadline_in=-1), Script())
    assert f.state == "SCAN_REVIEW_REQUIRED"
    s = Script()
    s.verdict = verdict("clean")
    assert sync(f, s).state == "CLEAN"


def test_late_malicious_resolves_a_file_waiting_for_review() -> None:
    f = sync(make(deadline_in=-1), Script())
    s = Script()
    s.verdict = verdict("malicious")
    f2 = sync(f, s)
    assert f2.state == "MALICIOUS" and s.deleted == [f.blob_path]


def test_review_with_no_new_verdict_stays_put() -> None:
    f = sync(make(FileState.SCAN_REVIEW_REQUIRED, deadline_in=-1), Script())
    assert f.state == "SCAN_REVIEW_REQUIRED"


def test_a_verdict_from_before_the_last_write_is_ignored() -> None:
    s = Script(modified=T0 + timedelta(minutes=5))  # blob rewritten after the scan
    s.verdict = verdict("clean")
    f = sync(make(), s)
    assert f.state == "PENDING_SCAN"
    f = sync(make(deadline_in=-1), s)
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "SCAN_TIMEOUT")


@pytest.mark.parametrize("state", [FileState.PENDING_SCAN, FileState.SCAN_REVIEW_REQUIRED, FileState.CLEAN])
@pytest.mark.parametrize("change", ["other_etag", "gone"])
def test_changed_or_missing_content_blocks_the_file(state: FileState, change: str) -> None:
    s = Script(etag="different" if change == "other_etag" else "e1")
    if change == "gone":
        s.etag = None
    s.verdict = verdict("clean")
    f = sync(make(state), s)
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "CONTENT_MISMATCH")
    with SessionLocal() as db:
        incidents = db.scalars(select(AuditLog).where(AuditLog.file_id == f.id, AuditLog.action == "INCIDENT")).all()
        assert len(incidents) == 1


@pytest.mark.parametrize("state", [FileState.PENDING_SCAN, FileState.SCAN_REVIEW_REQUIRED, FileState.CLEAN])
def test_a_storage_outage_is_not_a_content_mismatch(state: FileState) -> None:
    s = Script()
    s.down = True
    s.verdict = verdict("malicious")
    rec = make(state, deadline_in=-1)
    f = sync(rec, s)
    assert f.state == state.value and f.state_reason is None  # untouched, even past the deadline
    s.down = False
    s.verdict = verdict("clean")
    assert sync(f, s).state == ("CLEAN")  # recovers on the next sync


def test_an_outage_only_while_reading_the_verdict_changes_nothing() -> None:
    class FlakyScan(Script):
        def get_properties(self, path: str) -> BlobProps | None:
            return BlobProps("e1", 10, "", T0)

    s = FlakyScan()
    s.down = True
    assert sync(make(deadline_in=-1), s).state == "PENDING_SCAN"


def test_a_clean_file_with_untouched_content_stays_clean_and_is_not_rescanned() -> None:
    s = Script()
    rec = make(FileState.CLEAN)
    f = sync(rec, s)
    assert f.state == "CLEAN" and f.revision == rec.revision


@pytest.mark.parametrize(
    "state", [FileState.UPLOADING, FileState.UPLOAD_FAILED, FileState.MALICIOUS, FileState.REJECTED]
)
def test_final_and_in_transfer_states_are_not_touched(state: FileState) -> None:
    s = Script()
    s.verdict = verdict("clean")
    assert sync(make(state), s).state == state.value


def test_two_replicas_make_one_transition() -> None:
    s = Script()
    s.verdict = verdict("malicious")
    rec = make()
    barrier = threading.Barrier(2)
    seen: list[str] = []

    class Slow(Script):
        def get_scan_result(self, path: str) -> ScanResult | None:
            barrier.wait(timeout=10)  # both replicas have read the same row before either writes
            return s.verdict

    slow = Slow()

    def replica() -> None:
        with SessionLocal() as db:
            f = db.get(FileRecord, rec.id)
            assert f is not None
            service.sync_status(db, f, slow.ports)
            seen.append(f.state)

    threads = [threading.Thread(target=replica) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert seen == ["MALICIOUS", "MALICIOUS"]
    with SessionLocal() as db:
        changes = db.scalars(
            select(AuditLog).where(AuditLog.file_id == rec.id, AuditLog.action == "STATE_CHANGE")
        ).all()
        assert len(changes) == 1
        assert db.get(FileRecord, rec.id).revision == rec.revision + 1  # type: ignore[union-attr]


# ------------------------------------------------------------------------------------------------ through the API
def test_a_protected_file_ends_rejected_through_the_api(client: TestClient) -> None:
    fid = upload(client, ANA, "protected.txt", b"pretend this is an encrypted 7z").json()["file_id"]
    s = wait_for_state(client, ANA, fid, "REJECTED")
    assert s["state"] == "REJECTED" and not s["usable"] and s["reason"] == "ENCRYPTED_ARCHIVE"


def test_clean_files_keep_working_through_the_api(client: TestClient) -> None:
    fid = upload(client, ANA, "ok.txt", b"fine").json()["file_id"]
    assert wait_for_state(client, ANA, fid, "CLEAN")["usable"]
    assert status(client, ANA, fid)["state"] == "CLEAN"


def test_an_outage_during_status_polling_does_not_block_the_file(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    fid = upload(client, ANA, "ok2.txt", b"fine").json()["file_id"]
    ports: Any = client.app.state.ports  # type: ignore[attr-defined]

    def down(path: str) -> None:
        raise StorageError("503")

    with monkeypatch.context() as m:
        m.setattr(ports.storage, "get_properties", down)
        for _ in range(5):
            assert status(client, ANA, fid)["state"] == "PENDING_SCAN"
    assert wait_for_state(client, ANA, fid, "CLEAN")["state"] == "CLEAN"
