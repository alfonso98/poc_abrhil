"""Business rules: access, state machine, status sync, audit."""

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import config
from app.observability import emit

from .errors import ApiError
from .grants import NO_GRANTS, GrantScope, scope_for
from .identity import Identity
from .models import AuditLog, DeletionState, FileRecord, FileState, utcnow
from .ports import Ports, ScanLogError, StorageError
from .scan import ScanLogEntry, Verdict, is_stale

log = logging.getLogger(__name__)

USABLE_REASON = {
    FileState.CLEAN: "OK",
    FileState.UPLOADING: "UPLOAD_IN_PROGRESS",
    FileState.PENDING_SCAN: "SCAN_PENDING",
    FileState.SCAN_REVIEW_REQUIRED: "SCAN_REVIEW_REQUIRED",
    FileState.MALICIOUS: "FILE_REJECTED",
    FileState.UPLOAD_FAILED: "UPLOAD_FAILED",
    FileState.REJECTED: "FILE_REJECTED",  # state_reason carries the specific reason, e.g. ENCRYPTED_ARCHIVE
}


def audit(
    db: Session,
    ident: Identity | None,
    tenant_id: str,
    file_id: str | None,
    action: str,
    result: str = "ok",
    detail: str | None = None,
    correlation_id: str | None = None,
) -> None:
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            file_id=file_id if file_id is None or len(file_id) <= 36 else None,  # ids come from callers: never overflow
            actor_id=ident.user_id if ident else "system",
            action=action,
            result=result,
            detail=detail,
            correlation_id=correlation_id,
        )
    )
    # The same fact goes to the operational log (ids and codes only; `detail` only where it is a state change or an
    # incident code, because other details can carry free text).
    emit(
        log,
        "audit",
        level=logging.WARNING if action == "INCIDENT" else logging.INFO,
        action=action,
        result=result,
        file_id=file_id,
        tenant_id=tenant_id,
        reason=detail if action in ("STATE_CHANGE", "INCIDENT") else None,
    )


def can_access(ident: Identity, f: FileRecord, grants: GrantScope = NO_GRANTS) -> bool:
    """Who may open a file. The tenant is always enforced, then:

    - the uploader: always, whatever the role
    - admin: every file of the tenant
    - approver: only what an active grant covers (`grants`, loaded once with `grants.scope_for`)
    - user: nothing of other people's
    A grant never skips the scan: callers still require the file to be CLEAN.
    """
    if f.tenant_id != ident.tenant_id or f.tenant_id not in ident.allowed_tenants:
        return False
    return f.uploader_id == ident.user_id or ident.role == "admin" or (ident.role == "approver" and grants.covers(f.id))


def load_file(db: Session, ident: Identity, file_id: str, correlation_id: str | None = None) -> FileRecord:
    """Tenant filter on every query. Unknown and forbidden look the same to the caller."""
    f = db.scalar(select(FileRecord).where(FileRecord.id == file_id, FileRecord.tenant_id == ident.tenant_id))
    if f is None or not can_access(ident, f, scope_for(db, ident)):
        audit(db, ident, ident.tenant_id, file_id, "ACCESS", "denied", correlation_id=correlation_id)
        db.commit()
        raise ApiError("FILE_NOT_FOUND")
    return f


def is_usable(f: FileRecord) -> bool:
    return f.state == FileState.CLEAN.value


def _transition(
    db: Session,
    f: FileRecord,
    new_state: FileState,
    reason: str,
    scan_result: str | None,
    correlation_id: str | None,
    delete: bool = False,
) -> bool:
    """Conditional update on revision: if another replica changed the row, do nothing (US-10, plan phase 4)."""
    previous = f.state
    values: dict[str, Any] = {
        "state": new_state.value,
        "state_reason": reason,
        "scan_result": scan_result,
        "revision": f.revision + 1,
        "updated_at": utcnow(),
    }
    if new_state in (FileState.CLEAN, FileState.MALICIOUS):
        values["scanned_at"] = utcnow()
    if delete:
        values["deletion_state"] = DeletionState.PENDING.value
    res: Any = db.execute(
        update(FileRecord)
        .where(FileRecord.id == f.id, FileRecord.tenant_id == f.tenant_id, FileRecord.revision == f.revision)
        .values(**values)
    )
    if res.rowcount == 0:
        db.rollback()
        db.refresh(f)
        return False
    audit(
        db,
        None,
        f.tenant_id,
        f.id,
        "STATE_CHANGE",
        detail=f"{f.state}->{new_state.value} ({reason})",
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(f)
    if new_state in (FileState.CLEAN, FileState.MALICIOUS, FileState.REJECTED):
        emit(
            log,
            "verdict",
            file_id=f.id,
            tenant_id=f.tenant_id,
            state_from=previous,
            state_to=new_state.value,
            reason=reason,
            verdict_seconds=round((utcnow() - f.created_at).total_seconds(), 1),
        )
    return True


def sync_status(db: Session, f: FileRecord, ports: Ports, correlation_id: str | None = None) -> FileRecord:
    return sync_status_checked(db, f, ports, correlation_id)[0]


def sync_status_checked(
    db: Session, f: FileRecord, ports: Ports, correlation_id: str | None = None
) -> tuple[FileRecord, bool]:
    """Status sync (plan: 'Scan and status flow'). Called by status, verify and the reconcile job.

    Transitions (each is a conditional update on `revision`, so two replicas make it once):
      waiting + content changed or gone       -> SCAN_REVIEW_REQUIRED (CONTENT_MISMATCH)
      waiting + fresh "No threats found"      -> CLEAN (also a late clean)
      waiting + fresh "Malicious"             -> MALICIOUS, content deleted (also late)
      waiting + password protected (SAM259210)-> REJECTED (ENCRYPTED_ARCHIVE), content deleted
      PENDING_SCAN, no usable verdict, wait over -> SCAN_REVIEW_REQUIRED (SCAN_TIMEOUT / SCAN_NOT_COMPLETED)
      CLEAN + content changed or gone         -> SCAN_REVIEW_REQUIRED (CONTENT_MISMATCH)
    "waiting" = PENDING_SCAN or SCAN_REVIEW_REQUIRED.
    With the scan log on, "fresh No threats found" also needs a log row for this blob and ETag saying clean:
      tag clean + log clean                   -> CLEAN
      tag clean + log malicious               -> MALICIOUS (incident); other or mixed rows -> SCAN_REVIEW_REQUIRED
      tag clean + no log row, wait over       -> SCAN_REVIEW_REQUIRED (SCAN_LOG_MISSING); log unreadable -> no change
      no usable tag + log malicious           -> MALICIOUS (incident); the tag cannot hide malware
    A storage outage changes nothing: it is not a verdict and not a content change.
    Returns the file and whether every source this file needs could be read. False means "could not confirm right now":
    the state is unchanged, and a consumer must not treat a CLEAN file as confirmed (verify, story 13).
    """
    waiting = f.state in (FileState.PENDING_SCAN.value, FileState.SCAN_REVIEW_REQUIRED.value)
    if not waiting and f.state != FileState.CLEAN.value:
        return f, True

    try:
        props = ports.storage.get_properties(f.blob_path)
    except StorageError as e:
        emit(
            log,
            "storage_error",
            level=logging.WARNING,
            file_id=f.id,
            tenant_id=f.tenant_id,
            code="STORAGE_UNREACHABLE",
            exception_type=type(e).__name__,
        )
        return f, False
    if props is None or props.etag != f.etag:
        # content missing or changed since upload: block, log incident
        audit(db, None, f.tenant_id, f.id, "INCIDENT", "error", "ETAG_MISMATCH", correlation_id)
        _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, "CONTENT_MISMATCH", None, correlation_id)
        return f, True
    if not waiting:
        return f, True  # CLEAN and untouched

    try:
        result = ports.scan.get_scan_result(f.blob_path)
    except StorageError as e:
        emit(
            log,
            "storage_error",
            level=logging.WARNING,
            file_id=f.id,
            tenant_id=f.tenant_id,
            code="SCAN_RESULT_UNREADABLE",
            exception_type=type(e).__name__,
        )
        return f, False
    if result is not None and is_stale(result, props.last_modified):
        result = None  # verdict about an older version of the blob: same as no verdict yet

    # Second source: Defender's own log, for exactly the blob version we stored. None = not asked or unreachable.
    entries = _log_entries(ports, f) if ports.scan_log is not None else None
    if ports.scan_log is not None and entries is None and result is not None and result.verdict == Verdict.CLEAN:
        return f, False  # clean tag but the log cannot be read: wait, never decide on the tag alone
    seen = {e.result.verdict for e in entries or []}

    if result is not None and result.verdict == Verdict.CLEAN:
        if ports.scan_log is None or seen == {Verdict.CLEAN}:
            _transition(db, f, FileState.CLEAN, "OK", result.label, correlation_id)
        elif Verdict.MALICIOUS in seen:
            _incident(db, f, "SCAN_SOURCES_DISAGREE", "tag clean, log malicious", correlation_id)
            _block(db, f, ports, FileState.MALICIOUS, "FILE_REJECTED", "MALICIOUS(log)", correlation_id)
        elif seen:  # a log row that is neither clean nor malicious, or rows that contradict each other
            _incident(db, f, "SCAN_SOURCES_DISAGREE", "tag clean, log " + "/".join(sorted(seen)), correlation_id)
            _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, "SCAN_SOURCES_DISAGREE", result.label, correlation_id)
        elif _wait_is_over(f):
            _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, "SCAN_LOG_MISSING", result.label, correlation_id)
        # else: the log row has not arrived yet, keep waiting
    elif result is not None and result.verdict == Verdict.MALICIOUS:
        if Verdict.CLEAN in seen:
            _incident(db, f, "SCAN_SOURCES_DISAGREE", "tag malicious, log clean", correlation_id)
        _block(db, f, ports, FileState.MALICIOUS, "FILE_REJECTED", result.label, correlation_id)
    elif result is not None and result.verdict == Verdict.ENCRYPTED_ARCHIVE:
        _block(db, f, ports, FileState.REJECTED, "ENCRYPTED_ARCHIVE", result.label, correlation_id)
    elif Verdict.MALICIOUS in seen:
        # no usable tag (missing, deleted or stale) but the log says malicious: the log wins, tags cannot hide malware
        _incident(db, f, "SCAN_SOURCES_DISAGREE", "no usable tag, log malicious", correlation_id)
        _block(db, f, ports, FileState.MALICIOUS, "FILE_REJECTED", "MALICIOUS(log)", correlation_id)
    elif f.state == FileState.PENDING_SCAN.value and _wait_is_over(f):
        # wait expired: blocked, never deleted automatically, a late result can still resolve it (VA-12)
        reason = "SCAN_TIMEOUT" if result is None else "SCAN_NOT_COMPLETED"  # scanner answered, but with no verdict
        _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, reason, result.label if result else None, correlation_id)
    return f, True


def _wait_is_over(f: FileRecord) -> bool:
    return bool(f.state == FileState.PENDING_SCAN.value and f.scan_deadline_at and utcnow() > f.scan_deadline_at)


def _log_entries(ports: Ports, f: FileRecord) -> list[ScanLogEntry] | None:
    assert ports.scan_log is not None and f.etag is not None
    try:
        return ports.scan_log.find_scans(f.blob_path, f.etag)
    except ScanLogError as e:
        log.warning("scan log unreadable for file %s: %s", f.id, type(e).__name__)
        return None


def _incident(db: Session, f: FileRecord, code: str, detail: str, correlation_id: str | None) -> None:
    audit(db, None, f.tenant_id, f.id, "INCIDENT", "error", f"{code}: {detail}", correlation_id)
    db.commit()


def _block(
    db: Session, f: FileRecord, ports: Ports, state: FileState, reason: str, label: str, correlation_id: str | None
) -> None:
    """Final blocked state, and the content goes away."""
    if _transition(db, f, state, reason, label, correlation_id, delete=True):
        delete_content(db, f, ports, correlation_id)


def block_changed_content(db: Session, f: FileRecord, correlation_id: str | None = None) -> None:
    """The bytes no longer match what was scanned (found while reading them). Block the file and record the incident."""
    audit(db, None, f.tenant_id, f.id, "INCIDENT", "error", "ETAG_MISMATCH_ON_DOWNLOAD", correlation_id)
    db.commit()
    _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, "CONTENT_MISMATCH", None, correlation_id)


def delete_content(db: Session, f: FileRecord, ports: Ports, correlation_id: str | None = None) -> None:
    try:
        ports.storage.delete(f.blob_path)
        f.deletion_state = DeletionState.DONE.value
        audit(db, None, f.tenant_id, f.id, "CONTENT_DELETED", correlation_id=correlation_id)
    except OSError as e:
        f.deletion_state = DeletionState.FAILED.value  # reconcile retries
        audit(db, None, f.tenant_id, f.id, "CONTENT_DELETED", "error", str(e), correlation_id)
    db.commit()


def _mark_checked(db: Session, file_id: str) -> None:
    """Remember that reconcile looked at this file, so the next batch starts with the ones it has not seen for longest.

    `updated_at` is set to itself on purpose: a look is not a change, and stale-upload detection reads updated_at.
    """
    try:
        db.execute(
            update(FileRecord)
            .where(FileRecord.id == file_id)
            .values(last_checked_at=utcnow(), updated_at=FileRecord.updated_at)
        )
        db.commit()
    except Exception:
        db.rollback()
        log.exception("reconcile could not record the check of file %s", file_id)


def _oldest_checked_first(q: Any) -> Any:
    return q.order_by(FileRecord.last_checked_at.asc().nulls_first(), FileRecord.created_at)


def reconcile(db: Session, ports: Ports, batch: int = 100, tenant_id: str | None = None) -> dict[str, int]:
    """What the CronJob runs every 5 minutes (US-11): the same sync as the status call, without anyone asking.

    - PENDING_SCAN and SCAN_REVIEW_REQUIRED files are synced, so a late verdict resolves a file with no API call.
      Files in review are checked but never deleted by this job: a person decides what happens to them.
    - Uploads stuck in UPLOADING longer than UPLOAD_TIMEOUT_SECONDS are failed and their bytes removed.
    - Deletes that did not work earlier (MALICIOUS, REJECTED, UPLOAD_FAILED files) are retried.
    Each list is cut at `batch` and taken oldest-checked first, so a backlog bigger than one batch is covered over
    several runs. One file failing never stops the rest: it is logged, counted in `errors`, and the run goes on.
    `tenant_id` limits the run to one tenant (operations and tests).
    """
    counts = {"synced": 0, "uploads_failed": 0, "deletes_retried": 0, "errors": 0}

    def scoped(q: Any) -> Any:
        return q.where(FileRecord.tenant_id == tenant_id) if tenant_id else q

    def guarded(f: FileRecord, work: Any) -> bool:
        try:
            work(f)
            return True
        except Exception as e:
            db.rollback()
            counts["errors"] += 1
            log.error("reconcile failed on file %s: %s", f.id, type(e).__name__)
            return False
        finally:
            _mark_checked(db, f.id)

    waiting = db.scalars(
        _oldest_checked_first(
            scoped(
                select(FileRecord)
                .where(FileRecord.state.in_([FileState.PENDING_SCAN.value, FileState.SCAN_REVIEW_REQUIRED.value]))
                .limit(batch)
            )
        )
    ).all()
    for f in waiting:
        if guarded(f, lambda f: sync_status(db, f, ports)):
            counts["synced"] += 1

    cutoff = utcnow() - timedelta(seconds=config.UPLOAD_TIMEOUT_SECONDS)
    stale = db.scalars(
        scoped(
            select(FileRecord)
            .where(FileRecord.state == FileState.UPLOADING.value, FileRecord.updated_at < cutoff)
            .order_by(FileRecord.updated_at)
            .limit(batch)
        )
    ).all()

    def fail_upload(f: FileRecord) -> None:
        if _transition(db, f, FileState.UPLOAD_FAILED, "UPLOAD_TIMEOUT", None, None, delete=True):
            delete_content(db, f, ports)
            counts["uploads_failed"] += 1

    for f in stale:
        guarded(f, fail_upload)

    to_delete = db.scalars(
        _oldest_checked_first(
            scoped(
                select(FileRecord)
                .where(FileRecord.deletion_state.in_([DeletionState.PENDING.value, DeletionState.FAILED.value]))
                .limit(batch)
            )
        )
    ).all()
    for f in to_delete:
        if guarded(f, lambda f: delete_content(db, f, ports)):
            counts["deletes_retried"] += 1
    return counts
