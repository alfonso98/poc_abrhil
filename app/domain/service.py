"""Business rules: access, state machine, status sync, audit."""

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import config

from .errors import ApiError
from .identity import Identity
from .models import AuditLog, DeletionState, FileRecord, FileState, utcnow
from .ports import Ports, StorageError
from .scan import Verdict, is_stale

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
            file_id=file_id,
            actor_id=ident.user_id if ident else "system",
            action=action,
            result=result,
            detail=detail,
            correlation_id=correlation_id,
        )
    )


def can_access(ident: Identity, f: FileRecord) -> bool:
    """The tenant is always enforced. The file's owner can open it; an admin can open every file of the tenant.

    Approvers see only what a grant allows. Grants arrive with story 11, so until then an approver sees nothing
    of other people's files (closed by default).
    """
    if f.tenant_id != ident.tenant_id or f.tenant_id not in ident.allowed_tenants:
        return False
    return f.uploader_id == ident.user_id or ident.role == "admin"


def load_file(db: Session, ident: Identity, file_id: str, correlation_id: str | None = None) -> FileRecord:
    """Tenant filter on every query. Unknown and forbidden look the same to the caller."""
    f = db.scalar(select(FileRecord).where(FileRecord.id == file_id, FileRecord.tenant_id == ident.tenant_id))
    if f is None or not can_access(ident, f):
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
    return True


def sync_status(db: Session, f: FileRecord, ports: Ports, correlation_id: str | None = None) -> FileRecord:
    """Status sync (plan: 'Scan and status flow'). Called by status, verify and the reconcile job.

    Transitions (each is a conditional update on `revision`, so two replicas make it once):
      waiting + content changed or gone       -> SCAN_REVIEW_REQUIRED (CONTENT_MISMATCH)
      waiting + fresh "No threats found"      -> CLEAN (also a late clean)
      waiting + fresh "Malicious"             -> MALICIOUS, content deleted (also late)
      waiting + password protected (SAM259210)-> REJECTED (ENCRYPTED_ARCHIVE), content deleted
      PENDING_SCAN, no usable verdict, wait over -> SCAN_REVIEW_REQUIRED (SCAN_TIMEOUT / SCAN_NOT_COMPLETED)
      CLEAN + content changed or gone         -> SCAN_REVIEW_REQUIRED (CONTENT_MISMATCH)
    "waiting" = PENDING_SCAN or SCAN_REVIEW_REQUIRED.
    A storage outage changes nothing: it is not a verdict and not a content change.
    """
    waiting = f.state in (FileState.PENDING_SCAN.value, FileState.SCAN_REVIEW_REQUIRED.value)
    if not waiting and f.state != FileState.CLEAN.value:
        return f

    try:
        props = ports.storage.get_properties(f.blob_path)
    except StorageError as e:
        log.warning("storage unreachable while checking file %s: %s", f.id, type(e).__name__)
        return f
    if props is None or props.etag != f.etag:
        # content missing or changed since upload: block, log incident
        audit(db, None, f.tenant_id, f.id, "INCIDENT", "error", "ETAG_MISMATCH", correlation_id)
        _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, "CONTENT_MISMATCH", None, correlation_id)
        return f
    if not waiting:
        return f  # CLEAN and untouched

    try:
        result = ports.scan.get_scan_result(f.blob_path)
    except StorageError as e:
        log.warning("scan result unreadable for file %s: %s", f.id, type(e).__name__)
        return f
    if result is not None and is_stale(result, props.last_modified):
        result = None  # verdict about an older version of the blob: same as no verdict yet

    if result is not None and result.verdict == Verdict.CLEAN:
        _transition(db, f, FileState.CLEAN, "OK", result.label, correlation_id)
    elif result is not None and result.verdict == Verdict.MALICIOUS:
        if _transition(db, f, FileState.MALICIOUS, "FILE_REJECTED", result.label, correlation_id, delete=True):
            delete_content(db, f, ports, correlation_id)
    elif result is not None and result.verdict == Verdict.ENCRYPTED_ARCHIVE:
        if _transition(db, f, FileState.REJECTED, "ENCRYPTED_ARCHIVE", result.label, correlation_id, delete=True):
            delete_content(db, f, ports, correlation_id)
    elif f.state == FileState.PENDING_SCAN.value and f.scan_deadline_at and utcnow() > f.scan_deadline_at:
        # wait expired: blocked, never deleted automatically, a late result can still resolve it (VA-12)
        reason = (
            "SCAN_TIMEOUT" if result is None else "SCAN_NOT_COMPLETED"
        )  # the scanner answered, but not with a verdict
        _transition(db, f, FileState.SCAN_REVIEW_REQUIRED, reason, result.label if result else None, correlation_id)
    return f


def delete_content(db: Session, f: FileRecord, ports: Ports, correlation_id: str | None = None) -> None:
    try:
        ports.storage.delete(f.blob_path)
        f.deletion_state = DeletionState.DONE.value
        audit(db, None, f.tenant_id, f.id, "CONTENT_DELETED", correlation_id=correlation_id)
    except OSError as e:
        f.deletion_state = DeletionState.FAILED.value  # reconcile retries
        audit(db, None, f.tenant_id, f.id, "CONTENT_DELETED", "error", str(e), correlation_id)
    db.commit()


def reconcile(db: Session, ports: Ports, batch: int = 100) -> dict[str, int]:
    """What the CronJob does every 5 minutes (US-11). Same sync routine as the status call."""
    synced = failed_uploads = deletes = 0
    pending = db.scalars(
        select(FileRecord)
        .where(FileRecord.state == FileState.PENDING_SCAN.value)
        .order_by(FileRecord.created_at)
        .limit(batch)
    ).all()
    for f in pending:
        sync_status(db, f, ports)
        synced += 1
    cutoff = utcnow() - timedelta(seconds=config.UPLOAD_TIMEOUT_SECONDS)
    stale = db.scalars(
        select(FileRecord)
        .where(FileRecord.state == FileState.UPLOADING.value, FileRecord.updated_at < cutoff)
        .limit(batch)
    ).all()
    for f in stale:
        if _transition(db, f, FileState.UPLOAD_FAILED, "UPLOAD_TIMEOUT", None, None, delete=True):
            delete_content(db, f, ports)
            failed_uploads += 1
    to_delete = db.scalars(
        select(FileRecord)
        .where(FileRecord.deletion_state.in_([DeletionState.PENDING.value, DeletionState.FAILED.value]))
        .limit(batch)
    ).all()
    for f in to_delete:
        delete_content(db, f, ports)
        deletes += 1
    return {"synced": synced, "uploads_failed": failed_uploads, "deletes_retried": deletes}
