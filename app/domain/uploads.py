"""Upload orchestration (story 08): safe retries, one row per idempotency key, clean failure handling.

Order of events for a new upload: (1) the request is validated, (2) the row is inserted as UPLOADING (the unique key is
the lock between replicas), (3) the bytes stream to storage, (4) the row becomes PENDING_SCAN. A failure after (2) marks
the row UPLOAD_FAILED and cleans the blob; if the cleanup itself fails the deletion is left PENDING for the reconcile
job.

Retries with the same Idempotency-Key:
- same name, purpose, module AND same content, upload finished -> same file_id, no second transfer
- same key but anything different                               -> 409 IDEMPOTENCY_KEY_REUSED
- first attempt still running (younger than the transfer timeout) -> 409 UPLOAD_IN_PROGRESS
- first attempt failed, or died without finishing (older than the transfer timeout) -> the same row is restarted
"""

import hashlib
from datetime import timedelta
from typing import BinaryIO, NoReturn

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config

from . import service
from .errors import ApiError
from .identity import Identity
from .models import DeletionState, FileRecord, FileState, new_id, utcnow
from .ports import LimitExceeded, Ports

CHUNK = 1024 * 1024


def content_identity(src: BinaryIO) -> tuple[str, int]:
    """SHA-256 and size of the incoming file, leaving the stream at the start."""
    digest, size = hashlib.sha256(), 0
    src.seek(0)
    while chunk := src.read(CHUNK):
        digest.update(chunk)
        size += len(chunk)
    src.seek(0)
    return digest.hexdigest(), size


def _find(db: Session, ident: Identity, key: str) -> FileRecord | None:
    return db.scalar(
        select(FileRecord).where(
            FileRecord.tenant_id == ident.tenant_id,
            FileRecord.uploader_id == ident.user_id,
            FileRecord.idempotency_key == key,
        )
    )


def _restart(db: Session, f: FileRecord, ident: Identity, corr: str | None) -> bool:
    """Back to UPLOADING on the same row and blob path. Conditional on the revision: one retry wins."""
    res = db.execute(
        update(FileRecord)
        .where(FileRecord.id == f.id, FileRecord.tenant_id == f.tenant_id, FileRecord.revision == f.revision)
        .values(
            state=FileState.UPLOADING.value,
            state_reason=None,
            size_bytes=None,
            sha256=None,
            etag=None,
            scan_result=None,
            scan_deadline_at=None,
            scanned_at=None,
            deletion_state=DeletionState.NONE.value,
            revision=f.revision + 1,
            updated_at=utcnow(),
        )
    )
    if res.rowcount == 0:  # type: ignore[attr-defined]
        db.rollback()
        return False
    service.audit(db, ident, f.tenant_id, f.id, "UPLOAD_RESTART", detail=f"from {f.state}", correlation_id=corr)
    db.commit()
    db.refresh(f)
    return True


def claim(
    db: Session,
    ports: Ports,
    ident: Identity,
    *,
    key: str,
    name: str,
    purpose: str,
    module: str,
    content_type: str | None,
    src: BinaryIO,
    corr: str,
) -> tuple[FileRecord, bool]:
    """Find or create the row for this key. Returns (row, True) when the caller must now upload the bytes."""
    existing = _find(db, ident, key)
    if existing is None:
        file_id = new_id()
        rec = FileRecord(
            id=file_id,
            tenant_id=ident.tenant_id,
            uploader_id=ident.user_id,
            idempotency_key=key,
            purpose=purpose,
            module=module,
            original_name=name,
            declared_content_type=content_type,
            blob_path=f"{ident.tenant_id}/{file_id}",
            state=FileState.UPLOADING.value,
        )
        db.add(rec)
        try:
            db.commit()  # insert before touching storage; the unique key is the lock
            return rec, True
        except IntegrityError:
            db.rollback()
            existing = _find(db, ident, key)
            if existing is None:  # unique violation without a matching row: not an idempotent retry
                raise
    if (existing.original_name, existing.purpose, existing.module) != (name, purpose, module):
        raise ApiError("IDEMPOTENCY_KEY_REUSED")

    state = FileState(existing.state)
    abandoned = utcnow() - existing.updated_at > timedelta(seconds=config.UPLOAD_TRANSFER_TIMEOUT_SECONDS)
    if state is FileState.UPLOAD_FAILED or (state is FileState.UPLOADING and abandoned):
        if not _restart(db, existing, ident, corr):
            raise ApiError("UPLOAD_IN_PROGRESS")
        return existing, True
    if state is FileState.UPLOADING:
        raise ApiError("UPLOAD_IN_PROGRESS")

    digest, size = content_identity(src)
    if existing.sha256 != digest or existing.size_bytes != size:
        raise ApiError("IDEMPOTENCY_KEY_REUSED")
    return existing, False


def _fail(
    db: Session, ports: Ports, ident: Identity, rec: FileRecord, corr: str, code: str, **params: object
) -> NoReturn:
    try:
        ports.storage.delete(rec.blob_path)
        rec.deletion_state = DeletionState.DONE.value
    except Exception:  # storage down: the reconcile job retries the deletion
        rec.deletion_state = DeletionState.PENDING.value
    rec.state, rec.state_reason, rec.revision = FileState.UPLOAD_FAILED.value, code, rec.revision + 1
    service.audit(db, ident, rec.tenant_id, rec.id, "UPLOAD", "error", code, corr)
    db.commit()
    raise ApiError(code, **params)


def store(
    db: Session, ports: Ports, ident: Identity, rec: FileRecord, src: BinaryIO, ext: str, limit: int, corr: str
) -> FileRecord:
    try:
        ports.storage.delete(rec.blob_path)  # leftovers from a dead first attempt; writes never overwrite
        props = ports.storage.write_stream(rec.blob_path, src, limit, original_name=rec.original_name)
    except LimitExceeded:
        _fail(db, ports, ident, rec, corr, "FILE_TOO_LARGE", limit_mb=limit // config.MB)
    except Exception:
        _fail(db, ports, ident, rec, corr, "STORAGE_ERROR")

    try:
        with ports.storage.open_binary(rec.blob_path) as stored:
            encrypted = service.has_encrypted_archive(stored, ext)
    except Exception:
        _fail(db, ports, ident, rec, corr, "STORAGE_ERROR")
    if encrypted:
        _fail(db, ports, ident, rec, corr, "ENCRYPTED_ARCHIVE")

    rec.size_bytes, rec.sha256, rec.etag = props.size, props.sha256, props.etag
    rec.state, rec.state_reason, rec.revision = FileState.PENDING_SCAN.value, None, rec.revision + 1
    rec.scan_deadline_at = utcnow() + timedelta(seconds=config.SCAN_WAIT_SECONDS)
    service.audit(
        db,
        ident,
        rec.tenant_id,
        rec.id,
        "UPLOAD",
        detail=f"purpose={rec.purpose} size={props.size}",
        correlation_id=corr,
    )
    db.commit()
    return rec
