import os
import re
import uuid
from datetime import timedelta
from pathlib import PurePosixPath
from typing import NoReturn

from fastapi import APIRouter, Depends, File, Form, Header, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config
from app.db import get_db
from app.domain import service
from app.domain.errors import ApiError
from app.domain.identity import Identity
from app.domain.models import AuditLog, FileRecord, FileState, new_id, utcnow
from app.domain.ports import LimitExceeded, Ports

from .deps import current_identity, get_ports

router = APIRouter(prefix="/api/v1/files", tags=["files"])


class StatusOut(BaseModel):
    file_id: str
    state: str
    usable: bool
    reason: str


class VerifyIn(BaseModel):
    file_ids: list[str]


class VerifyOut(BaseModel):
    all_usable: bool
    files: list[StatusOut]


def _status(f: FileRecord) -> StatusOut:
    state = FileState(f.state)
    return StatusOut(
        file_id=f.id, state=f.state, usable=service.is_usable(f), reason=f.state_reason or service.USABLE_REASON[state]
    )


def _sanitize(name: str) -> str:
    base = PurePosixPath(name.replace("\\", "/")).name
    return re.sub(r"[^\w.\- ]", "_", base)[:255] or "file"


@router.post("", status_code=202, response_model=StatusOut)
def upload(
    file: UploadFile = File(...),
    purpose: str = Form("general"),
    module: str | None = Form(None),
    idempotency_key: str | None = Header(default=None),
    x_correlation_id: str | None = Header(default=None),
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StatusOut:
    corr = x_correlation_id or str(uuid.uuid4())
    if not idempotency_key:
        raise ApiError(400, "IDEMPOTENCY_KEY_MISSING", "Idempotency-Key header is required.")
    if purpose not in config.PURPOSE_LIMITS:
        raise ApiError(400, "PURPOSE_UNKNOWN", f"Unknown purpose. Allowed: {', '.join(config.PURPOSE_LIMITS)}.")
    name = _sanitize(file.filename or "file")
    ext = os.path.splitext(name)[1].lower()
    if ext not in config.ALLOWED_EXTENSIONS:
        raise ApiError(415, "EXTENSION_NOT_ALLOWED", f"Extension '{ext}' is not allowed.")

    # Idempotent retry: same key, same user -> same file_id, no new transfer (US-02)
    existing = db.scalar(
        select(FileRecord).where(
            FileRecord.tenant_id == ident.tenant_id,
            FileRecord.uploader_id == ident.user_id,
            FileRecord.idempotency_key == idempotency_key,
        )
    )
    if existing:
        return _existing_or_conflict(existing, name, purpose)

    file_id = new_id()
    rec = FileRecord(
        id=file_id,
        tenant_id=ident.tenant_id,
        uploader_id=ident.user_id,
        idempotency_key=idempotency_key,
        purpose=purpose,
        module=module,
        original_name=name,
        declared_content_type=file.content_type,
        blob_path=f"{ident.tenant_id}/{file_id}",
        state=FileState.UPLOADING.value,
    )
    db.add(rec)
    try:
        db.commit()  # insert before touching Blob; the unique key is the lock
    except IntegrityError:
        db.rollback()
        existing = db.scalar(
            select(FileRecord).where(
                FileRecord.tenant_id == ident.tenant_id,
                FileRecord.uploader_id == ident.user_id,
                FileRecord.idempotency_key == idempotency_key,
            )
        )
        if existing is None:  # unique violation without a matching row: not an idempotent retry
            raise
        return _existing_or_conflict(existing, name, purpose)

    def fail(status: int, code: str, message: str) -> NoReturn:
        ports.storage.delete(rec.blob_path)
        rec.state, rec.state_reason, rec.revision = FileState.UPLOAD_FAILED.value, code, rec.revision + 1
        service.audit(db, ident, rec.tenant_id, rec.id, "UPLOAD", "error", code, corr)
        db.commit()
        raise ApiError(status, code, message)

    limit = config.PURPOSE_LIMITS[purpose]
    try:
        props = ports.storage.write_stream(rec.blob_path, file.file, limit, original_name=name)
    except LimitExceeded:
        fail(413, "FILE_TOO_LARGE", f"File exceeds the {limit // config.MB} MB limit for '{purpose}'.")
    except Exception:
        fail(500, "STORAGE_ERROR", "Could not store the file.")

    with ports.storage.open_binary(rec.blob_path) as stored:
        encrypted = service.has_encrypted_archive(stored, ext)
    if encrypted:
        fail(422, "ENCRYPTED_ARCHIVE", "Password-protected archives are not accepted.")

    rec.size_bytes, rec.sha256, rec.etag = props.size, props.sha256, props.etag
    rec.state, rec.revision = FileState.PENDING_SCAN.value, rec.revision + 1
    rec.scan_deadline_at = utcnow() + timedelta(seconds=config.SCAN_WAIT_SECONDS)
    service.audit(
        db, ident, rec.tenant_id, rec.id, "UPLOAD", detail=f"purpose={purpose} size={props.size}", correlation_id=corr
    )
    db.commit()
    return _status(rec)


def _existing_or_conflict(existing: FileRecord, name: str, purpose: str) -> StatusOut:
    if existing.original_name != name or existing.purpose != purpose:
        raise ApiError(409, "IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key was used for a different upload.")
    return _status(existing)


@router.get("/{file_id}/status", response_model=StatusOut)
def get_status(
    file_id: str,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StatusOut:
    f = service.load_file(db, ident, file_id)
    return _status(service.sync_status(db, f, ports))


@router.post("/verify", response_model=VerifyOut)
def verify(
    body: VerifyIn,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> VerifyOut:
    ids = list(dict.fromkeys(body.file_ids))
    if not ids:
        raise ApiError(400, "VERIFY_EMPTY", "file_ids must not be empty.")
    if len(ids) > config.MAX_VERIFY_REFS:
        raise ApiError(400, "VERIFY_TOO_MANY", f"At most {config.MAX_VERIFY_REFS} references per call.")
    rows = {
        f.id: f
        for f in db.scalars(select(FileRecord).where(FileRecord.tenant_id == ident.tenant_id, FileRecord.id.in_(ids)))
    }
    out: list[StatusOut] = []
    for fid in ids:
        f = rows.get(fid)
        if f is None or not service.can_access(ident, f):
            out.append(StatusOut(file_id=fid, state="UNKNOWN", usable=False, reason="FILE_NOT_FOUND"))
            continue
        out.append(_status(service.sync_status(db, f, ports)))
    return VerifyOut(all_usable=all(o.usable for o in out), files=out)


@router.get("/{file_id}/download")
def download(
    file_id: str,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StreamingResponse:
    f = service.load_file(db, ident, file_id)
    f = service.sync_status(db, f, ports)
    if not service.is_usable(f):
        raise ApiError(409, "FILE_NOT_USABLE", f"File is not available: {_status(f).reason}.")
    stream = ports.storage.open_if_etag(f.blob_path, f.etag or "")
    if stream is None:
        service.audit(db, None, f.tenant_id, f.id, "INCIDENT", "error", "ETAG_MISMATCH_ON_DOWNLOAD")
        db.commit()
        raise ApiError(409, "CONTENT_CHANGED", "File content could not be verified.")
    service.audit(db, ident, f.tenant_id, f.id, "DOWNLOAD")
    db.commit()
    return StreamingResponse(
        stream,
        media_type=f.declared_content_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{f.original_name}"',
            "Content-Length": str(f.size_bytes),
        },
    )


@router.get("/{file_id}/audit")
def file_audit(
    file_id: str, ident: Identity = Depends(current_identity), db: Session = Depends(get_db)
) -> list[dict[str, object]]:
    """Auditor view (US-19). Not in the plan's endpoint list; handy for the demo."""
    if not (ident.roles & config.ROLES_CAN_READ_AUDIT):
        raise ApiError(403, "FORBIDDEN", "Auditor role required.")
    rows = db.scalars(
        select(AuditLog).where(AuditLog.tenant_id == ident.tenant_id, AuditLog.file_id == file_id).order_by(AuditLog.id)
    ).all()
    return [
        {
            "at": r.created_at,
            "actor": r.actor_id,
            "action": r.action,
            "result": r.result,
            "detail": r.detail,
            "correlation_id": r.correlation_id,
        }
        for r in rows
    ]
