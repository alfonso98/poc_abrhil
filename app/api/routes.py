import uuid
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, Header, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import config
from app.db import get_db
from app.domain import grants, service, uploads, validation
from app.domain.errors import ApiError
from app.domain.identity import Identity
from app.domain.models import AuditLog, FileRecord, FileState
from app.domain.ports import Ports, StorageError

from .deps import current_identity, get_ports
from .openapi import error_responses
from .verify_batch import check_files

router = APIRouter(prefix="/api/v1/files", tags=["files"])

_AUTH = ("AUTH_MISSING_TOKEN", "AUTH_INVALID_TOKEN", "TENANT_MISSING", "TENANT_MISMATCH")


class StatusOut(BaseModel):
    file_id: str
    state: FileState = Field(description="Only CLEAN means the file can be used.")
    usable: bool
    reason: str = Field(description="Stable code explaining the state, e.g. OK, SCAN_PENDING, ENCRYPTED_ARCHIVE.")


class VerifyIn(BaseModel):
    file_ids: list[str]


class VerifyItem(BaseModel):
    file_id: str
    state: FileState | Literal["UNKNOWN"] = Field(description="UNKNOWN: not found, or not yours to see.")
    usable: bool
    reason: str


class VerifyOut(BaseModel):
    all_usable: bool
    files: list[VerifyItem]


def _status(f: FileRecord) -> StatusOut:
    state = FileState(f.state)
    return StatusOut(
        file_id=f.id, state=state, usable=service.is_usable(f), reason=f.state_reason or service.USABLE_REASON[state]
    )


@router.post(
    "",
    status_code=202,
    response_model=StatusOut,
    summary="Upload a file. It is usable only when its state becomes CLEAN.",
    responses=error_responses(
        *_AUTH,
        "IDEMPOTENCY_KEY_MISSING",
        "IDEMPOTENCY_KEY_REUSED",
        "UPLOAD_IN_PROGRESS",
        "PURPOSE_NOT_ALLOWED",
        "MODULE_REQUIRED",
        "MODULE_UNKNOWN",
        "PURPOSE_UNKNOWN",
        "EXTENSION_NOT_ALLOWED",
        "FILE_TOO_LARGE",
        "EMPTY_FILE",
        "INVALID_ARCHIVE",
        "ENCRYPTED_ARCHIVE",
        "STORAGE_ERROR",
        "UPLOADS_DISABLED",
    ),
)
def upload(
    file: UploadFile = File(...),
    purpose: str = Form("general"),
    module: str | None = Form(None, description="Owner module. Required. One of: presupuestos, cursos."),
    idempotency_key: str | None = Header(default=None),
    x_correlation_id: str | None = Header(default=None),
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StatusOut:
    corr = x_correlation_id or str(uuid.uuid4())
    if not config.UPLOADS_ENABLED:
        raise ApiError("UPLOADS_DISABLED")
    if not idempotency_key:
        raise ApiError("IDEMPOTENCY_KEY_MISSING")
    if not module:
        raise ApiError("MODULE_REQUIRED", modules=", ".join(config.MODULES))
    if module not in config.MODULES:
        raise ApiError("MODULE_UNKNOWN", modules=", ".join(config.MODULES))
    if purpose not in config.PURPOSE_LIMITS:
        raise ApiError("PURPOSE_UNKNOWN", allowed=", ".join(config.PURPOSE_LIMITS))
    if purpose not in config.MODULE_PURPOSES[module]:
        raise ApiError("PURPOSE_NOT_ALLOWED", purpose=purpose, module=module)
    name = validation.sanitize_name(file.filename or "file")
    limit = config.PURPOSE_LIMITS[purpose]
    if file.size is not None and file.size > limit:  # known from the multipart parse: refuse before any row or blob
        raise ApiError("FILE_TOO_LARGE", limit_mb=limit // config.MB)

    validation.validate_upload(name, purpose, file.file)  # extension, empty file, archive structure and password
    rec, must_upload = uploads.claim(
        db,
        ports,
        ident,
        key=idempotency_key,
        name=name,
        purpose=purpose,
        module=module,
        content_type=file.content_type,
        src=file.file,
        corr=corr,
    )
    if must_upload:
        rec = uploads.store(db, ports, ident, rec, file.file, limit, corr)
    return _status(rec)


@router.get(
    "/{file_id}/status",
    response_model=StatusOut,
    summary="Current state of one file.",
    responses=error_responses(*_AUTH, "FILE_NOT_FOUND"),
)
def get_status(
    file_id: str,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StatusOut:
    f = service.load_file(db, ident, file_id)
    return _status(service.sync_status(db, f, ports))


@router.post(
    "/verify",
    response_model=VerifyOut,
    summary="Check many files at once. What a consumer backend calls before it confirms a record.",
    responses=error_responses(*_AUTH, "VERIFY_EMPTY", "VERIFY_TOO_MANY"),
)
def verify(
    body: VerifyIn,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> VerifyOut:
    ids = list(dict.fromkeys(body.file_ids))
    if not ids:
        raise ApiError("VERIFY_EMPTY")
    if len(ids) > config.MAX_VERIFY_REFS:
        raise ApiError("VERIFY_TOO_MANY", max=config.MAX_VERIFY_REFS)
    corr = str(uuid.uuid4())
    scope = grants.scope_for(db, ident)
    rows = {
        f.id: f
        for f in db.scalars(select(FileRecord).where(FileRecord.tenant_id == ident.tenant_id, FileRecord.id.in_(ids)))
    }
    allowed = [f for f in rows.values() if service.can_access(ident, f, scope)]
    checked = check_files(allowed, ports, corr)
    out: list[VerifyItem] = []
    for fid in ids:
        f = rows.get(fid)
        if f is None or fid not in checked:
            # not there, or not yours to see: the caller cannot tell which. Each one is recorded.
            service.audit(db, ident, ident.tenant_id, fid, "ACCESS", "denied", "verify", corr)
            out.append(VerifyItem(file_id=fid, state="UNKNOWN", usable=False, reason="FILE_NOT_FOUND"))
            continue
        current, confirmed = checked[fid]
        item = _status(current)
        if current.state == FileState.CLEAN.value and not confirmed:
            # Could not check the content right now (storage or scan log unreachable). A consumer is about to confirm
            # a business record on this answer, so "probably still fine" is not good enough.
            item = StatusOut(file_id=fid, state=FileState.CLEAN, usable=False, reason="STORAGE_UNAVAILABLE")
        out.append(VerifyItem(**item.model_dump()))
    db.commit()
    return VerifyOut(all_usable=all(o.usable for o in out), files=out)


@router.get(
    "/{file_id}/download",
    summary="Download a CLEAN file.",
    response_class=StreamingResponse,
    responses={
        200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}},
        **error_responses(*_AUTH, "FILE_NOT_FOUND", "FILE_NOT_USABLE", "CONTENT_CHANGED", "STORAGE_UNAVAILABLE"),
    },
)
def download(
    file_id: str,
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
    ports: Ports = Depends(get_ports),
) -> StreamingResponse:
    f = service.load_file(db, ident, file_id)
    f = service.sync_status(db, f, ports)
    if not service.is_usable(f):
        raise ApiError("FILE_NOT_USABLE", reason=_status(f).reason)
    try:
        stream = ports.storage.open_if_etag(f.blob_path, f.etag or "")
    except StorageError:
        raise ApiError("STORAGE_UNAVAILABLE") from None  # an outage is not a content change: the state stays as it is
    if stream is None:
        service.block_changed_content(db, f)
        raise ApiError("CONTENT_CHANGED")
    service.audit(db, ident, f.tenant_id, f.id, "DOWNLOAD")
    db.commit()
    return StreamingResponse(
        stream,
        # Always opaque bytes: the type the client declared at upload is not trusted, and nosniff stops the browser
        # from guessing one. Always an attachment, never shown inline.
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": content_disposition(f.original_name),
            "Content-Length": str(f.size_bytes),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


def content_disposition(name: str) -> str:
    """`attachment` with the name in two forms: a plain ASCII one for old clients and the UTF-8 one (RFC 6266)."""
    ascii_name = "".join(c if c.isascii() and c.isprintable() and c not in '"\\;' else "_" for c in name) or "file"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"


@router.get("/{file_id}/audit", include_in_schema=False)  # POC-only, not part of the MVP contract (story 04)
def file_audit(
    file_id: str, ident: Identity = Depends(current_identity), db: Session = Depends(get_db)
) -> list[dict[str, object]]:
    """Auditor view (US-19). Not in the plan's endpoint list; handy for the demo."""
    if ident.role != "admin":
        raise ApiError("FORBIDDEN")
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
