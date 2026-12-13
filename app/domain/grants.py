"""Access grants (story 11): what an approver may open.

Roles in short: the uploader opens their own files, an admin opens every file of the tenant, an approver opens only
what an active grant allows (one file, or every file of the tenant), a plain user opens nothing of other people's.
A grant never overrides the scan: every role still needs the file to be CLEAN (checked by the callers).
"""

import re
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .errors import ApiError
from .identity import Identity
from .models import FileGrant, FileRecord, utcnow

_USER_ID = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")  # same shape as the ids in tokens


@dataclass(frozen=True)
class GrantScope:
    """What the caller's active grants cover, loaded once per request."""

    tenant_wide: bool = False
    file_ids: frozenset[str] = frozenset()

    def covers(self, file_id: str) -> bool:
        return self.tenant_wide or file_id in self.file_ids


NO_GRANTS = GrantScope()


def _active(now: datetime) -> list[object]:
    return [FileGrant.revoked_at.is_(None), or_(FileGrant.expires_at.is_(None), FileGrant.expires_at > now)]


def scope_for(db: Session, ident: Identity) -> GrantScope:
    """Only approvers get anything from grants. Everyone else costs no query."""
    if ident.role != "approver":
        return NO_GRANTS
    rows = db.execute(
        select(FileGrant.file_id).where(
            FileGrant.tenant_id == ident.tenant_id,
            FileGrant.grantee_user_id == ident.user_id,
            *_active(utcnow()),  # type: ignore[arg-type]
        )
    ).all()
    return GrantScope(
        tenant_wide=any(r[0] is None for r in rows), file_ids=frozenset(r[0] for r in rows if r[0] is not None)
    )


def _require_admin(ident: Identity) -> None:
    if ident.role != "admin":
        raise ApiError("FORBIDDEN")


def create(
    db: Session,
    ident: Identity,
    *,
    grantee: str,
    file_id: str | None,
    expires_at: datetime | None,
    corr: str | None,
) -> FileGrant:
    _require_admin(ident)
    if not _USER_ID.match(grantee):
        raise ApiError("VALIDATION_ERROR", fields="grantee_user_id")
    if expires_at is not None and expires_at <= utcnow():
        raise ApiError("GRANT_EXPIRY_IN_PAST")
    if file_id is not None:
        exists = db.scalar(
            select(FileRecord.id).where(FileRecord.id == file_id, FileRecord.tenant_id == ident.tenant_id)
        )
        if exists is None:
            raise ApiError("FILE_NOT_FOUND")
    # An expired grant must not block a new one, so it is closed first (revoked_at is the "active" marker in the index)
    db.execute(
        update(FileGrant)
        .where(
            FileGrant.tenant_id == ident.tenant_id,
            FileGrant.grantee_user_id == grantee,
            FileGrant.file_id.is_(file_id) if file_id is None else FileGrant.file_id == file_id,
            FileGrant.revoked_at.is_(None),
            FileGrant.expires_at <= utcnow(),
        )
        .values(revoked_at=utcnow())
    )
    grant = FileGrant(
        tenant_id=ident.tenant_id,
        file_id=file_id,
        grantee_user_id=grantee,
        granted_by=ident.user_id,
        expires_at=expires_at,
    )
    db.add(grant)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ApiError("GRANT_EXISTS") from None
    from . import service  # late import: service imports this module for the access rule

    target = f"file {file_id}" if file_id else "all files of the tenant"
    service.audit(
        db,
        ident,
        ident.tenant_id,
        file_id,
        "GRANT_CREATED",
        detail=f"{grant.id} to {grantee}: {target}",
        correlation_id=corr,
    )
    db.commit()
    db.refresh(grant)
    return grant


def revoke(db: Session, ident: Identity, grant_id: str, corr: str | None) -> None:
    """Idempotent: revoking a grant that is already revoked answers the same as the first time."""
    _require_admin(ident)
    grant = db.scalar(select(FileGrant).where(FileGrant.id == grant_id, FileGrant.tenant_id == ident.tenant_id))
    if grant is None:
        raise ApiError("GRANT_NOT_FOUND")
    if grant.revoked_at is None:
        from . import service

        grant.revoked_at = utcnow()
        service.audit(
            db,
            ident,
            ident.tenant_id,
            grant.file_id,
            "GRANT_REVOKED",
            detail=f"{grant.id} from {grant.grantee_user_id}",
            correlation_id=corr,
        )
        db.commit()


def list_grants(db: Session, ident: Identity, *, grantee: str | None, include_inactive: bool) -> list[FileGrant]:
    _require_admin(ident)
    q = select(FileGrant).where(FileGrant.tenant_id == ident.tenant_id).order_by(FileGrant.created_at.desc())
    if grantee:
        q = q.where(FileGrant.grantee_user_id == grantee)
    if not include_inactive:
        q = q.where(*_active(utcnow()))  # type: ignore[arg-type]
    return list(db.scalars(q).all())
