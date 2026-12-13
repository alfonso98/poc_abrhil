"""Access grants: who besides the uploader may open which files (story 11). Admin only, one tenant per request."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.domain import grants
from app.domain.identity import Identity
from app.domain.models import FileGrant

from .deps import current_identity
from .openapi import error_responses

router = APIRouter(prefix="/api/v1/grants", tags=["grants"])

_AUTH = ("AUTH_MISSING_TOKEN", "AUTH_INVALID_TOKEN", "TENANT_MISSING", "TENANT_MISMATCH", "FORBIDDEN")


class GrantIn(BaseModel):
    grantee_user_id: str = Field(description="The user (usually an approver) who gets access.")
    file_id: str | None = Field(default=None, description="One file. Leave empty to cover every file of the tenant.")
    expires_at: datetime | None = Field(default=None, description="Optional. Empty: valid until revoked.")


class GrantOut(BaseModel):
    grant_id: str
    tenant_id: str
    grantee_user_id: str
    file_id: str | None
    granted_by: str
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None


def _out(g: FileGrant) -> GrantOut:
    return GrantOut(
        grant_id=g.id,
        tenant_id=g.tenant_id,
        grantee_user_id=g.grantee_user_id,
        file_id=g.file_id,
        granted_by=g.granted_by,
        created_at=g.created_at,
        expires_at=g.expires_at,
        revoked_at=g.revoked_at,
    )


@router.post(
    "",
    status_code=201,
    response_model=GrantOut,
    summary="Give a user access to one file or to all files of the tenant. Admin only.",
    responses=error_responses(*_AUTH, "FILE_NOT_FOUND", "GRANT_EXISTS", "GRANT_EXPIRY_IN_PAST"),
)
def create_grant(body: GrantIn, ident: Identity = Depends(current_identity), db: Session = Depends(get_db)) -> GrantOut:
    corr = str(uuid.uuid4())
    g = grants.create(
        db, ident, grantee=body.grantee_user_id, file_id=body.file_id, expires_at=_aware(body.expires_at), corr=corr
    )
    return _out(g)


@router.get(
    "",
    response_model=list[GrantOut],
    summary="List the tenant's grants. Active ones unless include_inactive is set. Admin only.",
    responses=error_responses(*_AUTH),
)
def list_grants(
    grantee_user_id: str | None = Query(default=None),
    include_inactive: bool = Query(default=False, description="Also revoked and expired grants."),
    ident: Identity = Depends(current_identity),
    db: Session = Depends(get_db),
) -> list[GrantOut]:
    return [_out(g) for g in grants.list_grants(db, ident, grantee=grantee_user_id, include_inactive=include_inactive)]


@router.delete(
    "/{grant_id}",
    status_code=204,
    summary="Revoke a grant. Revoking one that is already revoked answers the same. Admin only.",
    responses=error_responses(*_AUTH, "GRANT_NOT_FOUND"),
)
def revoke_grant(grant_id: str, ident: Identity = Depends(current_identity), db: Session = Depends(get_db)) -> Response:
    grants.revoke(db, ident, grant_id, str(uuid.uuid4()))
    return Response(status_code=204)


def _aware(value: datetime | None) -> datetime | None:
    """A date without a time zone is read as UTC. Better than guessing the caller's zone."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value
