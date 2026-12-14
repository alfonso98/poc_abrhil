"""Database model for the file service (first version).

Maps to the plan: one `file_service` schema, `tenant_id` on every row,
unique (tenant, user, idempotency key), state machine + deletion tracked separately,
and an append-only audit log.
"""

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.config import DB_SCHEMA


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    metadata = MetaData(schema=DB_SCHEMA)


class FileState(enum.StrEnum):
    UPLOADING = "UPLOADING"
    PENDING_SCAN = "PENDING_SCAN"
    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    SCAN_REVIEW_REQUIRED = "SCAN_REVIEW_REQUIRED"
    UPLOAD_FAILED = "UPLOAD_FAILED"
    REJECTED = "REJECTED"  # final: the file cannot be scanned and is not accepted (reason in state_reason)


class DeletionState(enum.StrEnum):
    NONE = "NONE"
    PENDING = "PENDING"
    DONE = "DONE"
    FAILED = "FAILED"


class FileRecord(Base):
    __tablename__ = "files"
    __table_args__ = (
        # The insert is the lock against duplicate uploads across replicas (US-02)
        UniqueConstraint("tenant_id", "uploader_id", "idempotency_key", name="uq_files_idempotency"),
        # Lets file_grants point at (tenant, file) so a grant can never cross tenants
        UniqueConstraint("tenant_id", "id", name="uq_files_tenant_id"),
        Index("ix_files_tenant_state", "tenant_id", "state"),
        Index("ix_files_state_created", "state", "created_at"),
        Index("ix_files_state_checked", "state", "last_checked_at"),  # reconcile batches, oldest-checked first
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    uploader_id: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)

    purpose: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. general, onboarding_image
    module: Mapped[str | None] = mapped_column(String(64))  # e.g. presupuestos, cursos
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)  # sanitized; never used as path
    declared_content_type: Mapped[str | None] = mapped_column(String(128))

    blob_path: Mapped[str] = mapped_column(String(255), nullable=False)  # {tenant_id}/{file_id}
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    etag: Mapped[str | None] = mapped_column(String(128))  # registered content identity (US-10)

    state: Mapped[str] = mapped_column(String(32), nullable=False, default=FileState.UPLOADING.value)
    state_reason: Mapped[str | None] = mapped_column(String(64))  # stable reason code
    scan_result: Mapped[str | None] = mapped_column(String(64))  # raw Defender verdict tag
    scan_deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    deletion_state: Mapped[str] = mapped_column(String(16), nullable=False, default=DeletionState.NONE.value)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)  # optimistic concurrency

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # last reconcile look (story 14)


class AuditLog(Base):
    """Append-only. No original names, tokens or bytes here (US-19)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_tenant_file", "tenant_id", "file_id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    file_id: Mapped[str | None] = mapped_column(String(36))  # no FK on purpose: audit outlives content
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)  # user id or "system"
    action: Mapped[str] = mapped_column(String(48), nullable=False)  # UPLOAD, STATE_CHANGE, DOWNLOAD, DENIED...
    result: Mapped[str] = mapped_column(String(32), nullable=False)  # ok / denied / error
    detail: Mapped[str | None] = mapped_column(Text)
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FileGrant(Base):
    """Access granted to an approver: one file (file_id set) or every file of the tenant (file_id null).

    Created and revoked by admins (story 11). Rows are never deleted: a revoked grant keeps its history.
    """

    __tablename__ = "file_grants"
    __table_args__ = (
        # Same-tenant guarantee: when file_id is set, (tenant_id, file_id) must be an existing file of that tenant.
        # A null file_id (tenant-wide grant) skips the check.
        ForeignKeyConstraint(["tenant_id", "file_id"], ["files.tenant_id", "files.id"], name="fk_grants_file_tenant"),
        Index("ix_grants_tenant_grantee", "tenant_id", "grantee_user_id"),
        # At most one active grant per grantee and target
        Index(
            "uq_grants_active",
            "tenant_id",
            "grantee_user_id",
            text("coalesce(file_id, '')"),
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    file_id: Mapped[str | None] = mapped_column(String(36))
    grantee_user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    granted_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # null: until revoked
