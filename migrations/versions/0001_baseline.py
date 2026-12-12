"""Baseline: files, audit_log and file_grants in the file_service schema.

Revision ID: 0001
Revises: (none)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("file_id", sa.String(length=36), nullable=True),
        sa.Column("actor_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("correlation_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="file_service",
    )
    op.create_index("ix_audit_tenant_file", "audit_log", ["tenant_id", "file_id"], unique=False, schema="file_service")
    op.create_table(
        "files",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("uploader_id", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=64), nullable=False),
        sa.Column("module", sa.String(length=64), nullable=True),
        sa.Column("original_name", sa.String(length=255), nullable=False),
        sa.Column("declared_content_type", sa.String(length=128), nullable=True),
        sa.Column("blob_path", sa.String(length=255), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("etag", sa.String(length=128), nullable=True),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("state_reason", sa.String(length=64), nullable=True),
        sa.Column("scan_result", sa.String(length=64), nullable=True),
        sa.Column("scan_deadline_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deletion_state", sa.String(length=16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_files_tenant_id"),
        sa.UniqueConstraint("tenant_id", "uploader_id", "idempotency_key", name="uq_files_idempotency"),
        schema="file_service",
    )
    op.create_index("ix_files_state_created", "files", ["state", "created_at"], unique=False, schema="file_service")
    op.create_index("ix_files_tenant_state", "files", ["tenant_id", "state"], unique=False, schema="file_service")
    op.create_table(
        "file_grants",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("file_id", sa.String(length=36), nullable=True),
        sa.Column("grantee_user_id", sa.String(length=64), nullable=False),
        sa.Column("granted_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "file_id"],
            ["file_service.files.tenant_id", "file_service.files.id"],
            name="fk_grants_file_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        schema="file_service",
    )
    op.create_index(
        "ix_grants_tenant_grantee", "file_grants", ["tenant_id", "grantee_user_id"], unique=False, schema="file_service"
    )
    op.create_index(
        "uq_grants_active",
        "file_grants",
        ["tenant_id", "grantee_user_id", sa.literal_column("coalesce(file_id, '')")],
        unique=True,
        schema="file_service",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_grants_active",
        table_name="file_grants",
        schema="file_service",
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.drop_index("ix_grants_tenant_grantee", table_name="file_grants", schema="file_service")
    op.drop_table("file_grants", schema="file_service")
    op.drop_index("ix_files_tenant_state", table_name="files", schema="file_service")
    op.drop_index("ix_files_state_created", table_name="files", schema="file_service")
    op.drop_table("files", schema="file_service")
    op.drop_index("ix_audit_tenant_file", table_name="audit_log", schema="file_service")
    op.drop_table("audit_log", schema="file_service")
