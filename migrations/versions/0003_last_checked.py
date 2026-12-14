"""When the reconcile job last looked at a file, so batches rotate (story 14).

Revision ID: 0003
Revises: 0002
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "files", sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True), schema="file_service"
    )
    op.create_index(
        "ix_files_state_checked", "files", ["state", "last_checked_at"], unique=False, schema="file_service"
    )


def downgrade() -> None:
    op.drop_index("ix_files_state_checked", table_name="files", schema="file_service")
    op.drop_column("files", "last_checked_at", schema="file_service")
