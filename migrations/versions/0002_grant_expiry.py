"""Optional expiry on access grants (story 11).

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "file_grants", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True), schema="file_service"
    )


def downgrade() -> None:
    op.drop_column("file_grants", "expires_at", schema="file_service")
