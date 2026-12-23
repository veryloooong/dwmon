"""Add extra_headers column to assistant_settings."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0012_assistant_headers"
down_revision = "0011_assistant_endpoint"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "assistant_settings",
        sa.Column("extra_headers", JSONType, nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_column("assistant_settings", "extra_headers")
