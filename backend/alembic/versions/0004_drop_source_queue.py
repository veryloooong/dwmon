"""Drop deprecated sources.queue column for unified worker pool."""

import sqlalchemy as sa

from alembic import op

revision = "0004_drop_source_queue"
down_revision = "0003_sync_finding_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("sources", "queue")


def downgrade() -> None:
    op.add_column(
        "sources",
        sa.Column("queue", sa.String(length=16), nullable=False, server_default="fast"),
    )
    op.alter_column("sources", "queue", server_default=None)
