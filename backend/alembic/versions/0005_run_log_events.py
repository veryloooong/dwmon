"""Store timestamped progress for active and completed runs."""

import sqlalchemy as sa

from alembic import op

revision = "0005_run_log_events"
down_revision = "0004_drop_source_queue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "run_log_events",
        sa.Column("id", sa.BigInteger().with_variant(sa.Integer(), "sqlite"), primary_key=True),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("pipeline_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("level", sa.String(8), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
    )
    op.create_index("ix_run_log_events_run_id_id", "run_log_events", ["run_id", "id"])


def downgrade() -> None:
    op.drop_table("run_log_events")
