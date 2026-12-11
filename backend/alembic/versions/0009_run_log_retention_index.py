"""Index run log events for bounded retention deletes."""

from alembic import op

revision = "0009_run_log_retention_index"
down_revision = "0008_finding_first_run_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_run_log_events_timestamp_id", "run_log_events", ["timestamp", "id"])


def downgrade() -> None:
    op.drop_index("ix_run_log_events_timestamp_id", table_name="run_log_events")
