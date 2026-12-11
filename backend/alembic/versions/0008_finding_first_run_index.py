"""Index findings by the run that first observed them."""

from alembic import op

revision = "0008_finding_first_run_index"
down_revision = "0007_notification_reads"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_findings_first_run_id", "findings", ["first_run_id"])


def downgrade() -> None:
    op.drop_index("ix_findings_first_run_id", table_name="findings")
