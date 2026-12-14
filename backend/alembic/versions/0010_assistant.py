"""Encrypted assistant provider settings and per-user conversation history."""

import sqlalchemy as sa

from alembic import op

revision = "0010_assistant"
down_revision = "0009_run_log_retention_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assistant_settings",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("base_url", sa.String(512), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("key_encrypted", sa.LargeBinary, nullable=False),
        sa.Column("revision", sa.Uuid, nullable=False),
    )
    op.create_table(
        "assistant_history",
        sa.Column("user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("exchanges", sa.LargeBinary, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("assistant_history")
    op.drop_table("assistant_settings")
