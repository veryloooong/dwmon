"""Add durable JWT revocation and a per-user password reset version."""

import sqlalchemy as sa

from alembic import op

revision = "0006_jwt_revocation"
down_revision = "0005_run_log_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("jwt_version", sa.Uuid(), nullable=True))
    op.create_table(
        "revoked_jwts",
        sa.Column("token_digest", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_revoked_jwts_expires_at", "revoked_jwts", ["expires_at"])


def downgrade() -> None:
    op.drop_table("revoked_jwts")
    op.drop_column("users", "jwt_version")
