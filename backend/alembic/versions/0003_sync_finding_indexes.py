"""Sync missing findings indexes and remove redundant unique constraints."""

from alembic import op

revision = "0003_sync_finding_indexes"
down_revision = "0002_collector_scripts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("accounts_username_lower_key", "accounts", type_="unique")
    op.drop_constraint("api_keys_key_hash_key", "api_keys", type_="unique")
    op.drop_constraint("findings_dedupe_key_key", "findings", type_="unique")
    op.drop_constraint("sources_name_key", "sources", type_="unique")
    op.drop_constraint("users_username_key", "users", type_="unique")

    op.create_index("ix_findings_email_domain", "findings", ["email_domain"], unique=False)
    op.create_index("ix_findings_login_host", "findings", ["login_host"], unique=False)
    op.create_index("ix_findings_occurred_date", "findings", ["occurred_date"], unique=False)
    op.create_index("ix_findings_password_sha256_prefix", "findings", ["password_sha256_prefix"], unique=False)
    op.create_index("ix_findings_source_label", "findings", ["source_label"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_findings_source_label", table_name="findings")
    op.drop_index("ix_findings_password_sha256_prefix", table_name="findings")
    op.drop_index("ix_findings_occurred_date", table_name="findings")
    op.drop_index("ix_findings_login_host", table_name="findings")
    op.drop_index("ix_findings_email_domain", table_name="findings")

    op.create_unique_constraint("users_username_key", "users", ["username"])
    op.create_unique_constraint("sources_name_key", "sources", ["name"])
    op.create_unique_constraint("findings_dedupe_key_key", "findings", ["dedupe_key"])
    op.create_unique_constraint("api_keys_key_hash_key", "api_keys", ["key_hash"])
    op.create_unique_constraint("accounts_username_lower_key", "accounts", ["username_lower"])
