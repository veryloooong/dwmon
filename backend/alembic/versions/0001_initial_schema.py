"""Initial dwmon schema across all 11 core tables.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-02 10:22:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(128), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(256), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("scopes", _json(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    op.create_table(
        "scope_rules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("company_domains", _json(), nullable=False),
        sa.Column("exclusion_patterns", _json(), nullable=False),
        sa.Column("artifact_retention_max_mb", sa.Integer(), nullable=False),
        sa.Column("artifact_retention_ttl_days", sa.Integer(), nullable=False),
        sa.Column("output_settings", _json(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("queue", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("cron_expr", sa.String(64), nullable=False),
        sa.Column("catch_up", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("config", _json(), nullable=False),
        sa.Column("checkpoint", _json(), nullable=False),
        sa.Column("quota_state", _json(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_sources_name", "sources", ["name"], unique=True)

    op.create_table(
        "pipeline_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("trigger", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metrics", _json(), nullable=False),
        sa.Column("error_summary", sa.Text(), nullable=True),
    )

    op.create_table(
        "run_stages",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("pipeline_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("stage", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metrics", _json(), nullable=False),
        sa.Column("log_excerpt", sa.Text(), nullable=True),
    )
    op.create_index("ix_run_stages_run_id", "run_stages", ["run_id"])

    op.create_table(
        "artifacts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("filename", sa.String(512), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("storage_path", sa.String(1024), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_artifacts_sha256", "artifacts", ["sha256"])

    op.create_table(
        "accounts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username_lower", sa.String(320), nullable=False, unique=True),
        sa.Column("display_username", sa.String(320), nullable=False),
        sa.Column("email_domain", sa.String(255), nullable=False),
        sa.Column("identity_class", sa.String(32), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("highest_severity", sa.String(32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_accounts_username_lower", "accounts", ["username_lower"], unique=True)
    op.create_index("ix_accounts_email_domain", "accounts", ["email_domain"])
    op.create_index("ix_accounts_identity_class", "accounts", ["identity_class"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("dedupe_key", sa.String(64), nullable=False, unique=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("source_id", sa.Uuid(), sa.ForeignKey("sources.id", ondelete="SET NULL"), nullable=True),
        sa.Column("first_run_id", sa.Uuid(), sa.ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("artifact_id", sa.Uuid(), sa.ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("login_host", sa.String(255), nullable=True),
        sa.Column("source_url", sa.Text(), nullable=True),
        sa.Column("username", sa.String(320), nullable=False),
        sa.Column("username_lower", sa.String(320), nullable=False),
        sa.Column("email_domain", sa.String(255), nullable=False),
        sa.Column("identity_class", sa.String(32), nullable=False),
        sa.Column("password_status", sa.String(16), nullable=False),
        sa.Column("password_length", sa.Integer(), nullable=False),
        sa.Column("password_masked", sa.String(512), nullable=False),
        sa.Column("password_encrypted", sa.LargeBinary(), nullable=True),
        sa.Column("password_sha256_prefix", sa.String(16), nullable=True),
        sa.Column("hibp_pwned_count", sa.Integer(), nullable=True),
        sa.Column("occurred_date", sa.Date(), nullable=True),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_label", sa.String(128), nullable=False),
        sa.Column("raw_source_file", sa.String(512), nullable=True),
        sa.Column("breach_name", sa.String(255), nullable=True),
        sa.Column("victim_hash", sa.String(128), nullable=True),
        sa.Column("external_record_id", sa.String(128), nullable=True),
        sa.Column("legacy_metadata", _json(), nullable=False),
        sa.Column("verification_status", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("admin_notes", sa.Text(), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delete_reason", sa.Text(), nullable=True),
    )
    op.create_index("ix_findings_dedupe_key", "findings", ["dedupe_key"], unique=True)
    op.create_index("ix_findings_account_id", "findings", ["account_id"])
    op.create_index("ix_findings_domain", "findings", ["domain"])
    op.create_index("ix_findings_username_lower", "findings", ["username_lower"])
    op.create_index("ix_findings_identity_class", "findings", ["identity_class"])
    op.create_index("ix_findings_password_status", "findings", ["password_status"])
    op.create_index("ix_findings_verification_status", "findings", ["verification_status"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_deleted_at", "findings", ["deleted_at"])

    op.create_table(
        "notifications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("finding_id", sa.Uuid(), sa.ForeignKey("findings.id", ondelete="SET NULL"), nullable=True),
        sa.Column("read", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("diff", _json(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_events_action", "audit_events", ["action"])
    op.create_index("ix_audit_events_target_id", "audit_events", ["target_id"])
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("notifications")
    op.drop_table("findings")
    op.drop_table("accounts")
    op.drop_table("artifacts")
    op.drop_table("run_stages")
    op.drop_table("pipeline_runs")
    op.drop_table("sources")
    op.drop_table("scope_rules")
    op.drop_table("api_keys")
    op.drop_table("users")
