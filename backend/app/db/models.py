from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.domain.classifiers import DEFAULT_COMPANY_DOMAINS, DEFAULT_EXCLUSION_PATTERNS
from app.domain.enums import (
    IdentityClass,
    PasswordStatus,
    Role,
    Severity,
    VerificationStatus,
)

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default=Role.ANALYST.value)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    jwt_version: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    api_keys: Mapped[list["ApiKey"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class RevokedJwt(Base):
    __tablename__ = "revoked_jwts"

    token_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scopes: Mapped[list[str]] = mapped_column(JSONType, nullable=False, default=list)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    user: Mapped[User] = relationship(back_populates="api_keys")


class CollectorScript(Base):
    __tablename__ = "collector_scripts"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128))
    code: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    policy: Mapped[dict] = mapped_column(JSONType)
    status: Mapped[str] = mapped_column(String(16), default="draft")
    uploader_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    reviewer_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScopeRule(Base):
    __tablename__ = "scope_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    company_domains: Mapped[list[str]] = mapped_column(
        JSONType, nullable=False, default=lambda: list(DEFAULT_COMPANY_DOMAINS)
    )
    exclusion_patterns: Mapped[list[str]] = mapped_column(
        JSONType, nullable=False, default=lambda: list(DEFAULT_EXCLUSION_PATTERNS)
    )
    artifact_retention_max_mb: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    artifact_retention_ttl_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    output_settings: Mapped[dict] = mapped_column(
        JSONType,
        nullable=False,
        default=lambda: {
            "redis_streams_enabled": True,
            "webhook_enabled": False,
            "webhook_url": None,
            "event_schema": "dwmon",
        },
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class Source(Base):
    __tablename__ = "sources"
    script_rollback: Mapped[dict | None] = mapped_column(JSONType, nullable=True)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    cron_expr: Mapped[str] = mapped_column(String(64), nullable=False, default="0 5 * * *")
    catch_up: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    checkpoint: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    quota_state: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    source_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("sources.id", ondelete="CASCADE"), nullable=False)
    trigger: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metrics: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)


class RunStage(Base):
    __tablename__ = "run_stages"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("pipeline_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    stage: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metrics: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    log_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)


class RunLogEvent(Base):
    __tablename__ = "run_log_events"
    __table_args__ = (
        Index("ix_run_log_events_run_id_id", "run_id", "id"),
        Index("ix_run_log_events_timestamp_id", "timestamp", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer(), "sqlite"), primary_key=True)
    run_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("pipeline_runs.id", ondelete="CASCADE"))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    level: Mapped[str] = mapped_column(String(8))
    message: Mapped[str] = mapped_column(Text)


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    run_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    username_lower: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    display_username: Mapped[str] = mapped_column(String(320), nullable=False)
    email_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    identity_class: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IdentityClass.EXTERNAL_SITE.value, index=True
    )
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    highest_severity: Mapped[str] = mapped_column(String(32), nullable=False, default=Severity.INFO.value)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    findings: Mapped[list["Finding"]] = relationship(back_populates="account")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    dedupe_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    account_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("accounts.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("sources.id", ondelete="SET NULL"), nullable=True
    )
    first_run_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    artifact_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )

    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    login_host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    username: Mapped[str] = mapped_column(String(320), nullable=False)
    username_lower: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    email_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    identity_class: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    password_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=PasswordStatus.NONE.value, index=True
    )
    password_length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    password_masked: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    password_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    password_sha256_prefix: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    hibp_pwned_count: Mapped[int | None] = mapped_column(Integer, nullable=True)

    occurred_date: Mapped[datetime | None] = mapped_column(Date, nullable=True, index=True)
    discovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    source_label: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    raw_source_file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    breach_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    victim_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    external_record_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    legacy_metadata: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)

    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=VerificationStatus.UNVERIFIED.value, index=True
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default=Severity.INFO.value, index=True)
    admin_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    delete_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    account: Mapped[Account] = relationship(back_populates="findings")


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    run_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("pipeline_runs.id", ondelete="SET NULL"), nullable=True
    )
    finding_id: Mapped[UUID | None] = mapped_column(
        Uuid, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    # Preserve the legacy flag for compatibility with older app versions.
    read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class NotificationRead(Base):
    __tablename__ = "notification_reads"

    notification_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("notifications.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    diff: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AssistantSettings(Base):
    __tablename__ = "assistant_settings"

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_url: Mapped[str] = mapped_column(String(529))
    model: Mapped[str] = mapped_column(String(128))
    key_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    revision: Mapped[UUID] = mapped_column(Uuid)
    extra_headers: Mapped[dict[str, str]] = mapped_column(JSONType, nullable=False, default=dict)


class AssistantHistory(Base):
    __tablename__ = "assistant_history"

    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    exchanges: Mapped[bytes] = mapped_column(LargeBinary)
