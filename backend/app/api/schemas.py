from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.classifiers import validate_bounded_regex
from app.domain.enums import Role, Severity, VerificationStatus
from app.security.ssrf import validate_outbound_url_syntax
from app.services.auth_service import ALLOWED_API_KEY_SCOPES


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    username: str
    role: Role
    active: bool


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=8, max_length=256)
    role: Role = Role.ANALYST


class UpdateUserRequest(BaseModel):
    role: Role | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=256)


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(default_factory=lambda: ["findings:read"])
    expires_at: datetime | None = None

    @field_validator("scopes")
    @classmethod
    def check_scopes(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("scopes must contain at least one allowed scope")
        invalid = [s for s in v if s not in ALLOWED_API_KEY_SCOPES]
        if invalid:
            raise ValueError(f"Unsupported API key scope(s): {', '.join(invalid)}")
        return list(dict.fromkeys(v))

    @field_validator("expires_at")
    @classmethod
    def check_expires_at(cls, v: datetime | None) -> datetime | None:
        if v is not None:
            exp = v if v.tzinfo is not None else v.replace(tzinfo=UTC)
            if exp <= datetime.now(UTC):
                raise ValueError("expires_at must be in the future")
            return exp
        return v


class ApiKeyCreatedOut(BaseModel):
    id: UUID
    name: str
    scopes: list[str]
    api_key: str
    expires_at: datetime | None = None


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None = None


class FindingOut(BaseModel):
    """Redacted finding representation — never includes plaintext or ciphertext."""

    model_config = ConfigDict(from_attributes=True)
    id: UUID
    account_id: UUID
    domain: str
    login_host: str | None
    source_url: str | None
    username: str
    email_domain: str
    identity_class: str
    password_status: str
    password_length: int
    password_masked: str
    hibp_pwned_count: int | None
    occurred_date: date | None
    discovered_at: datetime | None
    retrieved_at: datetime
    source_label: str
    raw_source_file: str | None
    breach_name: str | None
    victim_hash: str | None
    external_record_id: str | None
    legacy_metadata: dict[str, Any]
    verification_status: str
    severity: str
    admin_notes: str | None
    deleted_at: datetime | None
    delete_reason: str | None


class PaginatedFindingsOut(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class RevealResponse(BaseModel):
    id: UUID
    password: str


class FindingUpdateRequest(BaseModel):
    verification_status: VerificationStatus | None = None
    severity: Severity | None = None
    admin_notes: str | None = None


class SoftDeleteRequest(BaseModel):
    reason: str = Field(min_length=1)


class ManualFindingItemIn(BaseModel):
    domain: str = Field(min_length=1, max_length=1024)
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(default="", max_length=1024)
    source_label: str = Field(default="Manual entry", max_length=128)
    occurred_date: date | None = None
    source_url: str | None = Field(default=None, max_length=2048)
    breach_name: str | None = Field(default=None, max_length=255)
    admin_notes: str | None = Field(default=None, max_length=4000)


class ManualFindingsCreateRequest(BaseModel):
    items: list[ManualFindingItemIn] = Field(min_length=1, max_length=200)


class ManualFindingsCreateOut(BaseModel):
    created_count: int
    duplicate_count: int
    rejected_count: int
    findings: list[FindingOut]


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    username_lower: str
    display_username: str
    email_domain: str
    identity_class: str
    finding_count: int
    highest_severity: str
    first_seen_at: datetime
    last_seen_at: datetime


class PaginatedAccountsOut(BaseModel):
    items: list[AccountOut]
    total: int
    limit: int
    offset: int


class AccountDetailOut(BaseModel):
    account: AccountOut
    findings: list[FindingOut]


class ScopeSettingsOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    company_domains: list[str]
    exclusion_patterns: list[str]
    artifact_retention_max_mb: int
    artifact_retention_ttl_days: int
    output_settings: dict[str, Any]
    updated_at: datetime


class ScopeSettingsUpdateRequest(BaseModel):
    company_domains: list[str] | None = None
    exclusion_patterns: list[str] | None = Field(default=None, max_length=64)
    artifact_retention_max_mb: int | None = Field(default=None, ge=1, le=2048)
    artifact_retention_ttl_days: int | None = Field(default=None, ge=1, le=3650)
    output_settings: dict[str, Any] | None = None

    @field_validator("company_domains")
    @classmethod
    def validate_company_domains(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        cleaned = [d.strip().lower() for d in v if isinstance(d, str) and d.strip()]
        if not cleaned:
            raise ValueError("company_domains must contain at least one non-empty domain")
        return cleaned

    @field_validator("exclusion_patterns")
    @classmethod
    def validate_exclusion_patterns(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        cleaned = [validate_bounded_regex(pattern, field_name="exclusion_patterns") for pattern in v]
        return list(dict.fromkeys(cleaned))

    @field_validator("output_settings")
    @classmethod
    def validate_output_settings(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return None
        webhook_url = v.get("webhook_url")
        if webhook_url is not None and str(webhook_url).strip():
            validate_outbound_url_syntax(str(webhook_url), require_https=True)
        return v


class ReclassifyOut(BaseModel):
    updated_findings: int


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    actor: str
    action: str
    target_type: str
    target_id: UUID | None
    diff: dict[str, Any]
    created_at: datetime


class PaginatedAuditOut(BaseModel):
    items: list[AuditEventOut]
    total: int
    limit: int
    offset: int


class SourceCountOut(BaseModel):
    source_label: str
    count: int


class DayCountOut(BaseModel):
    date: str
    count: int


class OverviewStatsOut(BaseModel):
    findings_total: int
    new_findings_24h: int
    new_findings_7d: int
    quota_alerts: int
    running_jobs: int
    findings_by_source: list[SourceCountOut]
    findings_by_day: list[DayCountOut]
