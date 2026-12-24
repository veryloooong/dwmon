from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    READ_ONLY = "read_only"


class IdentityClass(StrEnum):
    COMPANY_EMAIL = "company_email"
    COMPANY_LOCAL = "company_local"
    THIRD_PARTY = "third_party"
    EXTERNAL_SITE = "external_site"
    TENANT_VARIANT = "tenant_variant"


class PasswordStatus(StrEnum):
    LEAKED = "leaked"
    PARTIAL = "partial"
    NONE = "none"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED_VALID = "verified_valid"
    VERIFIED_INVALID = "verified_invalid"
    REMEDIATED = "remediated"
    FALSE_POSITIVE = "false_positive"


class Severity(StrEnum):
    P1_CANDIDATE = "p1_candidate"
    P1_CONFIRMED = "p1_confirmed"
    P2 = "p2"
    P3 = "p3"
    INFO = "info"


SEVERITY_ORDER: tuple[str, ...] = (
    Severity.P1_CONFIRMED.value,
    Severity.P1_CANDIDATE.value,
    Severity.P2.value,
    Severity.P3.value,
    Severity.INFO.value,
)

SEVERITY_RANK: dict[str, int] = {
    Severity.P1_CONFIRMED.value: 5,
    Severity.P1_CANDIDATE.value: 4,
    Severity.P2.value: 3,
    Severity.P3.value: 2,
    Severity.INFO.value: 1,
}

IDENTITY_RANK: dict[str, int] = {
    IdentityClass.COMPANY_EMAIL.value: 5,
    IdentityClass.COMPANY_LOCAL.value: 4,
    IdentityClass.TENANT_VARIANT.value: 3,
    IdentityClass.THIRD_PARTY.value: 2,
    IdentityClass.EXTERNAL_SITE.value: 1,
}


class SourceKind(StrEnum):
    TELEGRAM_CHANNEL = "telegram_channel"
    WEB_BS4 = "web_bs4"
    REST_API = "rest_api"
    SCRIPTED = "scripted"
    MANUAL_UPLOAD = "manual_upload"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StageName(StrEnum):
    FETCH = "fetch"
    PROCESS = "process"
    INGEST = "ingest"
    OUTPUT = "output"


class StageStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
