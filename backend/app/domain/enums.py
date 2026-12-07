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


class SourceKind(StrEnum):
    SCRIPTED = "scripted"
    TELEGRAM_CHANNEL = "telegram_channel"
    TELEGRAM_BOT = "telegram_bot"
    WEB_BS4 = "web_bs4"
    REST_API = "rest_api"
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
