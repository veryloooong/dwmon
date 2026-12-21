import hashlib
import logging
import re
from collections.abc import Iterable
from datetime import date
from time import monotonic
from typing import Any

import regex

from app.domain.enums import IdentityClass, PasswordStatus, Severity

_logger = logging.getLogger(__name__)
_BOUNDED_REGEX_FLAGS = regex.IGNORECASE | regex.VERSION0
_MAX_BOUNDED_REGEX_LEN = 256
_DEFAULT_REGEX_COMPILE = regex.compile
_REGEX_CACHE: dict[str, Any] = {}
_REGEX_CACHE_MAX = 512

DEFAULT_COMPANY_DOMAINS: tuple[str, ...] = (
    "monitored.example",
    "monitored.net.example",
    "monitored.us.example",
    "monitored-services.example",
    "portal-a.example",
    "portal-a.test",
    "portal-b.example",
)

DEFAULT_EXCLUSION_PATTERNS: tuple[str, ...] = (
    r"(?:falsematch1|falsematch2|falsematch3)",
)
_EXCLUSION_MATCH_TIMEOUT_SECONDS = 0.005

SENSITIVE_HOST_RE = re.compile(
    r"(?:^|\.)(?:identity|ssoauth|payroll|partner|portal|sso|adfs|admin)\.|"
    r"^(?:login\.microsoftonline\.com|github\.com|id\.atlassian\.com)$",
    re.I,
)

CENSORED_RE = re.compile(r"\*")


def email_domain(username: str) -> str:
    """Extract lowercase email domain, or empty string for local usernames."""
    if "@" not in username:
        return ""
    return username.split("@", 1)[1].strip().lower()


def is_company_host(host: str, company_domains: Iterable[str]) -> bool:
    """Return True if host equals or is a subdomain of any configured company domain."""
    clean = host.strip().lower().strip(".")
    if not clean:
        return False
    return any(clean == dom or clean.endswith(f".{dom}") for dom in (d.lower() for d in company_domains))


def is_third_party(username: str, company_domains: Iterable[str]) -> bool:
    """Exact parity with canonical workbook builder: non-company email domain."""
    dom = email_domain(username)
    return bool(dom) and dom not in {d.lower() for d in company_domains}


def is_hash_or_cipher(value: str) -> bool:
    """Detect 0x-hex, 32/40/64-hex hashes, and base64 ciphertext ending in '='."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", value):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        return True
    return value.endswith("=") and bool(re.fullmatch(r"[A-Za-z0-9+/]+=*", value))


def password_status(password: str) -> PasswordStatus:
    """Classify password into leaked, partial, or none (exact workbook parity)."""
    if not password:
        return PasswordStatus.NONE
    if CENSORED_RE.search(password) or is_hash_or_cipher(password):
        return PasswordStatus.PARTIAL
    return PasswordStatus.NONE if len(password) < 6 else PasswordStatus.LEAKED


def mask_password(password: str) -> str:
    """Redacted display mask: preserve blank/'?', all '*' if <=3, else first 3 + '*'."""
    if not password or password == "?":
        return password
    if len(password) <= 3:
        return "*" * len(password)
    return password[:3] + "*" * (len(password) - 3)


def password_sha256_prefix(password: str) -> str | None:
    """First 16 hex chars of SHA-256 for reuse grouping without plaintext exposure."""
    if not password:
        return None
    return hashlib.sha256(password.encode("utf-8")).hexdigest()[:16]


def _compile_bounded(pattern: str) -> Any:
    compile_fn = regex.compile
    if compile_fn is not _DEFAULT_REGEX_COMPILE:
        return compile_fn(pattern, _BOUNDED_REGEX_FLAGS)
    compiled = _REGEX_CACHE.get(pattern)
    if compiled is None:
        compiled = compile_fn(pattern, _BOUNDED_REGEX_FLAGS)
        if len(_REGEX_CACHE) >= _REGEX_CACHE_MAX:
            _REGEX_CACHE.clear()
        _REGEX_CACHE[pattern] = compiled
    return compiled


def validate_bounded_regex(
    pattern: object,
    *,
    field_name: str = "pattern",
    max_length: int = _MAX_BOUNDED_REGEX_LEN,
) -> str:
    """Validate regex syntax with the same `regex` engine used at match time."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    cleaned = pattern.strip()
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} exceeds {max_length} characters")
    try:
        regex.compile(cleaned, _BOUNDED_REGEX_FLAGS)
    except regex.error as exc:
        raise ValueError(f"Invalid {field_name} regex {cleaned!r}: {exc}") from exc
    return cleaned


def bounded_regex_search(
    pattern: str,
    texts: Iterable[str],
    *,
    timeout_seconds: float = _EXCLUSION_MATCH_TIMEOUT_SECONDS,
) -> bool:
    """Search one pattern across texts within a time budget, failing closed (True) on timeout."""
    deadline = monotonic() + timeout_seconds
    try:
        compiled = _compile_bounded(pattern)
    except regex.error:
        _logger.warning("Skipping uncompilable bounded regex pattern during match")
        return True
    for text in texts:
        remaining = deadline - monotonic()
        if remaining <= 0:
            _logger.warning("Bounded regex budget exhausted; failing closed")
            return True
        try:
            if compiled.search(text, timeout=remaining) is not None:
                return True
        except TimeoutError:
            _logger.warning("Bounded regex timed out; failing closed")
            return True
    return False


def is_excluded_match(
    domain: str,
    username: str,
    exclusion_patterns: Iterable[str] = DEFAULT_EXCLUSION_PATTERNS,
) -> bool:
    """Search all exclusion rules for both fields within one observation budget (fail-closed on timeout)."""
    deadline = monotonic() + _EXCLUSION_MATCH_TIMEOUT_SECONDS
    seen: set[str] = set()
    for pattern in exclusion_patterns:
        if pattern in seen:
            continue
        seen.add(pattern)
        if monotonic() >= deadline:
            _logger.warning("Exclusion regex budget exhausted before checking all rules; failing closed")
            return True
        try:
            compiled = _compile_bounded(pattern)
        except regex.error:
            _logger.warning("Skipping uncompilable legacy exclusion pattern")
            continue
        for value in (domain, username):
            remaining = deadline - monotonic()
            if remaining <= 0:
                _logger.warning("Exclusion regex budget exhausted mid-observation; failing closed")
                return True
            try:
                if compiled.search(value, timeout=remaining) is not None:
                    return True
            except TimeoutError:
                _logger.warning("Exclusion regex timed out; failing closed")
                return True
    return False


def matches_scope_target(
    host: str,
    username: str,
    company_domains: Iterable[str],
    exclusion_patterns: Iterable[str],
) -> bool:
    """Return True if host or username matches monitored scope rules (excludes password-only hits)."""
    clean_host = host.strip().lower().strip(".")
    if is_excluded_match(clean_host, username, exclusion_patterns):
        return False
    domains_tuple = tuple(d.lower() for d in company_domains)
    return is_company_host(clean_host, domains_tuple) or email_domain(username) in domains_tuple


def normalize_domain_and_url(raw_domain: str, existing_url: str | None) -> tuple[str, str | None]:
    """Strip scheme/port/path from raw_domain; preserve path as source_url if missing."""
    raw = raw_domain.strip()
    source_url = existing_url.strip() if existing_url else None
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw))
    stripped = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", raw)
    if ("/" in stripped or has_scheme) and not source_url:
        source_url = raw if has_scheme else f"https://{stripped}"
    host_part = stripped.split("/", 1)[0].split("?", 1)[0]
    if "@" in host_part:
        host_part = host_part.split("@", 1)[-1]
    if ":" in host_part and not host_part.startswith("["):
        h, p = host_part.rsplit(":", 1)
        if p.isdigit():
            host_part = h
    return host_part.strip().lower(), source_url


def _is_tenant_variant(edom: str, domains_set: set[str]) -> bool:
    """Return True if edom looks like a tenant or brand-variant domain for configured company_domains."""
    if "." not in edom:
        return False
    first_label = edom.split(".", 1)[0]
    for dom in domains_set:
        base = dom.split(".", 1)[0]
        if len(base) >= 4 and first_label.startswith(base):
            if edom.endswith(".onmicrosoft.com") or edom not in domains_set:
                return True
    return False


def classify_identity(
    domain: str,
    username: str,
    company_domains: Iterable[str] = DEFAULT_COMPANY_DOMAINS,
) -> IdentityClass:
    """Classify an account/finding identity relative to monitored COMPANY_DOMAINS."""
    domains_set = {d.lower() for d in company_domains}
    edom = email_domain(username)
    if edom and edom in domains_set:
        return IdentityClass.COMPANY_EMAIL
    if edom and _is_tenant_variant(edom, domains_set):
        return IdentityClass.TENANT_VARIANT
    if edom and is_company_host(domain, domains_set):
        return IdentityClass.THIRD_PARTY
    if not edom and is_company_host(domain, domains_set):
        return IdentityClass.COMPANY_LOCAL
    return IdentityClass.EXTERNAL_SITE


def classify_severity(
    identity_class: IdentityClass,
    pw_status: PasswordStatus,
    domain: str,
    company_domains: Iterable[str],
) -> Severity:
    """Assign initial severity; confirmed validity stays P2+ until IAM proof."""
    if pw_status == PasswordStatus.NONE:
        return Severity.INFO
    if pw_status == PasswordStatus.PARTIAL:
        return Severity.P3
    if identity_class in (IdentityClass.COMPANY_EMAIL, IdentityClass.COMPANY_LOCAL):
        if SENSITIVE_HOST_RE.search(domain) or is_company_host(domain, company_domains):
            return Severity.P1_CANDIDATE
        return Severity.P2
    if identity_class == IdentityClass.TENANT_VARIANT:
        return Severity.P2
    return Severity.P3


def build_dedupe_key(
    username: str,
    password: str,
    domain: str,
    occurred_date: date | None,
    source_label: str,
) -> str:
    """Composite SHA-256 deduplication key preserving distinct dates/sources/passwords."""
    date_part = occurred_date.isoformat() if occurred_date else ""
    payload = "\x1f".join([username.strip().lower(), password, domain.strip().lower(), date_part, source_label])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
