"""Pre-egress secret and credential detector for assistant prompts.

Combines detect-secrets' vendor/format plugin suite with dwmon-specific checks
for API keys, unquoted secret assignments, URL credentials, ULP lines, and
unlabelled high-entropy tokens, while preserving normal analyst queries
(emails, domains, UUIDs, timestamps, masked passwords, and IPs).
"""

from __future__ import annotations

import re

from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString

from app.collectors.base import parse_ulp_line
from app.domain.classifiers import password_sha256_prefix

_EXCLUDED_DETECT_SECRETS_PLUGINS = frozenset({"Public IP (ipv4)"})
_PLUGINS = tuple(
    cls()
    for name, cls in sorted(get_mapping_from_secret_type_to_class().items())
    if name not in _EXCLUDED_DETECT_SECRETS_PLUGINS
)
_ENTROPY_CALC = Base64HighEntropyString()

_LABELLED_OR_PREFIXED_RE = re.compile(
    r"""(?i)(?:"""
    r"""\b(?:(?:password|passwd|pwd|pass|secret|token|api[_ -]?key|access[_ -]?key|authorization|cookie)\b["']?\s*[:=]\s*\S|bearer\s+\S)"""
    r"""|\bdwmon_[A-Za-z0-9_-]{16,}"""
    r"""|\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b"""
    r""")"""
)

# URL or bare user:pass@host (handles special password chars such as '!' that BasicAuthDetector omits).
_USERINFO_CRED_RE = re.compile(
    r"""(?:[a-zA-Z][a-zA-Z0-9+.-]*://|(?<!\S))[^\s:@/]{1,128}:[^\s@/]{1,128}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/|\b)"""
)

# Combo-list email:password tokens (e.g. alice@monitored.example:UltraSecret99!).
_EMAIL_PASS_RE = re.compile(r"""^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}:([^\s]{4,128})$""")
_USER_PASS_RE = re.compile(r"""^([A-Za-z0-9._+-]{2,64}):([^\s]{4,128})$""")
_DOMAIN_OR_HOST_RE = re.compile(r"""^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$""")
_CSV_HOST_RE = re.compile(r"""^(?:https?://)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:[:/][^\s,]*)?$""")
_METADATA_PREFIXES = frozenset(
    {
        "status",
        "severity",
        "domain",
        "source",
        "type",
        "run",
        "id",
        "tag",
        "env",
        "port",
        "role",
        "sha256",
        "sha1",
        "md5",
        "http",
        "https",
        "mailto",
        "filter",
        "note",
        "query",
        "sort",
        "limit",
        "order",
        "group",
        "tags",
    }
)
_COMBO_STRIP = "\"'`()[]{}<>,;"
_CSV_WRAPPER_STRIP = "\"'`()[]{}<>;"

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TOKEN_STRIP = "\"'`()[]{}<>,;.!?"
_HASH_OUTER_STRIP = "\"'`()[]{}<>,;"
_HIGH_ENTROPY_MIN_LEN = 24
_HIGH_ENTROPY_THRESHOLD = 4.3


def _is_masked_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if stripped == "?":
        return True
    return stripped.count("*") >= 3 and stripped.endswith("***")


def _has_ulp_credential(text: str) -> bool:
    candidates: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        candidates.append(line)
        if any(ch.isspace() for ch in line):
            for tok in line.split():
                if ":" in tok:
                    candidates.append(tok.strip(_TOKEN_STRIP))

    for candidate in candidates:
        if any(ch.isspace() for ch in candidate):
            continue
        parsed = parse_ulp_line(candidate)
        if parsed is None:
            continue
        host, user, pw = parsed
        if "." not in host or not user or _is_masked_placeholder(pw):
            continue
        return True
    return False


def _has_unlabelled_high_entropy_token(text: str) -> bool:
    for raw_tok in text.split():
        tok = raw_tok.strip(_TOKEN_STRIP)
        if len(tok) < _HIGH_ENTROPY_MIN_LEN:
            continue
        if "://" in tok or "/" in tok or "@" in tok:
            continue
        if _UUID_RE.match(tok):
            continue
        if "*" in tok:
            continue
        has_lower = any("a" <= c <= "z" for c in tok)
        has_upper = any("A" <= c <= "Z" for c in tok)
        has_digit = any("0" <= c <= "9" for c in tok)
        if not (has_lower and has_upper and has_digit):
            continue
        if _ENTROPY_CALC.calculate_shannon_entropy(tok) >= _HIGH_ENTROPY_THRESHOLD:
            return True
    return False


def _matches_detect_secrets(text: str) -> bool:
    for line in text.splitlines():
        if not line.strip():
            continue
        for plugin in _PLUGINS:
            if any(plugin.analyze_line("assistant-chat.txt", line)):
                return True
    return False


def _has_email_password_combo(text: str) -> bool:
    for raw_tok in text.split():
        if "@" not in raw_tok or ":" not in raw_tok:
            continue
        tok = raw_tok.strip(_COMBO_STRIP)
        m = _EMAIL_PASS_RE.match(tok)
        if not m:
            continue
        pw = m.group(1)
        if pw.isdigit() or _is_masked_placeholder(pw):
            continue
        return True
    return False


def _has_user_password_combo(text: str) -> bool:
    for raw_tok in text.split():
        if raw_tok.count(":") != 1 or "://" in raw_tok or "@" in raw_tok:
            continue
        tok = raw_tok.strip(_COMBO_STRIP)
        m = _USER_PASS_RE.match(tok)
        if not m:
            continue
        user, pw = m.group(1), m.group(2)
        if user.lower() in _METADATA_PREFIXES:
            continue
        if pw.isdigit() or _is_masked_placeholder(pw) or _DOMAIN_OR_HOST_RE.match(pw):
            continue
        char_classes = sum(
            (
                any("a" <= c <= "z" for c in pw),
                any("A" <= c <= "Z" for c in pw),
                any("0" <= c <= "9" for c in pw),
                any(not c.isalnum() for c in pw),
            )
        )
        if char_classes < 2:
            continue
        return True
    return False


def _has_csv_credential_row(text: str) -> bool:
    for raw_tok in text.split():
        if raw_tok.count(",") < 2:
            continue
        parts = raw_tok.strip(_CSV_WRAPPER_STRIP).split(",")
        if len(parts) < 3:
            continue
        host, user, pw = parts[0], parts[1], parts[2]
        if any(not part or any(ch.isspace() for ch in part) for part in (host, user, pw)):
            continue
        if not _CSV_HOST_RE.match(host):
            continue
        if len(pw) < 4 or pw.isdigit() or _is_masked_placeholder(pw) or _DOMAIN_OR_HOST_RE.match(pw):
            continue
        if user.lower() in {"user", "username"} and pw.lower() in {"pass", "passwd", "password"}:
            continue
        return True
    return False


def extract_secret_hash_candidates(text: str, *, max_candidates: int = 256) -> set[str]:
    """Return SHA-256 prefixes for password-like tokens to match against stored findings."""
    prefixes: set[str] = set()
    if not text:
        return prefixes
    for raw_tok in text.split():
        variants = (raw_tok, raw_tok.strip(_HASH_OUTER_STRIP), raw_tok.strip(_HASH_OUTER_STRIP + "?."))
        for tok in variants:
            if len(tok) < 6 or "*" in tok or "://" in tok or tok.isdigit():
                continue
            if _UUID_RE.match(tok):
                continue
            # Skip ordinary lowercase and sentence-case English words to avoid false positives.
            if tok.isalpha() and (tok.islower() or (tok[0].isupper() and tok[1:].islower())):
                continue
            digest = password_sha256_prefix(tok)
            if digest:
                prefixes.add(digest)
                if len(prefixes) >= max_candidates:
                    return prefixes
    return prefixes


def contains_secret(text: str, *, provider_key: str | None = None) -> bool:
    """Return True if *text* appears to contain a secret, API key, or credential."""
    if not text:
        return False
    if provider_key and provider_key in text:
        return True
    if _LABELLED_OR_PREFIXED_RE.search(text):
        return True
    if _USERINFO_CRED_RE.search(text):
        return True
    if _has_email_password_combo(text):
        return True
    if _has_user_password_combo(text):
        return True
    if _has_ulp_credential(text):
        return True
    if _has_csv_credential_row(text):
        return True
    if _matches_detect_secrets(text):
        return True
    if _has_unlabelled_high_entropy_token(text):
        return True
    return False
