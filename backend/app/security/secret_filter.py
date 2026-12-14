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

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TOKEN_STRIP = "\"'`()[]{}<>,;.!?"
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
    if _has_ulp_credential(text):
        return True
    if _matches_detect_secrets(text):
        return True
    if _has_unlabelled_high_entropy_token(text):
        return True
    return False
