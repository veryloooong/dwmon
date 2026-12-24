"""Pure password-candidate and filename-filter helpers for Telegram drops."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

ARCHIVE_SUFFIXES = (".rar", ".zip", ".7z")
MAX_ARCHIVE_PASSWORDS = 16
MAX_CONFIG_ARCHIVE_PASSWORDS = 32

_PW_ENTITY_TYPE_NAMES = frozenset({"MessageEntityCode", "MessageEntitySpoiler", "MessageEntityPre"})
_PW_LABEL_RE = re.compile(
    r"(?:password|pass|pwd|pw|пароль|ключ)[^\n:=—\-]{0,16}(?:[:=—\-]\s*|\s*\n+\s*)[`*|\"']?([^\s`*|\"']+)",
    re.IGNORECASE,
)
_PW_EMOJI_RE = re.compile(
    r"[🔑🔐🗝]\ufe0f?\s*(?:(?:password|pass|pwd|pw|пароль)\s*[:=—\-]?\s*)?[`*|\"']?([^\s`*|\"']+)",
    re.IGNORECASE,
)
_PW_BACKTICK_RE = re.compile(r"`([^`\n]{2,128})`")


def clean_pw_token(raw: str, *, verbatim: bool = False) -> str:
    token = raw.strip() if verbatim else raw.strip().strip("`*|\"'").rstrip(".,;")
    if not token or len(token) > 128 or "\n" in token or "\r" in token:
        return ""
    low = token.lower()
    if low.endswith((*ARCHIVE_SUFFIXES, ".txt", ".csv", ".log")):
        return ""
    return token


def slice_utf16_entity(text: str, offset: int, length: int) -> str:
    if offset < 0 or length <= 0:
        return ""
    encoded = text.encode("utf-16-le")
    start = offset * 2
    end = (offset + length) * 2
    if start >= len(encoded):
        return ""
    return encoded[start:end].decode("utf-16-le", errors="ignore")


def extract_passwords_from_text(text: str) -> list[str]:
    """Extract ordered candidate archive passwords from Telegram caption/message text."""
    if not text:
        return []
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str, *, verbatim: bool = False) -> None:
        cleaned = clean_pw_token(val, verbatim=verbatim)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for rx in (_PW_LABEL_RE, _PW_EMOJI_RE):
        for match in rx.finditer(text):
            _add(match.group(1))
    for match in _PW_BACKTICK_RE.finditer(text):
        _add(match.group(1), verbatim=True)
    return candidates


def caption_password(text: str) -> str:
    """Extract primary archive password from Telegram post caption."""
    found = extract_passwords_from_text(text)
    return found[0] if found else ""


def extract_message_passwords(msg: Any) -> list[str]:
    """Extract archive passwords from raw_text, markdown text, and code/spoiler Telegram entities."""
    raw = str(getattr(msg, "raw_text", "") or "")
    rendered = str(getattr(msg, "text", "") or "")
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str, *, verbatim: bool = False) -> None:
        cleaned = clean_pw_token(val, verbatim=verbatim)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for text in (raw, rendered):
        if text:
            for token in extract_passwords_from_text(text):
                _add(token, verbatim=True)

    entities = getattr(msg, "entities", None) or []
    if raw and entities:
        for ent in entities:
            if type(ent).__name__ not in _PW_ENTITY_TYPE_NAMES:
                continue
            offset = int(getattr(ent, "offset", -1))
            length = int(getattr(ent, "length", 0))
            snippet = slice_utf16_entity(raw, offset, length)
            for line in snippet.splitlines():
                _add(line, verbatim=True)
                for token in extract_passwords_from_text(line):
                    _add(token, verbatim=True)
    return candidates


def parse_archive_passwords(raw: Any) -> list[str]:
    """Validate optional config.archive_passwords as a list of strings."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(p, str) for p in raw):
        raise ValueError("archive_passwords must be a list of strings")
    cleaned = [p.strip() for p in raw if p.strip()]
    if len(cleaned) > MAX_CONFIG_ARCHIVE_PASSWORDS:
        raise ValueError(f"archive_passwords exceeds {MAX_CONFIG_ARCHIVE_PASSWORDS} entries")
    if any(len(p) > 128 for p in cleaned):
        raise ValueError("archive_passwords entry exceeds 128 characters")
    return list(dict.fromkeys(cleaned))


def dedupe_passwords(groups: Sequence[Sequence[str]], *, limit: int = MAX_ARCHIVE_PASSWORDS) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for pw in group:
            if pw not in seen:
                seen.add(pw)
                out.append(pw)
                if len(out) >= limit:
                    return out
    return out


def parse_exclude_keywords(raw: Any) -> list[str]:
    """Validate and normalize config.exclude_filename_keywords as a list of strings."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(k, str) for k in raw):
        raise ValueError("exclude_filename_keywords must be a list of strings")
    return [k.strip() for k in raw if k.strip()]


def should_skip_filename(fname: str, exclude_keywords: list[str]) -> str | None:
    """Return matching excluded keyword (case-insensitive) if filename should be skipped."""
    lower_name = fname.lower()
    for kw in exclude_keywords:
        token = kw.strip().lower()
        if token and token in lower_name:
            return token
    return None
