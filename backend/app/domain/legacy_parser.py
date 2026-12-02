import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any


@dataclass(slots=True)
class ParsedLegacyNote:
    """Structured fields extracted from legacy semicolon-delimited CSV notes."""

    source_url: str | None = None
    login_host: str | None = None
    raw_source_file: str | None = None
    breach_name: str | None = None
    victim_hash: str | None = None
    external_record_id: str | None = None
    hibp_pwned_count: int | None = None
    occurred_date_hint: date | None = None
    discovered_at: datetime | None = None
    retrieved_at: datetime | None = None
    legacy_metadata: dict[str, Any] = field(default_factory=dict)
    admin_notes: str | None = None  # Always None for migrated legacy rows


_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_HIBP_SEEN_RE = re.compile(r"^HIBP Pwned Passwords:\s*seen\s+([\d,]+)\s+times?$", re.I)
_URL_RE = re.compile(r"^(?:URL\s+)?((?:https?|ftp)://\S+)$", re.I)

_BOILERPLATE_EXACT = {
    "not validated",
    "no login test performed",
    "hibp not applicable to masked value",
    "hibp pwned passwords: not seen",
    "email not captured",
    "not cracked",
    "not an email",
    "external account on external site",
    "synthetic/migration-style account name",
    "plaintext in stealer log",
    "plaintext in credential leak",
    "plaintext in dump",
    "plaintext in combo dump",
    "plaintext in channel drop",
    "plaintext in bot drop",
    "censored password (asterisks)",
    "censored or hash-like value in dump",
    "censored or hash-like value in channel drop",
    "sha1 hash only",
    "0x-prefixed hash",
    "no password value in this record",
    "null value in dump",
    "password shorter than 6 characters",
}


_ORG_BOILERPLATE_RE = re.compile(
    r"^(?:[a-z0-9._-]+\s+(?:company-domain account|local username)|"
    r"third-party user of [a-z0-9._-]+\s+service|"
    r"victim log matched [a-z0-9._-]+\s+search|"
    r"local username on [a-z0-9._-]+\s+service host)$",
    re.I,
)


def _parse_date(val: str) -> date | None:
    m = _DATE_RE.search(val)
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


def _to_utc_midnight(d: date | None) -> datetime | None:
    if d is None:
        return None
    return datetime(d.year, d.month, d.day, tzinfo=UTC)


class LegacyNoteParser:
    """Parse legacy CSV `notes` across OathNet, IntelX, InsecureWeb, Secretline, Telegram, BreachDirectory."""

    def parse(self, source_label: str, notes: str) -> ParsedLegacyNote:
        result = ParsedLegacyNote()
        if not notes or not notes.strip():
            return result

        tokens = [t.strip() for t in notes.split(";") if t.strip()]
        extra: list[str] = []

        for idx, tok in enumerate(tokens):
            low = tok.lower()
            if low in _BOILERPLATE_EXACT or _ORG_BOILERPLATE_RE.match(low):
                continue

            if m := _HIBP_SEEN_RE.match(tok):
                result.hibp_pwned_count = int(m.group(1).replace(",", ""))
                continue

            if low.startswith("hibp not applicable"):
                continue

            if m := _URL_RE.match(tok):
                url = m.group(1).rstrip("),.")
                if result.source_url is None:
                    result.source_url = url
                continue

            if low.startswith("oathnet manual html extract:"):
                term = tok.split(":", 1)[1].strip()
                if term:
                    result.legacy_metadata["search_term"] = term
                continue

            if low.startswith("file "):
                result.raw_source_file = tok[5:].strip()
                continue

            if low.startswith("host "):
                result.login_host = tok[5:].strip().lower()
                continue

            if low.startswith("victim hash "):
                val = tok[12:].strip()
                if val.lower() != "none":
                    result.victim_hash = val
                continue

            if low.startswith("stolen "):
                if d := _parse_date(tok[7:]):
                    result.occurred_date_hint = d
                continue

            if low.startswith("discovered "):
                if d := _parse_date(tok[11:]):
                    result.discovered_at = _to_utc_midnight(d)
                continue

            if low.startswith("retrieved ") or low.startswith("api retrieval "):
                if d := _parse_date(tok):
                    result.retrieved_at = _to_utc_midnight(d)
                continue

            if low.startswith("email domain "):
                continue

            if low.startswith("systemid "):
                result.external_record_id = tok[9:].strip()
                continue

            if low.startswith("breachid "):
                result.external_record_id = tok[9:].strip()
                continue

            if low.startswith("leak "):
                leak_val = tok[5:].strip()
                if leak_val.lower() not in ("unknown", "unknown leak"):
                    result.breach_name = leak_val
                continue

            if low.startswith("source ") and source_label.startswith("BreachDirectory"):
                result.breach_name = tok[7:].strip()
                continue

            if low.startswith("victim domain "):
                vdom = tok[14:].strip()
                if vdom.lower() != "unknown":
                    result.legacy_metadata["victim_domain"] = vdom
                continue

            if low.startswith("employee flag "):
                val = tok[14:].strip().lower()
                if val in ("true", "false"):
                    result.legacy_metadata["employee_flag"] = val == "true"
                continue

            if low.startswith("intelx "):
                result.legacy_metadata["intelx_bucket"] = tok[7:].strip()
                continue

            if low.startswith("secretline ulp dump "):
                result.raw_source_file = tok[len("Secretline ULP dump ") :].strip()
                continue

            if low.startswith("telegram channel drop "):
                parts = tok[len("Telegram channel drop ") :].strip().split()
                if len(parts) >= 2:
                    result.legacy_metadata["telegram_channel"] = parts[0]
                    result.raw_source_file = parts[-1]
                elif parts:
                    result.raw_source_file = parts[0]
                continue

            if low.startswith("telegram bot drop "):
                result.raw_source_file = tok[len("Telegram bot drop ") :].strip()
                continue

            if low in ("insecureweb dark web api export", "breachdirectory rapidapi func=auto"):
                continue

            # IntelX second token is often the dump filename when not matched above
            if (
                source_label.startswith("IntelX:")
                and idx == 1
                and result.raw_source_file is None
                and not low.startswith("http")
            ):
                result.raw_source_file = tok
                continue

            extra.append(tok)

        if extra:
            result.legacy_metadata["extra_tokens"] = extra
        return result
