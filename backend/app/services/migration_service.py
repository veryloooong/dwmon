import csv
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Account, Finding
from app.domain.classifiers import (
    build_dedupe_key,
    classify_identity,
    classify_severity,
    email_domain,
    is_third_party,
    mask_password,
    normalize_domain_and_url,
    password_sha256_prefix,
    password_status,
)
from app.domain.enums import IdentityClass, Severity, VerificationStatus
from app.domain.legacy_parser import LegacyNoteParser
from app.repositories.protocols import AccountRepository, FindingRepository, ScopeRepository
from app.security.crypto import PasswordCipher

_SEVERITY_RANK = {
    Severity.P1_CONFIRMED.value: 5,
    Severity.P1_CANDIDATE.value: 4,
    Severity.P2.value: 3,
    Severity.P3.value: 2,
    Severity.INFO.value: 1,
}

_IDENTITY_RANK = {
    IdentityClass.COMPANY_EMAIL.value: 5,
    IdentityClass.COMPANY_LOCAL.value: 4,
    IdentityClass.TENANT_VARIANT.value: 3,
    IdentityClass.THIRD_PARTY.value: 2,
    IdentityClass.EXTERNAL_SITE.value: 1,
}


def _clip(value: str | None, limit: int) -> str | None:
    return value[:limit] if value is not None else None


@dataclass(slots=True)
class MigrationReport:
    rows_read: int = 0
    inserted: int = 0
    skipped_duplicates: int = 0
    unparsed_token_rows: int = 0
    sheet_counts: dict[str, int] = field(
        default_factory=lambda: {"leaked": 0, "partial": 0, "none": 0, "third_party": 0}
    )


class MigrationService:
    """Idempotent importer from legacy `leaked-credentials.csv` into normalized tables."""

    def __init__(
        self,
        session: AsyncSession,
        accounts: AccountRepository,
        findings: FindingRepository,
        scope_repo: ScopeRepository,
        cipher: PasswordCipher,
    ) -> None:
        self._session = session
        self._accounts = accounts
        self._findings = findings
        self._scope = scope_repo
        self._cipher = cipher
        self._parser = LegacyNoteParser()

    async def migrate_csv(self, csv_path: Path, dry_run: bool = False) -> MigrationReport:
        rule = await self._scope.get_or_create_default()
        company_domains = tuple(rule.company_domains)
        report = MigrationReport()
        seen_in_run: set[str] = set()
        account_cache: dict[str, Account] = {}

        with csv_path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))

        report.rows_read = len(rows)
        now = datetime.now(UTC)

        for row in rows:
            raw_domain = (row.get("domain") or "").strip()
            username = (row.get("username") or "").strip()
            password = row.get("password") or ""
            raw_date = (row.get("date") or "").strip()
            source_label = (row.get("source") or "").strip()
            notes = row.get("notes") or ""

            parsed_note = self._parser.parse(source_label, notes)
            if parsed_note.legacy_metadata.get("extra_tokens"):
                report.unparsed_token_rows += 1

            norm_domain, source_url = normalize_domain_and_url(raw_domain, parsed_note.source_url)

            occurred_date: date | None = None
            if raw_date:
                try:
                    occurred_date = date.fromisoformat(raw_date)
                except ValueError:
                    occurred_date = parsed_note.occurred_date_hint

            pw_stat = password_status(password)
            if is_third_party(username, company_domains):
                report.sheet_counts["third_party"] += 1
            else:
                report.sheet_counts[pw_stat.value] += 1

            dedupe_key = build_dedupe_key(username, password, norm_domain, occurred_date, source_label)
            if dedupe_key in seen_in_run:
                report.skipped_duplicates += 1
                continue
            seen_in_run.add(dedupe_key)

            existing = await self._findings.get_by_dedupe_key(dedupe_key)
            if existing is not None:
                report.skipped_duplicates += 1
                continue

            uname_lower = username.lower()[:320]
            display_username = username[:320]
            edom = email_domain(username)[:255]
            ic = classify_identity(norm_domain, username, company_domains)
            sev = classify_severity(ic, pw_stat, norm_domain, company_domains)
            trunc_domain = norm_domain[:255]
            trunc_login_host = (parsed_note.login_host or norm_domain)[:255]
            trunc_masked = mask_password(password)[:512]
            encrypted_pw = self._cipher.encrypt(password)
            sha_prefix = password_sha256_prefix(password)
            trunc_source_label = source_label[:128]
            trunc_raw_file = _clip(parsed_note.raw_source_file, 512)
            trunc_breach = _clip(parsed_note.breach_name, 255)
            trunc_victim_hash = _clip(parsed_note.victim_hash, 128)
            trunc_ext_id = _clip(parsed_note.external_record_id, 128)

            report.inserted += 1
            if dry_run:
                continue

            acc = account_cache.get(uname_lower)
            if acc is None:
                acc = await self._accounts.get_by_username_lower(uname_lower)
                if acc is None:
                    acc = Account(
                        username_lower=uname_lower,
                        display_username=display_username,
                        email_domain=edom,
                        identity_class=ic.value,
                        finding_count=0,
                        highest_severity=sev.value,
                        first_seen_at=parsed_note.retrieved_at or now,
                        last_seen_at=parsed_note.retrieved_at or now,
                    )
                    await self._accounts.upsert(acc)
                account_cache[uname_lower] = acc

            acc.finding_count += 1
            if _SEVERITY_RANK.get(sev.value, 0) > _SEVERITY_RANK.get(acc.highest_severity, 0):
                acc.highest_severity = sev.value
            if _IDENTITY_RANK.get(ic.value, 0) > _IDENTITY_RANK.get(acc.identity_class, 0):
                acc.identity_class = ic.value

            finding = Finding(
                dedupe_key=dedupe_key,
                account_id=acc.id,
                domain=trunc_domain,
                login_host=trunc_login_host,
                source_url=source_url,
                username=display_username,
                username_lower=uname_lower,
                email_domain=edom,
                identity_class=ic.value,
                password_status=pw_stat.value,
                password_length=len(password),
                password_masked=trunc_masked,
                password_encrypted=encrypted_pw,
                password_sha256_prefix=sha_prefix,
                hibp_pwned_count=parsed_note.hibp_pwned_count,
                occurred_date=occurred_date,
                discovered_at=parsed_note.discovered_at,
                retrieved_at=parsed_note.retrieved_at or now,
                source_label=trunc_source_label,
                raw_source_file=trunc_raw_file,
                breach_name=trunc_breach,
                victim_hash=trunc_victim_hash,
                external_record_id=trunc_ext_id,
                legacy_metadata=parsed_note.legacy_metadata,
                verification_status=VerificationStatus.UNVERIFIED.value,
                severity=sev.value,
                admin_notes=None,
            )
            await self._findings.add(finding)

        if not dry_run:
            await self._session.flush()
        return report
