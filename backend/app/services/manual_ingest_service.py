from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Account, AuditEvent, Finding
from app.domain.classifiers import (
    build_dedupe_key,
    classify_identity,
    classify_severity,
    email_domain,
    is_excluded_match,
    mask_password,
    normalize_domain_and_url,
    password_sha256_prefix,
    password_status,
)
from app.domain.enums import IDENTITY_RANK, SEVERITY_RANK, PasswordStatus, VerificationStatus
from app.enrichers.hibp import EnricherPlugin
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
)
from app.security.crypto import PasswordCipher

DEFAULT_MANUAL_SOURCE_LABEL = "Manual entry"


@dataclass(slots=True)
class ManualFindingInput:
    domain: str
    username: str
    password: str = ""
    source_label: str = DEFAULT_MANUAL_SOURCE_LABEL
    occurred_date: date | None = None
    source_url: str | None = None
    breach_name: str | None = None
    admin_notes: str | None = None


@dataclass(slots=True)
class ManualIngestResult:
    created_count: int = 0
    duplicate_count: int = 0
    rejected_count: int = 0
    findings: list[Finding] = field(default_factory=list)


class ManualIngestService:
    """Directly classify, encrypt, HIBP-enrich, and store analyst-entered findings."""

    def __init__(
        self,
        session: AsyncSession,
        accounts: SqlAlchemyAccountRepository,
        findings: SqlAlchemyFindingRepository,
        scope_repo: SqlAlchemyScopeRepository,
        audit: SqlAlchemyAuditRepository,
        cipher: PasswordCipher,
        hibp: EnricherPlugin | None = None,
    ) -> None:
        self._session = session
        self._accounts = accounts
        self._findings = findings
        self._scope = scope_repo
        self._audit = audit
        self._cipher = cipher
        self._hibp = hibp

    async def ingest_batch(
        self, items: list[ManualFindingInput], actor: str
    ) -> ManualIngestResult:
        rule = await self._scope.get_or_create_default()
        company_domains = tuple(rule.company_domains or [])
        exclusion_patterns = tuple(rule.exclusion_patterns or [])

        result = ManualIngestResult()
        seen_keys: set[str] = set()
        hibp_cache: dict[str, int | None] = {}
        now = datetime.now(UTC)

        for item in items:
            raw_domain = (item.domain or "").strip()
            username = (item.username or "").strip()
            raw_url = (item.source_url or "").strip() or None
            if not raw_domain or not username:
                result.rejected_count += 1
                continue

            norm_dom, src_url = normalize_domain_and_url(raw_domain, raw_url)
            if not norm_dom or len(norm_dom) > 255 or len(username) > 320:
                result.rejected_count += 1
                continue
            if is_excluded_match(norm_dom, username, exclusion_patterns):
                result.rejected_count += 1
                continue

            source_label = (item.source_label or "").strip()[:128] or DEFAULT_MANUAL_SOURCE_LABEL
            password = item.password or ""
            dedupe_key = build_dedupe_key(
                username, password, norm_dom, item.occurred_date, source_label
            )
            if dedupe_key in seen_keys or (await self._findings.get_by_dedupe_key(dedupe_key)) is not None:
                result.duplicate_count += 1
                continue
            seen_keys.add(dedupe_key)

            pw_stat = password_status(password)
            ic = classify_identity(norm_dom, username, company_domains)
            sev = classify_severity(ic, pw_stat, norm_dom, company_domains)

            hibp_count: int | None = None
            if pw_stat == PasswordStatus.LEAKED and self._hibp is not None:
                if password in hibp_cache:
                    hibp_count = hibp_cache[password]
                else:
                    try:
                        hibp_count = await self._hibp.lookup_password(password)
                    except Exception:
                        hibp_count = None
                    hibp_cache[password] = hibp_count

            uname_lower = username.lower()
            em_dom = email_domain(username)[:255]
            acc = await self._accounts.get_by_username_lower(uname_lower)
            if acc is None:
                acc = Account(
                    username_lower=uname_lower,
                    display_username=username,
                    email_domain=em_dom,
                    identity_class=ic.value,
                    finding_count=0,
                    highest_severity=sev.value,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                await self._accounts.upsert(acc)
            acc.finding_count += 1
            acc.last_seen_at = now
            if SEVERITY_RANK.get(sev.value, 0) > SEVERITY_RANK.get(acc.highest_severity, 0):
                acc.highest_severity = sev.value
            if IDENTITY_RANK.get(ic.value, 0) > IDENTITY_RANK.get(acc.identity_class, 0):
                acc.identity_class = ic.value

            breach_name = (item.breach_name or "").strip()[:255] or None
            admin_notes = (item.admin_notes or "").strip() or None
            finding = Finding(
                dedupe_key=dedupe_key,
                account_id=acc.id,
                source_id=None,
                first_run_id=None,
                artifact_id=None,
                domain=norm_dom[:255],
                login_host=norm_dom[:255],
                source_url=src_url,
                username=username[:320],
                username_lower=uname_lower[:320],
                email_domain=em_dom,
                identity_class=ic.value,
                password_status=pw_stat.value,
                password_length=len(password),
                password_masked=mask_password(password)[:512],
                password_encrypted=self._cipher.encrypt(password),
                password_sha256_prefix=password_sha256_prefix(password),
                hibp_pwned_count=hibp_count,
                occurred_date=item.occurred_date,
                discovered_at=now,
                retrieved_at=now,
                source_label=source_label,
                raw_source_file=None,
                breach_name=breach_name,
                victim_hash=None,
                external_record_id=None,
                legacy_metadata={"manual_entry": True},
                verification_status=VerificationStatus.UNVERIFIED.value,
                severity=sev.value,
                admin_notes=admin_notes,
            )
            await self._findings.add(finding)
            await self._audit.add(
                AuditEvent(
                    actor=actor,
                    action="finding.manual_create",
                    target_type="finding",
                    target_id=finding.id,
                    diff={
                        "domain": finding.domain,
                        "username": finding.username,
                        "source_label": finding.source_label,
                        "password_status": finding.password_status,
                        "identity_class": finding.identity_class,
                        "severity": finding.severity,
                    },
                )
            )
            result.findings.append(finding)
            result.created_count += 1

        await self._session.commit()
        return result
