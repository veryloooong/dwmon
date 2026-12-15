from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditEvent, ScopeRule
from app.domain.classifiers import classify_identity, classify_severity
from app.domain.enums import IdentityClass, PasswordStatus, Severity, VerificationStatus
from app.repositories.protocols import (
    AccountRepository,
    ArtifactRepository,
    AuditRepository,
    FindingRepository,
    ScopeRepository,
)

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


class ReclassifyService:
    """Manage scope rules, retention/output settings, and reclassify findings on scope change."""

    def __init__(
        self,
        session: AsyncSession,
        scope_repo: ScopeRepository,
        findings: FindingRepository,
        accounts: AccountRepository,
        audit: AuditRepository,
        artifacts: ArtifactRepository,
    ) -> None:
        self._session = session
        self._scope = scope_repo
        self._findings = findings
        self._accounts = accounts
        self._audit = audit
        self._artifacts = artifacts

    async def get_settings(self) -> ScopeRule:
        return await self._scope.get_or_create_default()

    async def update_settings(
        self,
        actor: str,
        company_domains: list[str] | None = None,
        exclusion_patterns: list[str] | None = None,
        artifact_retention_max_mb: int | None = None,
        artifact_retention_ttl_days: int | None = None,
        output_settings: dict | None = None,
    ) -> ScopeRule:
        rule = await self._scope.get_or_create_default(for_update=True)
        diff: dict = {}
        lower_max_bytes = None
        shorter_ttl = None

        if company_domains is not None:
            normalized = sorted({d.strip().lower() for d in company_domains if d.strip()})
            if normalized != sorted(rule.company_domains):
                diff["company_domains"] = {"from": rule.company_domains, "to": normalized}
                rule.company_domains = normalized

        if exclusion_patterns is not None and exclusion_patterns != rule.exclusion_patterns:
            diff["exclusion_patterns"] = {"from": rule.exclusion_patterns, "to": exclusion_patterns}
            rule.exclusion_patterns = exclusion_patterns

        if artifact_retention_max_mb is not None and artifact_retention_max_mb != rule.artifact_retention_max_mb:
            if artifact_retention_max_mb < rule.artifact_retention_max_mb:
                lower_max_bytes = artifact_retention_max_mb * 1024 * 1024
            diff["artifact_retention_max_mb"] = {
                "from": rule.artifact_retention_max_mb,
                "to": artifact_retention_max_mb,
            }
            rule.artifact_retention_max_mb = artifact_retention_max_mb

        if (
            artifact_retention_ttl_days is not None
            and artifact_retention_ttl_days != rule.artifact_retention_ttl_days
        ):
            if artifact_retention_ttl_days < rule.artifact_retention_ttl_days:
                shorter_ttl = artifact_retention_ttl_days
            diff["artifact_retention_ttl_days"] = {
                "from": rule.artifact_retention_ttl_days,
                "to": artifact_retention_ttl_days,
            }
            rule.artifact_retention_ttl_days = artifact_retention_ttl_days

        if output_settings is not None and output_settings != rule.output_settings:
            diff["output_settings"] = {"from": rule.output_settings, "to": output_settings}
            rule.output_settings = output_settings

        if diff:
            rule.updated_at = datetime.now(UTC)
            await self._scope.save(rule)
            if shorter_ttl is not None or lower_max_bytes is not None:
                rescheduled = await self._artifacts.shorten_retention(
                    rule.updated_at, ttl_days=shorter_ttl, max_bytes=lower_max_bytes,
                )
                if rescheduled:
                    diff["retained_artifacts_rescheduled"] = rescheduled
            await self._audit.add(
                AuditEvent(
                    actor=actor,
                    action="settings.edit",
                    target_type="settings",
                    target_id=None,
                    diff=diff,
                )
            )
            await self._session.flush()
        return rule

    async def reclassify_all(self, actor: str) -> int:
        rule = await self._scope.get_or_create_default()
        active_findings = await self._findings.list_all_active()
        changed = 0
        account_stats: dict = {}

        for finding in active_findings:
            new_ic = classify_identity(finding.domain, finding.username, rule.company_domains)
            if new_ic.value != finding.identity_class:
                finding.identity_class = new_ic.value
                changed += 1
            if finding.verification_status == VerificationStatus.UNVERIFIED.value:
                new_sev = classify_severity(
                    new_ic, PasswordStatus(finding.password_status), finding.domain, rule.company_domains
                )
                if new_sev.value != finding.severity:
                    finding.severity = new_sev.value

            st = account_stats.setdefault(
                finding.account_id,
                {"count": 0, "max_sev": Severity.INFO.value, "ic": new_ic.value},
            )
            st["count"] += 1
            if _SEVERITY_RANK.get(finding.severity, 0) > _SEVERITY_RANK.get(st["max_sev"], 0):
                st["max_sev"] = finding.severity
            if _IDENTITY_RANK.get(new_ic.value, 0) > _IDENTITY_RANK.get(st["ic"], 0):
                st["ic"] = new_ic.value

        for acc in await self._accounts.list_all():
            if acc.id in account_stats:
                acc.identity_class = account_stats[acc.id]["ic"]
                acc.finding_count = account_stats[acc.id]["count"]
                acc.highest_severity = account_stats[acc.id]["max_sev"]
            else:
                acc.finding_count = 0
                acc.highest_severity = Severity.INFO.value

        await self._audit.add(
            AuditEvent(
                actor=actor,
                action="findings.reclassify",
                target_type="settings",
                target_id=None,
                diff={"updated_findings": changed, "total_scanned": len(active_findings)},
            )
        )
        await self._session.flush()
        return changed
