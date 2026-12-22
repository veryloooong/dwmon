from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Account, AuditEvent, Finding
from app.domain.enums import Severity, VerificationStatus
from app.repositories.protocols import AuditRepository, FindingRepository
from app.security.crypto import PasswordCipher

_SEVERITY_RANK = {
    Severity.P1_CONFIRMED.value: 5,
    Severity.P1_CANDIDATE.value: 4,
    Severity.P2.value: 3,
    Severity.P3.value: 2,
    Severity.INFO.value: 1,
}


class TriageService:
    """Analyst triage actions: update status/notes, soft-delete/restore, and audited reveal."""

    def __init__(
        self,
        session: AsyncSession,
        findings: FindingRepository,
        audit: AuditRepository,
        cipher: PasswordCipher,
    ) -> None:
        self._session = session
        self._findings = findings
        self._audit = audit
        self._cipher = cipher

    async def _get_or_raise(self, finding_id: UUID) -> Finding:
        finding = await self._findings.get_by_id(finding_id)
        if finding is None:
            raise LookupError(f"Finding {finding_id} not found")
        return finding

    async def reveal_password(self, finding_id: UUID, actor: str) -> str:
        finding = await self._get_or_raise(finding_id)
        if finding.deleted_at is not None:
            raise ValueError("Cannot reveal password of a soft-deleted finding")
        plaintext = self._cipher.decrypt(finding.password_encrypted)
        await self._audit.add(
            AuditEvent(
                actor=actor,
                action="password.reveal",
                target_type="finding",
                target_id=finding.id,
                diff={"username": finding.username, "domain": finding.domain},
            )
        )
        await self._session.flush()
        return plaintext

    async def update_finding(
        self,
        finding_id: UUID,
        actor: str,
        verification_status: VerificationStatus | None = None,
        severity: Severity | None = None,
        admin_notes: str | None = None,
    ) -> Finding:
        finding = await self._get_or_raise(finding_id)
        diff: dict = {}

        if verification_status is not None and verification_status.value != finding.verification_status:
            diff["verification_status"] = {"from": finding.verification_status, "to": verification_status.value}
            finding.verification_status = verification_status.value

        if severity is not None and severity.value != finding.severity:
            diff["severity"] = {"from": finding.severity, "to": severity.value}
            finding.severity = severity.value

        if admin_notes is not None and admin_notes != finding.admin_notes:
            diff["admin_notes"] = {"from": finding.admin_notes, "to": admin_notes}
            finding.admin_notes = admin_notes

        if diff:
            if "severity" in diff:
                await self._session.flush()
                await self._sync_account_stats(finding.account_id)
            action = "finding.edit_notes" if list(diff.keys()) == ["admin_notes"] else "finding.update_status"
            await self._audit.add(
                AuditEvent(
                    actor=actor,
                    action=action,
                    target_type="finding",
                    target_id=finding.id,
                    diff=diff,
                )
            )
            await self._session.flush()
        return finding

    async def _sync_account_stats(self, account_id: UUID) -> None:
        account = await self._session.get(Account, account_id)
        if account is None:
            return
        active = await self._findings.list_by_account(account_id, include_deleted=False)
        account.finding_count = len(active)
        if active:
            account.highest_severity = max(
                (f.severity for f in active),
                key=lambda s: _SEVERITY_RANK.get(s, 0),
            )
        else:
            account.highest_severity = Severity.INFO.value

    async def soft_delete_finding(self, finding_id: UUID, actor: str, reason: str) -> Finding:
        clean_reason = reason.strip()
        if not clean_reason:
            raise ValueError("Soft delete requires a non-empty reason")
        finding = await self._get_or_raise(finding_id)
        if finding.deleted_at is None:
            finding.deleted_at = datetime.now(UTC)
            finding.delete_reason = clean_reason
            await self._session.flush()
            await self._sync_account_stats(finding.account_id)
            await self._audit.add(
                AuditEvent(
                    actor=actor,
                    action="finding.soft_delete",
                    target_type="finding",
                    target_id=finding.id,
                    diff={"reason": clean_reason},
                )
            )
            await self._session.flush()
        return finding

    async def restore_finding(self, finding_id: UUID, actor: str) -> Finding:
        finding = await self._get_or_raise(finding_id)
        if finding.deleted_at is not None:
            prev_reason = finding.delete_reason
            finding.deleted_at = None
            finding.delete_reason = None
            await self._session.flush()
            await self._sync_account_stats(finding.account_id)
            await self._audit.add(
                AuditEvent(
                    actor=actor,
                    action="finding.restore",
                    target_type="finding",
                    target_id=finding.id,
                    diff={"previous_reason": prev_reason},
                )
            )
            await self._session.flush()
        return finding
