import json
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    Account,
    AssistantHistory,
    AuditEvent,
    Finding,
    Notification,
    NotificationRead,
    PipelineRun,
    RunStage,
    Source,
    User,
)
from app.domain.enums import Severity
from app.enrichers.quota import QuotaGuard
from app.security.crypto import FernetPasswordCipher

_SEVERITY_RANK: tuple[str, ...] = (
    Severity.P1_CONFIRMED.value,
    Severity.P1_CANDIDATE.value,
    Severity.P2.value,
    Severity.P3.value,
    Severity.INFO.value,
)


def _numeric_metrics(metrics: dict | None) -> dict[str, int | float | bool]:
    """Return only scalar numeric/bool counters; omit strings, samples, and untrusted payloads."""
    if not isinstance(metrics, dict):
        return {}
    return {
        str(k): v
        for k, v in metrics.items()
        if isinstance(v, (int, float, bool))
    }


class AssistantReads(Protocol):
    async def summary(self) -> dict: ...
    async def sources(self, enabled_only: bool, kind: str | None, limit: int) -> list[dict]: ...
    async def findings_breakdown(self, since_hours: int | None) -> dict: ...
    async def findings(
        self,
        username: str | None,
        domain: str | None,
        severity: str | None,
        verification_status: str | None,
        identity_class: str | None,
        source_label: str | None,
        since_hours: int | None,
        limit: int,
    ) -> list[dict]: ...
    async def top_accounts(
        self, min_severity: str | None, identity_class: str | None, limit: int
    ) -> list[dict]: ...
    async def runs(self, source_id: UUID | None, status: str | None, limit: int) -> list[dict]: ...
    async def run_stages(self, run_id: UUID) -> list[dict]: ...
    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]: ...
    async def notifications(self, unread_only: bool, level: str | None, limit: int) -> list[dict]: ...


class SqlAlchemyAssistantReads:
    """Project only approved columns. Never load raw findings, secrets, or run logs."""

    def __init__(self, session: AsyncSession, user_id: UUID | None = None):
        self.session = session
        self.user_id = user_id

    async def summary(self) -> dict:
        counts = select(
            select(func.count(Finding.id)).where(Finding.deleted_at.is_(None)).scalar_subquery(),
            select(func.count(PipelineRun.id)).where(PipelineRun.status == "running").scalar_subquery(),
            select(func.count(Source.id)).where(Source.enabled.is_(True)).scalar_subquery(),
        )
        findings, running, enabled = (await self.session.execute(counts)).one()
        return {"findings_total": findings, "running_jobs": running, "enabled_sources": enabled}

    async def has_matching_password_prefix(self, prefixes: set[str]) -> bool:
        if not prefixes:
            return False
        hit = await self.session.scalar(
            select(Finding.id).where(Finding.password_sha256_prefix.in_(prefixes)).limit(1)
        )
        return hit is not None

    async def sources(self, enabled_only: bool, kind: str | None, limit: int) -> list[dict]:
        stmt = select(
            Source.id,
            Source.name,
            Source.kind,
            Source.enabled,
            Source.cron_expr,
            Source.catch_up,
            Source.checkpoint,
            Source.updated_at,
        )
        if enabled_only:
            stmt = stmt.where(Source.enabled.is_(True))
        if kind:
            stmt = stmt.where(Source.kind == kind)
        rows = await self.session.execute(stmt.order_by(Source.name).limit(limit))
        items: list[dict] = []
        for sid, name, skind, enabled, cron_expr, catch_up, checkpoint, updated_at in rows:
            cp = checkpoint if isinstance(checkpoint, dict) else {}
            seen_count = sum(
                len(cp[key]) for key in ("seen", "seen_ids") if isinstance(cp.get(key), list)
            )
            raw_last_run = cp.get("last_run")
            items.append({
                "id": sid,
                "name": name,
                "kind": skind,
                "enabled": enabled,
                "cron_expr": cron_expr,
                "catch_up": catch_up,
                "last_run": raw_last_run if isinstance(raw_last_run, str) else None,
                "seen_count": seen_count,
                "updated_at": updated_at,
            })
        return items

    async def findings_breakdown(self, since_hours: int | None) -> dict:
        now = datetime.now(UTC)
        base_conds = [Finding.deleted_at.is_(None)]
        if since_hours is not None:
            base_conds.append(Finding.retrieved_at >= now - timedelta(hours=since_hours))

        total = int((await self.session.scalar(select(func.count(Finding.id)).where(*base_conds))) or 0)
        new_24h = int(
            (
                await self.session.scalar(
                    select(func.count(Finding.id)).where(
                        Finding.deleted_at.is_(None),
                        Finding.retrieved_at >= now - timedelta(hours=24),
                    )
                )
            )
            or 0
        )
        new_7d = int(
            (
                await self.session.scalar(
                    select(func.count(Finding.id)).where(
                        Finding.deleted_at.is_(None),
                        Finding.retrieved_at >= now - timedelta(days=7),
                    )
                )
            )
            or 0
        )

        async def _grouped(col) -> dict[str, int]:
            rows = await self.session.execute(
                select(col, func.count(Finding.id)).where(*base_conds).group_by(col)
            )
            return {str(key): int(cnt) for key, cnt in rows}

        src_rows = await self.session.execute(
            select(Finding.source_label, func.count(Finding.id).label("cnt"))
            .where(*base_conds)
            .group_by(Finding.source_label)
            .order_by(func.count(Finding.id).desc(), Finding.source_label)
            .limit(15)
        )
        dom_rows = await self.session.execute(
            select(Finding.domain, func.count(Finding.id).label("cnt"))
            .where(*base_conds)
            .group_by(Finding.domain)
            .order_by(func.count(Finding.id).desc(), Finding.domain)
            .limit(15)
        )
        return {
            "total": total,
            "new_24h": new_24h,
            "new_7d": new_7d,
            "by_severity": await _grouped(Finding.severity),
            "by_verification_status": await _grouped(Finding.verification_status),
            "by_identity_class": await _grouped(Finding.identity_class),
            "top_sources": [{"source_label": label, "count": int(cnt)} for label, cnt in src_rows],
            "top_domains": [{"domain": dom, "count": int(cnt)} for dom, cnt in dom_rows],
        }

    async def findings(
        self,
        username: str | None,
        domain: str | None,
        severity: str | None,
        verification_status: str | None,
        identity_class: str | None,
        source_label: str | None,
        since_hours: int | None,
        limit: int,
    ) -> list[dict]:
        stmt = select(
            Finding.username,
            Finding.domain,
            Finding.password_masked,
            Finding.severity,
            Finding.verification_status,
            Finding.identity_class,
            Finding.source_label,
            Finding.hibp_pwned_count,
            Finding.retrieved_at,
        ).where(Finding.deleted_at.is_(None))
        if username:
            stmt = stmt.where(Finding.username_lower == username.lower())
        if domain:
            stmt = stmt.where(Finding.domain == domain.lower())
        if severity:
            stmt = stmt.where(Finding.severity == severity)
        if verification_status:
            stmt = stmt.where(Finding.verification_status == verification_status)
        if identity_class:
            stmt = stmt.where(Finding.identity_class == identity_class)
        if source_label:
            stmt = stmt.where(Finding.source_label == source_label)
        if since_hours is not None:
            stmt = stmt.where(Finding.retrieved_at >= datetime.now(UTC) - timedelta(hours=since_hours))
        rows = await self.session.execute(stmt.order_by(Finding.retrieved_at.desc()).limit(limit))
        return [dict(row) for row in rows.mappings()]

    async def top_accounts(
        self, min_severity: str | None, identity_class: str | None, limit: int
    ) -> list[dict]:
        stmt = select(
            Account.display_username.label("username"),
            Account.email_domain,
            Account.identity_class,
            Account.finding_count,
            Account.highest_severity,
            Account.first_seen_at,
            Account.last_seen_at,
        ).where(Account.finding_count > 0)
        if min_severity and min_severity in _SEVERITY_RANK:
            eligible = _SEVERITY_RANK[: _SEVERITY_RANK.index(min_severity) + 1]
            stmt = stmt.where(Account.highest_severity.in_(eligible))
        if identity_class:
            stmt = stmt.where(Account.identity_class == identity_class)
        rows = await self.session.execute(
            stmt.order_by(Account.finding_count.desc(), Account.last_seen_at.desc()).limit(limit)
        )
        return [dict(row) for row in rows.mappings()]

    async def runs(self, source_id: UUID | None, status: str | None, limit: int) -> list[dict]:
        stmt = (
            select(
                PipelineRun.id,
                PipelineRun.source_id,
                Source.name.label("source_name"),
                PipelineRun.trigger,
                PipelineRun.status,
                PipelineRun.started_at,
                PipelineRun.finished_at,
                PipelineRun.metrics,
            )
            .outerjoin(Source, Source.id == PipelineRun.source_id)
        )
        if source_id:
            stmt = stmt.where(PipelineRun.source_id == source_id)
        if status:
            stmt = stmt.where(PipelineRun.status == status)
        rows = await self.session.execute(stmt.order_by(PipelineRun.started_at.desc()).limit(limit))
        return [
            {
                "id": row["id"],
                "source_id": row["source_id"],
                "source_name": row["source_name"],
                "trigger": row["trigger"],
                "status": row["status"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "metrics": _numeric_metrics(row["metrics"]),
            }
            for row in rows.mappings()
        ]

    async def run_stages(self, run_id: UUID) -> list[dict]:
        stmt = (
            select(
                RunStage.stage,
                RunStage.status,
                RunStage.started_at,
                RunStage.finished_at,
                RunStage.metrics,
            )
            .where(RunStage.run_id == run_id)
            .order_by(RunStage.started_at.asc().nulls_last(), RunStage.id.asc())
        )
        rows = await self.session.execute(stmt)
        return [
            {
                "stage": row["stage"],
                "status": row["status"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "metrics": _numeric_metrics(row["metrics"]),
            }
            for row in rows.mappings()
        ]

    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]:
        stmt = select(Source.id, Source.name, Source.quota_state)
        if source_id:
            stmt = stmt.where(Source.id == source_id)
        rows = await self.session.execute(stmt.order_by(Source.name, Source.id).limit(limit))
        now = datetime.now(UTC)
        return [
            {
                "source_id": sid,
                "source_name": sname,
                "limit": state.get("limit"),
                "used": state.get("used", 0),
                "blocked": QuotaGuard(state).is_blocked(now),
            }
            for sid, sname, state in rows
        ]

    async def notifications(self, unread_only: bool, level: str | None, limit: int) -> list[dict]:
        if self.user_id is not None:
            is_read = (
                select(NotificationRead.notification_id)
                .where(
                    NotificationRead.notification_id == Notification.id,
                    NotificationRead.user_id == self.user_id,
                )
                .exists()
            )
        else:
            is_read = Notification.read
        stmt = select(
            Notification.id,
            Notification.level,
            Notification.title,
            Notification.run_id,
            Notification.finding_id,
            Notification.created_at,
            is_read.label("read"),
        )
        if unread_only:
            stmt = stmt.where(~is_read)
        if level:
            stmt = stmt.where(Notification.level == level)
        rows = await self.session.execute(
            stmt.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit)
        )
        return [
            {
                "id": row["id"],
                "level": row["level"],
                "title": row["title"],
                "run_id": row["run_id"],
                "finding_id": row["finding_id"],
                "created_at": row["created_at"],
                "read": bool(row["read"]),
            }
            for row in rows.mappings()
        ]


class Conversations:
    def __init__(self, session: AsyncSession, cipher: FernetPasswordCipher, user_id: UUID):
        self.session = session
        self.cipher = cipher
        self.user_id = user_id

    async def load(self) -> list[dict]:
        row = await self.session.get(AssistantHistory, self.user_id)
        return json.loads(self.cipher.decrypt_bytes(row.exchanges)) if row else []

    async def append(self, revision: UUID, message: str, reply: str) -> None:
        await self.lock()
        history = await self.load()
        history.append({"revision": str(revision), "message": message, "reply": reply})
        data = self.cipher.encrypt_bytes(json.dumps(history[-50:], ensure_ascii=False).encode())
        await self.session.merge(AssistantHistory(user_id=self.user_id, exchanges=data))

    async def clear(self) -> None:
        await self.lock()
        row = await self.session.get(AssistantHistory, self.user_id)
        if row:
            await self.session.delete(row)

    async def lock(self) -> None:
        await self.session.execute(select(User.id).where(User.id == self.user_id).with_for_update())

    async def tokens_used_24h(self) -> int:
        rows = (
            await self.session.execute(
                select(AuditEvent.diff).where(
                    AuditEvent.target_id == self.user_id,
                    AuditEvent.action == "assistant.usage",
                    AuditEvent.created_at >= datetime.now(UTC) - timedelta(hours=24),
                )
            )
        ).scalars().all()
        total = 0
        for diff in rows:
            if isinstance(diff, dict) and isinstance(diff.get("tokens"), int):
                total += max(0, diff["tokens"])
        return total

    async def admit(self, action: str, *, daily_token_budget: int | None = None) -> bool:
        await self.lock()
        count = await self.session.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.target_id == self.user_id,
                AuditEvent.action == action,
                AuditEvent.created_at >= datetime.now(UTC) - timedelta(minutes=1),
            )
        )
        if (count or 0) >= 10:
            return False
        if daily_token_budget is not None and await self.tokens_used_24h() >= daily_token_budget:
            return False
        return True
