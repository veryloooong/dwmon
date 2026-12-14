import json
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AssistantHistory, AuditEvent, Finding, PipelineRun, Source, User
from app.enrichers.quota import QuotaGuard
from app.security.crypto import FernetPasswordCipher


class AssistantReads(Protocol):
    async def summary(self) -> dict: ...
    async def findings(self, username: str | None, domain: str | None, limit: int) -> list[dict]: ...
    async def runs(self, source_id: UUID | None, limit: int) -> list[dict]: ...
    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]: ...


class SqlAlchemyAssistantReads:
    """Project only approved columns. Never load raw findings or run logs."""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def summary(self) -> dict:
        counts = select(
            select(func.count(Finding.id)).where(Finding.deleted_at.is_(None)).scalar_subquery(),
            select(func.count(PipelineRun.id)).where(PipelineRun.status == "running").scalar_subquery(),
            select(func.count(Source.id)).where(Source.enabled.is_(True)).scalar_subquery(),
        )
        findings, running, enabled = (await self.session.execute(counts)).one()
        return {"findings_total": findings, "running_jobs": running, "enabled_sources": enabled}

    async def findings(self, username: str | None, domain: str | None, limit: int) -> list[dict]:
        stmt = select(
            Finding.username,
            Finding.domain,
            Finding.password_masked,
            Finding.severity,
            Finding.verification_status,
        ).where(Finding.deleted_at.is_(None))
        if username:
            stmt = stmt.where(Finding.username_lower == username.lower())
        if domain:
            stmt = stmt.where(Finding.domain == domain.lower())
        rows = await self.session.execute(stmt.order_by(Finding.retrieved_at.desc()).limit(limit))
        return [dict(row) for row in rows.mappings()]

    async def runs(self, source_id: UUID | None, limit: int) -> list[dict]:
        stmt = select(
            PipelineRun.source_id, PipelineRun.status, PipelineRun.started_at, PipelineRun.finished_at
        )
        if source_id:
            stmt = stmt.where(PipelineRun.source_id == source_id)
        rows = await self.session.execute(stmt.order_by(PipelineRun.started_at.desc()).limit(limit))
        return [dict(row) for row in rows.mappings()]

    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]:
        stmt = select(Source.id, Source.quota_state)
        if source_id:
            stmt = stmt.where(Source.id == source_id)
        rows = await self.session.execute(stmt.order_by(Source.id).limit(limit))
        now = datetime.now(UTC)
        return [
            {
                "source_id": sid,
                "limit": state.get("limit"),
                "used": state.get("used", 0),
                "blocked": QuotaGuard(state).is_blocked(now),
            }
            for sid, state in rows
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

    async def admit(self, action: str) -> bool:
        await self.lock()
        count = await self.session.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.target_id == self.user_id,
                AuditEvent.action == action,
                AuditEvent.created_at >= datetime.now(UTC) - timedelta(minutes=1),
            )
        )
        return (count or 0) < 10
