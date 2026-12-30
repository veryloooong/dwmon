from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import DateTime, Select, Uuid, delete, func, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql.selectable import Exists

from app.db.models import (
    Account,
    ApiKey,
    Artifact,
    AuditEvent,
    Finding,
    Notification,
    NotificationRead,
    PipelineRun,
    RunLogEvent,
    RunStage,
    ScopeRule,
    Source,
    User,
)
from app.domain.enums import RunStatus


@dataclass(slots=True)
class FindingFilter:
    domain: str | None = None
    username: str | None = None
    identity_class: str | None = None
    password_status: str | None = None
    verification_status: str | None = None
    severity: str | None = None
    source_label: str | None = None
    run_id: UUID | None = None
    include_deleted: bool = False
    sort_by: str = "retrieved_at"
    sort_dir: str = "desc"
    limit: int = 50
    offset: int = 0


class SqlAlchemyUserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def lock_updates(self) -> None:
        if self._s.get_bind().dialect.name == "postgresql":
            lock = func.pg_advisory_xact_lock(func.hashtext("dwmon"), func.hashtext("user-updates"))
            await self._s.execute(select(lock))

    async def get_by_username(self, username: str) -> User | None:
        res = await self._s.execute(select(User).where(User.username == username))
        return res.scalar_one_or_none()

    async def get_by_id(self, user_id: UUID, *, refresh: bool = False) -> User | None:
        return await self._s.get(User, user_id, populate_existing=refresh)

    async def list_users(self) -> list[User]:
        res = await self._s.execute(select(User).order_by(User.username.asc()))
        return list(res.scalars().all())

    async def create(self, user: User) -> User:
        self._s.add(user)
        await self._s.flush()
        return user

    async def save(self, user: User) -> User:
        self._s.add(user)
        await self._s.flush()
        return user


class SqlAlchemyApiKeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_id(self, key_id: UUID) -> ApiKey | None:
        return await self._s.get(ApiKey, key_id)

    async def get_by_hash(self, key_hash: str) -> ApiKey | None:
        res = await self._s.execute(select(ApiKey).where(ApiKey.key_hash == key_hash))
        return res.scalar_one_or_none()

    async def list_for_user(self, user_id: UUID) -> list[ApiKey]:
        res = await self._s.execute(select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc()))
        return list(res.scalars().all())

    async def create(self, api_key: ApiKey) -> ApiKey:
        self._s.add(api_key)
        await self._s.flush()
        return api_key

    async def delete(self, api_key: ApiKey) -> None:
        await self._s.delete(api_key)
        await self._s.flush()


class SqlAlchemyScopeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_or_create_default(self, *, for_update: bool = False) -> ScopeRule:
        rule = await self._s.get(ScopeRule, 1, populate_existing=True, with_for_update=for_update)
        if rule is None:
            rule = ScopeRule(id=1)
            self._s.add(rule)
            await self._s.flush()
        return rule

    async def save(self, scope: ScopeRule) -> ScopeRule:
        self._s.add(scope)
        await self._s.flush()
        return scope


class SqlAlchemyAccountRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_id(self, account_id: UUID) -> Account | None:
        return await self._s.get(Account, account_id)

    async def get_by_username_lower(self, username_lower: str) -> Account | None:
        res = await self._s.execute(select(Account).where(Account.username_lower == username_lower))
        return res.scalar_one_or_none()

    async def list_accounts(
        self,
        search: str | None,
        limit: int,
        offset: int,
        sort_by: str = "finding_count",
        sort_dir: str = "desc",
    ) -> tuple[list[Account], int]:
        stmt = select(Account)
        count_stmt = select(func.count(Account.id))
        if search:
            like = f"%{search.lower()}%"
            stmt = stmt.where(Account.username_lower.like(like))
            count_stmt = count_stmt.where(Account.username_lower.like(like))
        sort_columns = {
            "finding_count": Account.finding_count,
            "username": Account.username_lower,
            "email_domain": Account.email_domain,
            "highest_severity": Account.highest_severity,
            "last_seen_at": Account.last_seen_at,
        }
        col = sort_columns.get(sort_by, Account.finding_count)
        order_expr = col.asc() if sort_dir == "asc" else col.desc()
        total = int((await self._s.execute(count_stmt)).scalar_one())
        res = await self._s.execute(
            stmt.order_by(order_expr, Account.username_lower.asc()).limit(limit).offset(offset)
        )
        return list(res.scalars().all()), total

    async def upsert(self, account: Account) -> Account:
        self._s.add(account)
        await self._s.flush()
        return account

    async def list_all(self) -> list[Account]:
        res = await self._s.execute(select(Account))
        return list(res.scalars().all())


class SqlAlchemyFindingRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_id(self, finding_id: UUID) -> Finding | None:
        return await self._s.get(Finding, finding_id)

    async def get_by_dedupe_key(self, dedupe_key: str) -> Finding | None:
        res = await self._s.execute(select(Finding).where(Finding.dedupe_key == dedupe_key))
        return res.scalar_one_or_none()

    async def list_findings(self, flt: FindingFilter) -> tuple[list[Finding], int]:
        stmt = select(Finding)
        count_stmt = select(func.count(Finding.id))
        conditions = []
        if not flt.include_deleted:
            conditions.append(Finding.deleted_at.is_(None))
        if flt.domain:
            conditions.append(Finding.domain.ilike(f"%{flt.domain}%"))
        if flt.username:
            conditions.append(Finding.username_lower.like(f"%{flt.username.lower()}%"))
        if flt.identity_class:
            conditions.append(Finding.identity_class == flt.identity_class)
        if flt.password_status:
            conditions.append(Finding.password_status == flt.password_status)
        if flt.verification_status:
            conditions.append(Finding.verification_status == flt.verification_status)
        if flt.severity:
            conditions.append(Finding.severity == flt.severity)
        if flt.source_label:
            conditions.append(Finding.source_label == flt.source_label)
        run_id = getattr(flt, "run_id", None)
        if run_id:
            conditions.append(Finding.first_run_id == run_id)

        for cond in conditions:
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        total = int((await self._s.execute(count_stmt)).scalar_one())
        sort_columns = {
            "retrieved_at": Finding.retrieved_at,
            "severity": Finding.severity,
            "username": Finding.username_lower,
            "domain": Finding.domain,
            "verification_status": Finding.verification_status,
            "source_label": Finding.source_label,
        }
        sort_key = getattr(flt, "sort_by", "retrieved_at")
        sort_dir = getattr(flt, "sort_dir", "desc")
        col = sort_columns.get(sort_key, Finding.retrieved_at)
        order_expr = col.asc() if sort_dir == "asc" else col.desc()
        res = await self._s.execute(
            stmt.order_by(order_expr, Finding.username_lower.asc())
            .limit(flt.limit)
            .offset(flt.offset)
        )
        return list(res.scalars().all()), total

    async def list_by_account(self, account_id: UUID, include_deleted: bool = False) -> list[Finding]:
        stmt = select(Finding).where(Finding.account_id == account_id)
        if not include_deleted:
            stmt = stmt.where(Finding.deleted_at.is_(None))
        res = await self._s.execute(stmt.order_by(Finding.retrieved_at.desc()))
        return list(res.scalars().all())

    async def list_all_active(self) -> list[Finding]:
        res = await self._s.execute(select(Finding).where(Finding.deleted_at.is_(None)))
        return list(res.scalars().all())

    async def add(self, finding: Finding) -> Finding:
        self._s.add(finding)
        await self._s.flush()
        return finding


class SqlAlchemyAuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, event: AuditEvent) -> AuditEvent:
        self._s.add(event)
        await self._s.flush()
        return event

    async def list_events(self, limit: int = 100, offset: int = 0) -> tuple[list[AuditEvent], int]:
        total = int((await self._s.execute(select(func.count(AuditEvent.id)))).scalar_one())
        res = await self._s.execute(
            select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset)
        )
        return list(res.scalars().all()), total


class SqlAlchemySourceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_id(self, source_id: UUID, *, for_update: bool = False) -> Source | None:
        # FOR NO KEY UPDATE allows concurrent FK inserts referencing this source.
        lock = {"key_share": True} if for_update else None
        return await self._s.get(Source, source_id, with_for_update=lock, populate_existing=for_update)

    async def get_by_name(self, name: str) -> Source | None:
        res = await self._s.execute(select(Source).where(Source.name == name))
        return res.scalar_one_or_none()

    async def list_sources(self) -> list[Source]:
        res = await self._s.execute(select(Source).order_by(Source.name))
        return list(res.scalars().all())

    async def list_enabled(self) -> list[Source]:
        res = await self._s.execute(select(Source).where(Source.enabled.is_(True)).order_by(Source.name))
        return list(res.scalars().all())

    async def create(self, source: Source) -> Source:
        self._s.add(source)
        await self._s.flush()
        return source

    async def save(self, source: Source) -> Source:
        self._s.add(source)
        await self._s.flush()
        return source


class SqlAlchemyRunRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def create_run(self, run: PipelineRun) -> PipelineRun:
        self._s.add(run)
        await self._s.flush()
        return run

    async def get_run(self, run_id: UUID) -> PipelineRun | None:
        return await self._s.get(PipelineRun, run_id)

    async def list_runs(
        self, source_id: UUID | None = None, limit: int = 50, offset: int = 0
    ) -> tuple[list[PipelineRun], int]:
        stmt = select(PipelineRun)
        count_stmt = select(func.count(PipelineRun.id))
        if source_id is not None:
            stmt = stmt.where(PipelineRun.source_id == source_id)
            count_stmt = count_stmt.where(PipelineRun.source_id == source_id)
        total = int((await self._s.execute(count_stmt)).scalar_one())
        res = await self._s.execute(
            stmt.order_by(PipelineRun.started_at.desc()).limit(limit).offset(offset)
        )
        return list(res.scalars().all()), total

    async def create_stage(self, stage: RunStage) -> RunStage:
        self._s.add(stage)
        await self._s.flush()
        return stage

    async def list_stages(self, run_id: UUID) -> list[RunStage]:
        res = await self._s.execute(
            select(RunStage).where(RunStage.run_id == run_id).order_by(RunStage.started_at.asc())
        )
        return list(res.scalars().all())

    async def list_log_events_after(self, run_id: UUID, cursor: int, limit: int) -> list[RunLogEvent]:
        rows = await self._s.scalars(
            select(RunLogEvent)
            .where(RunLogEvent.run_id == run_id, RunLogEvent.id > cursor)
            .order_by(RunLogEvent.id)
            .limit(limit)
        )
        return list(rows)

    async def purge_log_events_before(self, before: datetime, *, limit: int) -> int:
        expired = (
            select(RunLogEvent.id)
            .where(RunLogEvent.timestamp < before)
            .order_by(RunLogEvent.timestamp, RunLogEvent.id)
            .limit(limit)
        )
        result = await self._s.execute(delete(RunLogEvent).where(RunLogEvent.id.in_(expired)))
        return result.rowcount


class SqlAlchemyRunLogRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def append(self, run_id: UUID, level: str, message: str) -> None:
        # Fetch progress commits independently of the ingestion transaction.
        async with self._factory.begin() as session:
            status = await session.scalar(
                select(PipelineRun.status).where(PipelineRun.id == run_id).with_for_update(key_share=True)
            )
            if status == RunStatus.RUNNING.value:
                session.add(RunLogEvent(run_id=run_id, level=level, message=message))


class SqlAlchemyArtifactRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, artifact: Artifact) -> Artifact:
        self._s.add(artifact)
        await self._s.flush()
        return artifact

    async def get_by_id(self, artifact_id: UUID) -> Artifact | None:
        return await self._s.get(Artifact, artifact_id)

    async def list_paginated(
        self,
        *,
        q: str | None = None,
        include_purged: bool = True,
        run_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[tuple[Artifact, str | None, str | None]], int]:
        stmt = (
            select(Artifact, Source.name, Source.config)
            .outerjoin(PipelineRun, Artifact.run_id == PipelineRun.id)
            .outerjoin(Source, PipelineRun.source_id == Source.id)
        )
        if not include_purged:
            stmt = stmt.where(Artifact.purged_at.is_(None), Artifact.storage_path.is_not(None))
        if run_id is not None:
            stmt = stmt.where(Artifact.run_id == run_id)
        if q and q.strip():
            escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            stmt = stmt.where(Artifact.filename.ilike(like, escape="\\") | Source.name.ilike(like, escape="\\"))
        total = int((await self._s.scalar(select(func.count()).select_from(stmt.subquery()))) or 0)
        raw_rows = (
            await self._s.execute(
                stmt.order_by(Artifact.created_at.desc(), Artifact.id.desc()).limit(limit).offset(offset)
            )
        ).all()
        items: list[tuple[Artifact, str | None, str | None]] = []
        for art, src_name, src_cfg in raw_rows:
            channel = str(src_cfg.get("channel")) if isinstance(src_cfg, dict) and src_cfg.get("channel") else None
            items.append((art, src_name, channel))
        return items, total

    async def shorten_retention(self, now: datetime, *, ttl_days: int | None, max_bytes: int | None) -> int:
        stmt = select(Artifact).where(Artifact.purged_at.is_(None), Artifact.storage_path.is_not(None))
        if ttl_days is None:
            if max_bytes is None:
                return 0
            stmt = stmt.where(Artifact.size_bytes > max_bytes)
        artifacts = await self._s.scalars(stmt.order_by(Artifact.id).with_for_update())
        changed = 0
        for artifact in artifacts:
            old_deadline = artifact.expires_at
            if old_deadline is not None and old_deadline.tzinfo is None:
                old_deadline = old_deadline.replace(tzinfo=UTC)
            deadlines = [old_deadline] if old_deadline is not None else []
            if ttl_days is not None:
                created_at = artifact.created_at
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=UTC)
                deadlines.append(created_at + timedelta(days=ttl_days))
            if max_bytes is not None and artifact.size_bytes > max_bytes:
                deadlines.append(now)
            deadline = min(deadlines)
            if deadline != old_deadline:
                artifact.expires_at = deadline
                changed += 1
        return changed

    async def _expired_artifacts(self, now: datetime) -> Select[tuple[Artifact]]:
        due = Artifact.expires_at <= now
        # Apply current limits to legacy rows and artifacts written by in-flight runs using older settings.
        rule = await self._s.get(ScopeRule, 1)
        if rule is not None:
            due |= Artifact.storage_path.is_not(None) & (
                (Artifact.created_at <= now - timedelta(days=rule.artifact_retention_ttl_days))
                | (Artifact.size_bytes > rule.artifact_retention_max_mb * 1024 * 1024)
            )
        return select(Artifact).where(Artifact.purged_at.is_(None), due)

    async def has_expired(self, now: datetime) -> bool:
        stmt = await self._expired_artifacts(now)
        return bool(await self._s.scalar(select(stmt.exists())))

    async def list_expired(self, now: datetime) -> list[Artifact]:
        stmt = await self._expired_artifacts(now)
        res = await self._s.scalars(
            stmt.order_by(Artifact.id).with_for_update().execution_options(populate_existing=True)
        )
        return list(res)


class SqlAlchemyNotificationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def add(self, notification: Notification) -> Notification:
        self._s.add(notification)
        await self._s.flush()
        return notification

    async def notify(
        self,
        level: str,
        title: str,
        body: str,
        run_id: UUID | None = None,
        finding_id: UUID | None = None,
    ) -> Notification:
        return await self.add(
            Notification(
                level=level,
                title=title,
                body=body,
                run_id=run_id,
                finding_id=finding_id,
                read=False,
            )
        )

    @staticmethod
    def _is_read(user_id: UUID) -> Exists:
        return select(NotificationRead.notification_id).where(
            NotificationRead.notification_id == Notification.id,
            NotificationRead.user_id == user_id,
        ).exists()

    async def list_notifications(
        self, user_id: UUID, unread_only: bool = False, limit: int = 50, offset: int = 0
    ) -> tuple[list[tuple[Notification, bool]], int]:
        is_read = self._is_read(user_id)
        stmt = select(Notification, is_read)
        count_stmt = select(func.count(Notification.id))
        if unread_only:
            stmt = stmt.where(~is_read)
            count_stmt = count_stmt.where(~is_read)
        total = int((await self._s.execute(count_stmt)).scalar_one())
        res = await self._s.execute(
            stmt.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit).offset(offset)
        )
        return [(notification, read) for notification, read in res], total

    async def mark_read(self, notification_id: UUID, user_id: UUID) -> tuple[Notification, bool] | None:
        notification = await self._s.get(Notification, notification_id)
        if notification is None:
            return None
        insert = sqlite_insert if self._s.get_bind().dialect.name == "sqlite" else pg_insert
        stmt = (
            insert(NotificationRead)
            .values(notification_id=notification_id, user_id=user_id)
            .on_conflict_do_nothing(index_elements=[NotificationRead.notification_id, NotificationRead.user_id])
            .returning(NotificationRead.notification_id)
        )
        recorded = await self._s.scalar(stmt) is not None
        return notification, recorded

    async def mark_all_read(self, user_id: UUID, *, limit: int) -> tuple[int, bool]:
        is_unread = ~self._is_read(user_id)
        unread = (
            select(Notification.id, literal(user_id, Uuid()), literal(datetime.now(UTC), DateTime(timezone=True)))
            .where(is_unread)
            .order_by(Notification.id)
            .limit(limit)
        )
        insert = sqlite_insert if self._s.get_bind().dialect.name == "sqlite" else pg_insert
        stmt = (
            insert(NotificationRead)
            .from_select(["notification_id", "user_id", "read_at"], unread)
            .on_conflict_do_nothing(index_elements=[NotificationRead.notification_id, NotificationRead.user_id])
            .returning(NotificationRead.notification_id)
        )
        marked = len((await self._s.scalars(stmt)).all())
        has_more = await self._s.scalar(select(select(Notification.id).where(is_unread).exists()))
        return marked, bool(has_more)
