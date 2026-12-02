from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Account, ApiKey, AuditEvent, Finding, ScopeRule, User
from app.repositories.protocols import FindingFilter


class SqlAlchemyUserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_by_username(self, username: str) -> User | None:
        res = await self._s.execute(select(User).where(User.username == username))
        return res.scalar_one_or_none()

    async def get_by_id(self, user_id: UUID) -> User | None:
        return await self._s.get(User, user_id)

    async def create(self, user: User) -> User:
        self._s.add(user)
        await self._s.flush()
        return user


class SqlAlchemyApiKeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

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


class SqlAlchemyScopeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_or_create_default(self) -> ScopeRule:
        rule = await self._s.get(ScopeRule, 1)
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

    async def list_accounts(self, search: str | None, limit: int, offset: int) -> tuple[list[Account], int]:
        stmt = select(Account)
        count_stmt = select(func.count(Account.id))
        if search:
            like = f"%{search.lower()}%"
            stmt = stmt.where(Account.username_lower.like(like))
            count_stmt = count_stmt.where(Account.username_lower.like(like))
        total = int((await self._s.execute(count_stmt)).scalar_one())
        res = await self._s.execute(
            stmt.order_by(Account.finding_count.desc(), Account.username_lower).limit(limit).offset(offset)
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

        for cond in conditions:
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        total = int((await self._s.execute(count_stmt)).scalar_one())
        res = await self._s.execute(
            stmt.order_by(Finding.retrieved_at.desc(), Finding.username_lower)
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
