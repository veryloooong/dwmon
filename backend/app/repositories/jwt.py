from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import RevokedJwt, User


class SqlAlchemyJwtRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_active_user(self, user_id: UUID, jwt_version: UUID | None, token_digest: str) -> User | None:
        revoked = select(RevokedJwt.token_digest).where(RevokedJwt.token_digest == token_digest).exists()
        return await self._session.scalar(
            select(User).where(User.id == user_id, User.active.is_(True), User.jwt_version == jwt_version, ~revoked)
        )

    async def revoke(self, token_digest: str, expires_at: datetime) -> bool:
        await self._session.execute(delete(RevokedJwt).where(RevokedJwt.expires_at <= datetime.now(UTC)))
        insert = sqlite_insert if self._session.get_bind().dialect.name == "sqlite" else pg_insert
        stmt = (
            insert(RevokedJwt)
            .values(token_digest=token_digest, expires_at=expires_at)
            .on_conflict_do_nothing(index_elements=[RevokedJwt.token_digest])
            .returning(RevokedJwt.token_digest)
        )
        return await self._session.scalar(stmt) is not None
