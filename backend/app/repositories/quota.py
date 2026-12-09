from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.repositories.sqlalchemy import SqlAlchemySourceRepository


class SqlAlchemySourceQuotaRepository:
    def __init__(self, run_session: AsyncSession, factory: async_sessionmaker[AsyncSession] | None) -> None:
        self._run_session = run_session
        self._factory = factory

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncSession]:
        # A source being created by this upload and SQLite's single writer use the run transaction.
        if self._factory is None or self._run_session.get_bind().dialect.name == "sqlite":
            yield self._run_session
        else:
            async with self._factory.begin() as session:
                yield session

    @asynccontextmanager
    async def edit(self, source_id: UUID) -> AsyncIterator[dict]:
        async with self._transaction() as session:
            source = await SqlAlchemySourceRepository(session).get_by_id(source_id, for_update=True)
            if source is None:
                raise LookupError("Source quota state unavailable")
            state = dict(source.quota_state)
            yield state
            if state != source.quota_state:
                source.quota_state = state
                await session.flush()
