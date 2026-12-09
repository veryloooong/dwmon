from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from hashlib import blake2b
from uuid import UUID

from sqlalchemy import BigInteger, event, func, literal, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool


class SourceAlreadyRunning(Exception):
    def __init__(self) -> None:
        super().__init__("Source already running")


def create_source_run_factory(
    factory: async_sessionmaker[AsyncSession],
) -> async_sessionmaker[AsyncSession]:
    engine: AsyncEngine = factory.kw["bind"]
    if engine.dialect.name == "sqlite":
        return factory
    # Runs can hold a connection for hours. Keep them out of the regular
    # query pool and close the physical connection to release every lock.
    return async_sessionmaker(create_async_engine(engine.url, poolclass=NullPool), expire_on_commit=False)


_sqlite_running: set[tuple[object, UUID | str]] = set()


class SourceRunSession:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self._sqlite_keys: set[tuple[object, UUID | str]] = set()

    async def acquire(self, identity: UUID | str) -> None:
        if self.session.get_bind().dialect.name == "sqlite":
            key = (self.session.get_bind(), identity)
            if key in _sqlite_running:
                raise SourceAlreadyRunning()
            _sqlite_running.add(key)
            self._sqlite_keys.add(key)
            return

        value = identity.bytes if isinstance(identity, UUID) else identity.encode()
        key_hash = blake2b(value, digest_size=8, person=b"dwmon-source-run").digest()
        lock_id = literal(int.from_bytes(key_hash, signed=True), BigInteger())
        if not await self.session.scalar(select(func.pg_try_advisory_lock(lock_id))):
            raise SourceAlreadyRunning()

    @asynccontextmanager
    async def hold_sqlite_keys(self) -> AsyncIterator["SourceRunSession"]:
        try:
            yield self
        finally:
            _sqlite_running.difference_update(self._sqlite_keys)


@asynccontextmanager
async def source_run_session(
    factory: async_sessionmaker[AsyncSession],
    existing: AsyncSession | None = None,
) -> AsyncIterator[SourceRunSession]:
    engine: AsyncEngine = factory.kw["bind"]
    if engine.dialect.name == "sqlite":
        session = existing if existing is not None else factory()
        async with SourceRunSession(session).hold_sqlite_keys() as locked, session:
            yield locked
        return

    async with engine.connect() as connection:
        driver = (await connection.get_raw_connection()).driver_connection

        @event.listens_for(connection.sync_connection, "before_cursor_execute")
        def reject_reconnection(conn, *_args) -> None:
            # SQLAlchemy can reconnect after a disconnect. This run must
            # never resume writing on a connection that does not own the lock.
            if conn.connection.driver_connection is not driver:
                raise RuntimeError("Source run lost its database connection")

        async with factory(bind=connection) as session:
            yield SourceRunSession(session)
