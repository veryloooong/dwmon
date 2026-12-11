import os
from secrets import token_hex
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.routers import update_user_route
from app.api.schemas import UpdateUserRequest
from app.db.models import AuditEvent, Base, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.services.auth_service import AuthService


@pytest.fixture
async def postgres_users():
    url = os.getenv("DWMON_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("Set DWMON_TEST_POSTGRES_URL to exercise PostgreSQL advisory locks")

    schema = f"test_admin_lock_{uuid4().hex}"
    engine = create_async_engine(url, execution_options={"schema_translate_map": {None: schema}})
    try:
        async with engine.begin() as conn:
            await conn.execute(text(f"CREATE SCHEMA {schema}"))
            await conn.run_sync(Base.metadata.create_all, tables=[User.__table__, AuditEvent.__table__])
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        await engine.dispose()


async def test_user_change_holds_transaction_advisory_lock_through_audit(postgres_users):
    lock_is_held = text("""
        SELECT EXISTS (
            SELECT 1 FROM pg_locks
            WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND granted
        )
    """)
    async with postgres_users() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(token_hex(32)),
        )
        admin = await auth.create_user("fixture-admin", "SyntheticPassword123!", Role.ADMIN)
        analyst = await auth.create_user("fixture-analyst", "SyntheticPassword123!", Role.ANALYST)
        await session.commit()

        @event.listens_for(session.sync_session, "before_flush")
        def verify_lock_before_flush(sync_session, _flush_context, _instances):
            if sync_session.is_modified(analyst) or any(isinstance(row, AuditEvent) for row in sync_session.new):
                assert sync_session.connection().scalar(lock_is_held) is True

        updated = await update_user_route(
            analyst.id, UpdateUserRequest(role=Role.READ_ONLY), admin, session, auth
        )

        assert updated.role == Role.READ_ONLY
        assert await session.scalar(lock_is_held) is False
