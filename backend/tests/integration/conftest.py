from secrets import token_hex
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.db.models import Account, Base, Finding
from app.db.session import create_engine_and_sessionmaker
from app.domain.classifiers import build_dedupe_key, mask_password, password_sha256_prefix
from app.domain.enums import IdentityClass, PasswordStatus, Role, Severity, VerificationStatus
from app.main import create_app
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService


@pytest.fixture
async def api_app():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    fernet_key = Fernet.generate_key().decode()
    settings = Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        dwmon_encryption_key=fernet_key,
        dwmon_jwt_secret=token_hex(32),
    )
    app = create_app(settings=settings, session_factory=factory)
    app.state.login_rate_limiter = SimpleNamespace(retry_after=AsyncMock(return_value=0))

    async with factory() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(settings.dwmon_jwt_secret),
        )
        await auth.create_user("admin", "AdminPass123!", Role.ADMIN)
        await auth.create_user("analyst", "AnalystFixturePass!", Role.ANALYST)
        await auth.create_user("viewer", "ViewerPass123!", Role.READ_ONLY)

        cipher = FernetPasswordCipher(fernet_key)
        acc = Account(
            username_lower="alice@monitored.example",
            display_username="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            finding_count=1,
            highest_severity=Severity.P1_CANDIDATE.value,
        )
        session.add(acc)
        await session.flush()

        finding = Finding(
            dedupe_key=build_dedupe_key("alice@monitored.example", "UltraSecret99!", "identity.monitored.example", None, "OathNet: stealer log"),
            account_id=acc.id,
            domain="identity.monitored.example",
            login_host="identity.monitored.example",
            source_url="https://identity.monitored.example/adfs/ls",
            username="alice@monitored.example",
            username_lower="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            password_status=PasswordStatus.LEAKED.value,
            password_length=14,
            password_masked=mask_password("UltraSecret99!"),
            password_encrypted=cipher.encrypt("UltraSecret99!"),
            password_sha256_prefix=password_sha256_prefix("UltraSecret99!"),
            source_label="OathNet: stealer log",
            verification_status=VerificationStatus.UNVERIFIED.value,
            severity=Severity.P1_CANDIDATE.value,
            admin_notes=None,
        )
        session.add(finding)
        await session.commit()

    try:
        yield app
    finally:
        await engine.dispose()


@pytest.fixture
async def api_client(api_app):
    transport = ASGITransport(app=api_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


@pytest.fixture
def login_as(api_client):
    async def login(role: str) -> dict[str, str]:
        passwords = {
            "admin": "AdminPass123!",
            "analyst": "AnalystFixturePass!",
            "viewer": "ViewerPass123!",
        }
        response = await api_client.post(
            "/api/v1/auth/login",
            json={"username": role, "password": passwords[role]},
        )
        assert response.status_code == 200
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    return login
