from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient

from app.collectors.telegram_channel import TelegramChannelCollector
from app.config import Settings
from app.db.models import Base
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role
from app.main import create_app
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.services.auth_service import AuthService


class _FakeRedis:
    def __init__(self) -> None:
        self.streams: list[tuple[str, dict]] = []

    async def xadd(self, stream: str, fields: dict, maxlen: int | None = None) -> str:
        self.streams.append((stream, fields))
        return "1-0"


@pytest.fixture
async def phase2_client(tmp_path: Path):
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    (tmp_path / "tg.session").write_bytes(b"sqlite")
    settings = Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret="phase2-integration-jwt-secret-32b!",
        artifact_dir=str(tmp_path / "artifacts"),
        scratch_dir=str(tmp_path / "scratch"),
        tg_api_id=12345,
        tg_api_hash="test_hash",
        tg_session_path=str(tmp_path / "tg"),
    )
    fake_redis = _FakeRedis()
    app = create_app(settings=settings, session_factory=factory, redis_client=fake_redis)

    class _FakeTgClient:
        async def connect(self) -> None:
            return None

        async def is_user_authorized(self) -> bool:
            return True

        async def get_entity(self, _target):
            return SimpleNamespace(id=1000000001, username="example_channel_1")

        async def iter_messages(self, _entity, offset_date=None):
            if False:
                yield None

        async def disconnect(self) -> None:
            return None

    app.state.collector_registry.register(
        TelegramChannelCollector(client_factory=lambda _s, _i, _h: _FakeTgClient(), settings=settings)
    )

    async with factory() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(settings.dwmon_jwt_secret),
        )
        await auth.create_user("admin", "AdminPass123!", Role.ADMIN)
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, fake_redis

    await engine.dispose()


async def test_sources_runs_notifications_and_oathnet_upload(phase2_client) -> None:
    client, fake_redis = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Create a declarative web_bs4 source
    created = await client.post(
        "/api/v1/sources",
        json={
            "name": "telegram-example_ch1",
            "kind": "telegram_channel",
            "queue": "fast",
            "enabled": True,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {"channel": "@example_channel_1", "max_gb": 4},
        },
        headers=headers,
    )
    assert created.status_code == 201
    src_id = created.json()["id"]

    # Dry-run test source
    dry = await client.post(f"/api/v1/sources/{src_id}/test", headers=headers)
    assert dry.status_code == 200
    assert dry.json()["status"] == "succeeded"

    # Upload an OathNet HTML fixture via POST /api/v1/uploads/oathnet-html
    oathnet_html = """
    <html><body>
      <div data-stealer-results>
        <div data-log-index="0">
          STEALER LOG 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          <h3><a href="https://identity.monitored.example/adfs/ls">ADFS</a></h3>
          <div class="group/field">Subdomain|identity.monitored.example</div>
          <div class="group/field">Username|alice@monitored.example</div>
          <div class="group/field">Password|OathNetSecret99!</div>
        </div>
      </div>
    </body></html>
    """
    up = await client.post(
        "/api/v1/uploads/oathnet-html",
        files={"file": ("oathnet_identity.html", oathnet_html.encode("utf-8"), "text/html")},
        headers=headers,
    )
    assert up.status_code == 200
    run_id = up.json()["id"]
    assert up.json()["status"] == "succeeded"
    assert up.json()["metrics"]["new_rows"] == 1

    # Check stages
    stages = await client.get(f"/api/v1/runs/{run_id}/stages", headers=headers)
    assert stages.status_code == 200
    assert [s["stage"] for s in stages.json()] == ["fetch", "process", "ingest", "output"]

    # Check notifications created and mark read
    notifs = await client.get("/api/v1/notifications?unread_only=true", headers=headers)
    assert notifs.status_code == 200
    assert notifs.json()["total"] == 1
    nid = notifs.json()["items"][0]["id"]
    assert (await client.patch(f"/api/v1/notifications/{nid}/read", headers=headers)).json()["read"] is True

    # Ensure Redis Streams got redacted payload only
    assert len(fake_redis.streams) >= 2
    assert "OathNetSecret99!" not in str(fake_redis.streams)
