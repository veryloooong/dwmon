import asyncio

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient

from app.collectors.base import CollectorResult
from app.config import Settings
from app.db.models import Base, ScopeRule, Source, User
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role
from app.main import create_app
from app.workers.tasks import run_source_job


@pytest.mark.parametrize("trigger", ["scheduled", "manual"])
@pytest.mark.parametrize("terminal_status", ["succeeded", "failed"])
async def test_run_is_visible_to_other_requests_during_collection(tmp_path, trigger, terminal_status):
    entered = asyncio.Event()
    release = asyncio.Event()

    class PausedCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            entered.set()
            await release.wait()
            if terminal_status == "failed":
                raise RuntimeError("Synthetic fetch failure")
            return CollectorResult(observations=[])

    # File-backed SQLite gives the worker and observers independent connections.
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'live-runs.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret="synthetic-live-run-test-signing-key",
        artifact_dir=str(tmp_path / "artifacts"),
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with factory() as session:
            user = User(username="synthetic-admin", role=Role.ADMIN.value, password_hash="unused")
            source = Source(name="synthetic-paused-source", kind="telegram_channel")
            session.add_all([user, source, ScopeRule(output_settings={"redis_streams_enabled": False})])
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=object())
        app.state.collector_registry.register(PausedCollector())
        token = app.state.jwt_provider.create_access_token(str(user.id), user.username, Role.ADMIN)
        ctx = {
            "settings": settings,
            "session_factory": factory,
            "registry": app.state.collector_registry,
            "cipher": app.state.cipher,
            "redis_client": app.state.redis_client,
        }

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"}
        ) as client:
            if trigger == "manual":
                operation = client.post(f"/api/v1/sources/{source.id}/run")
            else:
                operation = run_source_job(ctx, str(source.id), trigger)
            running = asyncio.create_task(operation)
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                active = await client.get("/api/v1/runs", params={"source_id": str(source.id)})
                overview = await client.get("/api/v1/overview/stats")
                assert active.status_code == overview.status_code == 200
                assert overview.json()["running_jobs"] == 1
                (run,) = active.json()["items"]
                assert (run["trigger"], run["status"], run["finished_at"]) == (trigger, "running", None)
            finally:
                release.set()
                await asyncio.wait_for(running, timeout=5)

            finished = await client.get("/api/v1/runs", params={"source_id": str(source.id)})
            overview = await client.get("/api/v1/overview/stats")
            assert finished.status_code == overview.status_code == 200
            (finished_run,) = finished.json()["items"]
            assert finished_run["id"] == run["id"]
            assert finished_run["status"] == terminal_status
            assert finished_run["finished_at"] is not None
            assert overview.json()["running_jobs"] == 0
    finally:
        await engine.dispose()


async def test_registered_secretline_kind_can_be_created(api_app, api_client, login_as):
    kind = "secretline"
    assert kind in api_app.state.collector_registry.list_kinds()
    response = await api_client.post(
        "/api/v1/sources",
        headers=await login_as("admin"),
        json={"name": "synthetic-secretline", "kind": kind, "config": {"base_url": "https://example.invalid"}},
    )

    assert response.status_code == 201
    assert response.json()["kind"] == kind
