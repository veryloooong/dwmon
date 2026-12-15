import asyncio
from secrets import token_hex
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import inspect, select

from app.collectors.base import CollectorResult, RawObservation
from app.config import Settings
from app.db.models import AuditEvent, Base, Finding, PipelineRun, ScopeRule, Source, User
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role
from app.main import create_app
from app.workers.tasks import run_source_job


@pytest.mark.parametrize("first_status", ["succeeded", "failed"])
async def test_same_source_runs_are_serialized(tmp_path, first_status):
    source_kind = "telegram_channel"
    entered = asyncio.Event()
    release = asyncio.Event()

    class PausedCollector:
        kind = source_kind

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            if config.get("pause") and not entered.is_set():
                entered.set()
                await release.wait()
                if first_status == "failed":
                    raise RuntimeError("Synthetic fetch failure")
            return CollectorResult(observations=[])

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'source-lock.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with factory() as session:
            admin = User(username="lock-admin", role=Role.ADMIN.value, password_hash="unused")
            source = Source(name="paused", kind=source_kind, config={"pause": True})
            other = Source(name="independent", kind=source_kind)
            session.add_all([admin, source, other, ScopeRule(output_settings={"redis_streams_enabled": False})])
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=object())
        app.state.collector_registry.register(PausedCollector())
        token = app.state.jwt_provider.create_access_token(str(admin.id), admin.username, Role.ADMIN)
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
            source_path = f"/api/v1/sources/{source.id}"
            running = asyncio.create_task(run_source_job(ctx, str(source.id)))
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                for action in ("run", "test"):
                    response = await client.post(f"{source_path}/{action}")
                    assert response.status_code == 409
                assert await run_source_job(ctx, str(source.id)) == "skipped"
                assert await run_source_job(ctx, str(other.id)) == "succeeded"
                active = (await client.get("/api/v1/runs", params={"source_id": str(source.id)})).json()
                assert active["total"] == 1
            finally:
                release.set()
                status = await asyncio.wait_for(running, timeout=5)

            assert status == first_status
            rerun = await client.post(f"{source_path}/run")
            assert rerun.status_code == 200
            assert rerun.json()["status"] == "succeeded"
            assert await run_source_job(ctx, str(other.id)) == "succeeded"
    finally:
        await engine.dispose()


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
        dwmon_jwt_secret=token_hex(32),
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
            if trigger == "scheduled":
                audit = await client.get("/api/v1/audit")
                assert audit.status_code == 200
                assert not any(event["target_id"] == run["id"] for event in audit.json()["items"])
    finally:
        await engine.dispose()


async def test_get_run_detail_and_cancel_active_run_prevents_overwrite(tmp_path):
    entered = asyncio.Event()
    release = asyncio.Event()

    class SlowCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            entered.set()
            await release.wait()
            return CollectorResult(
                observations=[
                    RawObservation(
                        domain="portal.monitored.example",
                        username="alice@monitored.example",
                        password="StrongPassword123!",
                        source_label="Telegram: channel drop",
                    )
                ],
                updated_checkpoint={"last_msg_id": 99},
            )

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'cancel-run.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with factory() as session:
            admin = User(username="cancel-admin", role=Role.ADMIN.value, password_hash="unused")
            analyst = User(username="cancel-analyst", role=Role.ANALYST.value, password_hash="unused")
            source = Source(name="cancel-source", kind="telegram_channel", checkpoint={"last_msg_id": 1})
            session.add_all([admin, analyst, source, ScopeRule(output_settings={"redis_streams_enabled": False})])
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=object())
        app.state.collector_registry.register(SlowCollector())
        admin_token = app.state.jwt_provider.create_access_token(str(admin.id), admin.username, Role.ADMIN)
        analyst_token = app.state.jwt_provider.create_access_token(str(analyst.id), analyst.username, Role.ANALYST)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            admin_h = {"Authorization": f"Bearer {admin_token}"}
            analyst_h = {"Authorization": f"Bearer {analyst_token}"}

            missing = await client.get(f"/api/v1/runs/{uuid4()}", headers=admin_h)
            assert missing.status_code == 404

            running = asyncio.create_task(client.post(f"/api/v1/sources/{source.id}/run", headers=admin_h))
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                runs_resp = await client.get("/api/v1/runs", params={"source_id": str(source.id)}, headers=admin_h)
                (run,) = runs_resp.json()["items"]
                run_id = run["id"]

                detail = await client.get(f"/api/v1/runs/{run_id}", headers=analyst_h)
                assert detail.status_code == 200
                assert detail.json()["id"] == run_id
                assert detail.json()["status"] == "running"

                forbidden = await client.post(f"/api/v1/runs/{run_id}/cancel", headers=analyst_h)
                assert forbidden.status_code == 403

                rerun = await client.post(f"/api/v1/sources/{source.id}/run", headers=admin_h)
                assert rerun.status_code == 409

                cancelled = await client.post(f"/api/v1/runs/{run_id}/cancel", headers=admin_h)
                assert cancelled.status_code == 200
                body = cancelled.json()
                assert body["status"] == "cancelled"
                assert body["finished_at"] is not None
                assert "cancel-admin" in (body["error_summary"] or "")

                again = await client.post(f"/api/v1/runs/{run_id}/cancel", headers=admin_h)
                assert again.status_code == 409
            finally:
                release.set()
                await asyncio.wait_for(running, timeout=5)

            # In-flight runner must preserve cancelled status, skip ingest, and keep old checkpoint.
            after = await client.get(f"/api/v1/runs/{run_id}", headers=admin_h)
            assert after.status_code == 200
            assert after.json()["status"] == "cancelled"

            stages = (await client.get(f"/api/v1/runs/{run_id}/stages", headers=admin_h)).json()
            assert any(st["stage"] == "fetch" and st["status"] == "cancelled" for st in stages)

            findings = (await client.get("/api/v1/findings", params={"run_id": run_id}, headers=admin_h)).json()
            assert findings["total"] == 0

            async with factory() as session:
                stored_src = await session.get(Source, source.id)
                assert stored_src.checkpoint == {"last_msg_id": 1}
                audit = await session.scalar(select(AuditEvent).where(AuditEvent.action == "run.cancel"))
                assert audit is not None
                assert audit.actor == "cancel-admin"
                assert str(audit.target_id) == run_id
    finally:
        await engine.dispose()


async def test_findings_schema_indexes_first_run_id(api_app):
    async with api_app.state.session_factory() as session:
        connection = await session.connection()
        indexes = await connection.run_sync(lambda conn: inspect(conn).get_indexes("findings"))

    assert any(index["column_names"] == ["first_run_id"] and not index["unique"] for index in indexes)


async def test_findings_filter_by_run_id(api_app, api_client, login_as):
    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        src = Source(name="run-findings-src", kind="manual_upload")
        session.add(src)
        await session.flush()
        run_a = PipelineRun(source_id=src.id, trigger="manual", status="succeeded")
        run_b = PipelineRun(source_id=src.id, trigger="manual", status="succeeded")
        session.add_all([run_a, run_b])
        await session.flush()

        from app.db.models import Account

        acc = Account(username_lower="runfilter@monitored.example", display_username="runfilter@monitored.example")
        session.add(acc)
        await session.flush()
        f_a = Finding(
            dedupe_key=f"run-a-{uuid4().hex}",
            account_id=acc.id,
            source_id=src.id,
            first_run_id=run_a.id,
            domain="portal.monitored.example",
            username="runfilter@monitored.example",
            username_lower="runfilter@monitored.example",
            email_domain="monitored.example",
            identity_class="company_email",
            source_label="Manual upload",
        )
        f_b = Finding(
            dedupe_key=f"run-b-{uuid4().hex}",
            account_id=acc.id,
            source_id=src.id,
            first_run_id=run_b.id,
            domain="portal.monitored.example",
            username="runfilter@monitored.example",
            username_lower="runfilter@monitored.example",
            email_domain="monitored.example",
            identity_class="company_email",
            source_label="Manual upload",
        )
        session.add_all([f_a, f_b])
        await session.commit()

    resp = await api_client.get("/api/v1/findings", params={"run_id": str(run_a.id)}, headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["items"][0]["id"] == str(f_a.id)


async def test_cancel_run_signals_arq_abort_for_worker_job(tmp_path):
    from arq.constants import abort_jobs_ss

    from app.workers.tasks import WorkerSettings

    assert WorkerSettings.allow_abort_jobs is True

    entered = asyncio.Event()
    release = asyncio.Event()

    class _FakeAbortRedis:
        def __init__(self) -> None:
            self.kv: dict[str, str] = {}
            self.zsets: dict[str, dict[str, int]] = {}

        async def set(self, key: str, value: str, ex: int | None = None) -> None:
            self.kv[key] = value

        async def get(self, key: str) -> str | None:
            return self.kv.get(key)

        async def delete(self, key: str) -> None:
            self.kv.pop(key, None)

        async def zadd(self, key: str, mapping: dict[str, int]) -> None:
            self.zsets.setdefault(key, {}).update(mapping)

    class BlockingCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            entered.set()
            await release.wait()
            return CollectorResult()

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'arq-abort.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    fake_redis = _FakeAbortRedis()
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with factory() as session:
            admin = User(username="abort-admin", role=Role.ADMIN.value, password_hash="unused")
            source = Source(name="abort-source", kind="telegram_channel")
            session.add_all([admin, source, ScopeRule(output_settings={"redis_streams_enabled": False})])
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=fake_redis)
        app.state.collector_registry.register(BlockingCollector())
        token = app.state.jwt_provider.create_access_token(str(admin.id), admin.username, Role.ADMIN)
        ctx = {
            "job_id": "sched:fake-job-123",
            "settings": settings,
            "session_factory": factory,
            "registry": app.state.collector_registry,
            "cipher": app.state.cipher,
            "redis_client": fake_redis,
        }

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"}
        ) as client:
            running = asyncio.create_task(run_source_job(ctx, str(source.id), "scheduled"))
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                (run,) = (await client.get("/api/v1/runs", params={"source_id": str(source.id)})).json()["items"]
                run_id = run["id"]
                assert fake_redis.kv.get(f"dwmon:run:job:{run_id}") == "sched:fake-job-123"

                res = await client.post(f"/api/v1/runs/{run_id}/cancel")
                assert res.status_code == 200
                assert "sched:fake-job-123" in fake_redis.zsets.get(abort_jobs_ss, {})
            finally:
                release.set()
                await asyncio.wait_for(running, timeout=5)

            assert f"dwmon:run:job:{run_id}" not in fake_redis.kv
    finally:
        await engine.dispose()


async def test_cancel_during_ingest_rolls_back_findings_skips_output_and_preserves_cancelled(tmp_path):
    """Regression for D-05: cancel during INGEST must rollback findings, skip OUTPUT, and keep CANCELLED."""
    from pathlib import Path

    from sqlalchemy import select

    from app.collectors.base import RawObservation
    from app.db.models import Finding, Notification, PipelineRun
    from app.pipeline.runner import PipelineRunner
    from app.repositories.sqlalchemy import (
        SqlAlchemyAccountRepository,
        SqlAlchemyArtifactRepository,
        SqlAlchemyFindingRepository,
        SqlAlchemyNotificationRepository,
        SqlAlchemyRunLogRepository,
        SqlAlchemyRunRepository,
        SqlAlchemyScopeRepository,
        SqlAlchemySourceRepository,
    )
    from app.services.notification_service import NotificationService
    from app.services.retention_service import ArtifactRetentionService

    entered_ingest = asyncio.Event()
    resume_ingest = asyncio.Event()
    published: list[str] = []

    class _ObsCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            return CollectorResult(
                observations=[
                    RawObservation(
                        domain="portal.monitored.example",
                        login_host="portal.monitored.example",
                        username="alice@monitored.example",
                        password="StrongPassword123!",
                        source_label="Telegram: channel drop",
                    )
                ],
                updated_checkpoint={"last_run": "2030-01-01 00:00:00"},
            )

    class _PausingHibp:
        async def lookup_password(self, *_args, **_kwargs):
            entered_ingest.set()
            await resume_ingest.wait()
            return 10

    class _SpyPublisher:
        async def publish_finding(self, event_type, _dto, _settings):
            published.append(event_type)

        async def publish_run(self, _dto, _settings):
            published.append("run")

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'cancel-ingest.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
    )
    import sqlite3

    db_file = tmp_path / "cancel-ingest.db"
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        with sqlite3.connect(db_file) as raw_conn:
            raw_conn.execute("PRAGMA journal_mode=WAL")
        async with factory() as session:
            admin = User(username="cancel-ingest-admin", role=Role.ADMIN.value, password_hash="unused")
            source = Source(name="cancel-ingest-src", kind="telegram_channel")
            session.add_all(
                [
                    admin,
                    source,
                    ScopeRule(company_domains=["monitored.example"], output_settings={"redis_streams_enabled": True}),
                ]
            )
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=object())
        app.state.collector_registry.register(_ObsCollector())
        token = app.state.jwt_provider.create_access_token(str(admin.id), admin.username, Role.ADMIN)

        async def _run_pipeline():
            async with factory() as session:
                runner = PipelineRunner(
                    session=session,
                    registry=app.state.collector_registry,
                    sources=SqlAlchemySourceRepository(session),
                    runs=SqlAlchemyRunRepository(session),
                    accounts=SqlAlchemyAccountRepository(session),
                    findings=SqlAlchemyFindingRepository(session),
                    scope_repo=SqlAlchemyScopeRepository(session),
                    retention=ArtifactRetentionService(
                        session, SqlAlchemyArtifactRepository(session), Path(settings.artifact_dir), cipher=app.state.cipher
                    ),
                    notifications=NotificationService(session, SqlAlchemyNotificationRepository(session)),
                    publisher=_SpyPublisher(),
                    cipher=app.state.cipher,
                    hibp=_PausingHibp(),
                    run_logs=SqlAlchemyRunLogRepository(factory),
                )
                return await runner.run_source(source.id, trigger="scheduled", report_progress=True)

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"}
        ) as client:
            task = asyncio.create_task(_run_pipeline())
            try:
                await asyncio.wait_for(entered_ingest.wait(), timeout=5)
                (run_item,) = (await client.get("/api/v1/runs", params={"source_id": str(source.id)})).json()["items"]
                cancel_res = await client.post(f"/api/v1/runs/{run_item['id']}/cancel")
                assert cancel_res.status_code == 200
            finally:
                resume_ingest.set()
            result = await asyncio.wait_for(task, timeout=5)
            assert result.status == "cancelled"

        async with factory() as verify_session:
            stored_run = (await verify_session.scalars(select(PipelineRun))).one()
            assert stored_run.status == "cancelled"
            assert stored_run.error_summary == "Cancelled by cancel-ingest-admin"
            assert (await verify_session.scalars(select(Finding))).all() == []
            assert (await verify_session.scalars(select(Notification))).all() == []
            stored_src = await verify_session.get(Source, source.id)
            assert stored_src.checkpoint == {}
        assert published == []
    finally:
        await engine.dispose()


async def test_cancel_aborts_in_flight_manual_api_run(tmp_path):
    """Regression for D-05: POST /runs/{id}/cancel must immediately abort an in-flight manual API run."""
    entered = asyncio.Event()
    never_released = asyncio.Event()

    class _HangingCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            entered.set()
            await never_released.wait()
            return CollectorResult()

    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'cancel-manual.db'}",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with factory() as session:
            admin = User(username="manual-cancel-admin", role=Role.ADMIN.value, password_hash="unused")
            source = Source(name="manual-cancel-src", kind="telegram_channel")
            session.add_all([admin, source, ScopeRule(output_settings={"redis_streams_enabled": False})])
            await session.commit()

        app = create_app(settings=settings, session_factory=factory, redis_client=object())
        app.state.collector_registry.register(_HangingCollector())
        token = app.state.jwt_provider.create_access_token(str(admin.id), admin.username, Role.ADMIN)

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers={"Authorization": f"Bearer {token}"}
        ) as client:
            manual_task = asyncio.create_task(client.post(f"/api/v1/sources/{source.id}/run"))
            await asyncio.wait_for(entered.wait(), timeout=5)
            (run_item,) = (await client.get("/api/v1/runs", params={"source_id": str(source.id)})).json()["items"]
            cancel_res = await client.post(f"/api/v1/runs/{run_item['id']}/cancel")
            assert cancel_res.status_code == 200
            assert cancel_res.json()["status"] == "cancelled"

            # In-flight manual HTTP request must finish cleanly without hanging or overwriting CANCELLED.
            manual_res = await asyncio.wait_for(manual_task, timeout=5)
            assert manual_res.status_code == 200
            assert manual_res.json()["status"] == "cancelled"

            fetched = await client.get(f"/api/v1/runs/{run_item['id']}")
            assert fetched.json()["status"] == "cancelled"
            assert fetched.json()["error_summary"] == "Cancelled by manual-cancel-admin"
    finally:
        await engine.dispose()

