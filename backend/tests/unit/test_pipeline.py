from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet

from app.collectors.base import CollectorRegistry, RawObservation
from app.collectors.manual_upload import ManualUploadCollector
from app.db.models import Base, Source
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import RunStatus
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyArtifactRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyNotificationRepository,
    SqlAlchemyRunRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemySourceRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.services.notification_service import NotificationService
from app.services.retention_service import ArtifactRetentionService


@pytest.fixture
async def db_session():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as session:
        yield session
    await engine.dispose()


class _FakeCollector:
    kind = "fake_test"

    def __init__(self, observations: list[RawObservation], should_fail: bool = False) -> None:
        self._obs = observations
        self._fail = should_fail

    async def collect(self, config, checkpoint, dry_run=False):
        if self._fail:
            raise RuntimeError("upstream 503")
        from app.collectors.base import CollectorResult, FetchArtifact

        return CollectorResult(
            observations=self._obs,
            artifacts=[
                FetchArtifact(filename="small.html", content=b"<html>small</html>"),
                FetchArtifact(filename="huge.bin", content=b"x" * (2 * 1024 * 1024)),  # 2MB > 1MB limit
            ],
            updated_checkpoint={"cursor": "next"},
            logs=["fetched 2 artifacts"],
        )


class _FakeRedis:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    async def xadd(self, stream: str, fields: dict, maxlen: int | None = None) -> str:
        self.events.append((stream, fields))
        return "1-0"


async def test_retention_service_stores_small_and_purges_expired(db_session, tmp_path: Path) -> None:
    repo = SqlAlchemyArtifactRepository(db_session)
    svc = ArtifactRetentionService(session=db_session, artifacts=repo, artifact_dir=tmp_path)

    small = await svc.retain_if_small(
        run_id=None,
        filename="oathnet.html",
        content=b"<html>hi</html>",
        max_mb=1,
        ttl_days=7,
    )
    large = await svc.retain_if_small(
        run_id=None,
        filename="huge.rar",
        content=b"0" * (2 * 1024 * 1024),
        max_mb=1,
        ttl_days=7,
    )
    assert small.storage_path is not None and Path(small.storage_path).exists()
    assert large.storage_path is None and large.purged_at is not None

    # Simulate expiry
    small.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()
    purged = await svc.purge_expired()
    assert purged == 1
    assert small.purged_at is not None
    assert not Path(small.storage_path).exists()


async def test_pipeline_runner_4_stages_exclusions_hibp_and_siem_output(db_session, tmp_path: Path) -> None:
    src = Source(
        name="test-source",
        kind="fake_test",
        queue="fast",
        enabled=True,
        config={},
        checkpoint={},
    )
    await SqlAlchemySourceRepository(db_session).create(src)
    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.artifact_retention_max_mb = 1
    await db_session.flush()

    obs = [
        RawObservation(
            domain="identity.monitored.example",
            login_host="identity.monitored.example",
            username="alice@monitored.example",
            password="Password123!",
            source_label="Secretline: ulp dump",
        ),
        RawObservation(
            domain="falsematch1.example.br",
            login_host="falsematch1.example.br",
            username="bob@falsematch1.example.br",
            password="IgnoredPassword",
            source_label="Secretline: ulp dump",
        ),
    ]

    reg = CollectorRegistry()
    reg.register(_FakeCollector(obs))
    reg.register(ManualUploadCollector())

    fake_redis = _FakeRedis()
    hibp_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="00000000000000000000000000000000000:1\n"))
    )

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(db_session, SqlAlchemyArtifactRepository(db_session), tmp_path),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=RedisStreamPublisher(fake_redis)),
        cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
        hibp=HibpRangeEnricher(client=hibp_client),
    )

    run = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()
    await hibp_client.aclose()

    assert run.status == RunStatus.SUCCEEDED.value
    assert run.metrics["new_rows"] == 1
    assert run.metrics["rejected"] == 1
    assert run.metrics["p1_candidates"] == 1

    stages = await SqlAlchemyRunRepository(db_session).list_stages(run.id)
    assert [s.stage for s in stages] == ["fetch", "process", "ingest", "output"]
    assert all(s.status == "succeeded" for s in stages)

    # Redis Stream received finding event + run event, NEVER plaintext password
    assert len(fake_redis.events) == 2
    assert "Password123!" not in str(fake_redis.events)

    # Notification created for P1 candidate
    notifs, total_n = await SqlAlchemyNotificationRepository(db_session).list_notifications(unread_only=True)
    assert total_n == 1
    assert "p1" in notifs[0].title.lower()

    # Failing collector records failed stage and error notification
    src_fail = Source(name="failing", kind="fake_fail", queue="fast", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src_fail)
    fail_col = _FakeCollector([], should_fail=True)
    fail_col.kind = "fake_fail"
    reg.register(fail_col)

    failed_run = await runner.run_source(src_fail.id, trigger="manual")
    assert failed_run.status == RunStatus.FAILED.value
    assert "upstream 503" in (failed_run.error_summary or "")


class _FakeArqPool:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def enqueue_job(self, func_name: str, *args, **kwargs) -> None:
        self.calls.append({"func": func_name, "args": args, "kwargs": kwargs})


async def test_scheduler_tick_skips_manual_upload_and_uses_deterministic_job_id() -> None:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.domain.enums import SourceKind
    from app.workers.scheduler import tick_once

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with factory() as session:
        repo = SqlAlchemySourceRepository(session)
        await repo.create(
            Source(
                name="manual-upload",
                kind=SourceKind.MANUAL_UPLOAD.value,
                queue="fast",
                enabled=True,
                cron_expr="0 0 31 2 *",
                catch_up=False,
                config={},
                checkpoint={},
            )
        )
        await repo.create(
            Source(
                name="bad-cron",
                kind="secretline",
                queue="fast",
                enabled=True,
                cron_expr="not a valid cron",
                catch_up=True,
                config={},
                checkpoint={"last_run": "2026-12-01 05:00:00"},
            )
        )
        due_src = await repo.create(
            Source(
                name="secretline-free",
                kind="secretline",
                queue="fast",
                enabled=True,
                cron_expr="5 5 * * *",
                catch_up=True,
                config={},
                checkpoint={"last_run": "2020-01-01 00:00:00"},
            )
        )
        await session.commit()

    pool = _FakeArqPool()
    assert isinstance(factory, async_sessionmaker)
    enqueued_1 = await tick_once(factory, pool)
    enqueued_2 = await tick_once(factory, pool)
    await engine.dispose()

    assert enqueued_1 == 1
    assert enqueued_2 == 1
    assert len(pool.calls) == 2
    assert pool.calls[0]["args"] == (str(due_src.id), "scheduled")
    assert pool.calls[0]["kwargs"]["_queue_name"] == "dwmon:fast"
    job_id_1 = pool.calls[0]["kwargs"].get("_job_id")
    job_id_2 = pool.calls[1]["kwargs"].get("_job_id")
    assert job_id_1 is not None and job_id_1.startswith(f"sched:{due_src.id}:")
    assert job_id_1 == job_id_2
