from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_hex
from threading import get_ident
from uuid import uuid4

import httpx
import pytest
from cryptography.fernet import Fernet

from app.collectors.base import CollectorRegistry, RawObservation
from app.collectors.manual_upload import ManualUploadCollector
from app.db.models import Artifact, Base, PipelineRun, RunLogEvent, Source
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import RunStatus, StageStatus
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline import runner as pipeline_runner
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

    async def collect(self, config, checkpoint, dry_run=False, *, scope):
        if self._fail:
            httpx.Response(503, request=httpx.Request("GET", "https://fixture.invalid")).raise_for_status()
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
    svc = ArtifactRetentionService(
        session=db_session,
        artifacts=repo,
        artifact_dir=tmp_path,
        cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
    )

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

    # Backdate the expiry so the purge runs without waiting for the retention period.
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

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path, cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=RedisStreamPublisher(fake_redis)),
        cipher=cipher,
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

    # Notification created for new company account
    notifs, total_n = await SqlAlchemyNotificationRepository(db_session).list_notifications(uuid4(), unread_only=True)
    assert total_n == 1
    assert notifs[0][0].title == "New account: alice@monitored.example"

    # A fetch exception should leave a failed run with an error summary.
    src_fail = Source(name="failing", kind="fake_fail", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src_fail)
    fail_col = _FakeCollector([], should_fail=True)
    fail_col.kind = "fake_fail"
    reg.register(fail_col)

    failed_run = await runner.run_source(src_fail.id, trigger="manual")
    assert failed_run.status == RunStatus.FAILED.value
    assert failed_run.error_summary == "Fetch failed: upstream HTTP 503"


class _FakeArqPool:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.seen_ids: set[str] = set()

    async def enqueue_job(self, func_name: str, *args, **kwargs):
        self.calls.append({"func": func_name, "args": args, "kwargs": kwargs})
        job_id = kwargs.get("_job_id")
        if job_id is not None:
            if job_id in self.seen_ids:
                return None
            self.seen_ids.add(job_id)
        return {"job_id": job_id}


async def test_scheduler_tick_skips_manual_upload_and_uses_deterministic_job_id() -> None:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.domain.enums import SourceKind
    from app.workers.scheduler import tick_once

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with factory() as session:
        repo = SqlAlchemySourceRepository(session)
        # Manual uploads are excluded even when their empty checkpoint would make them due.
        await repo.create(
            Source(
                name="manual-upload",
                kind=SourceKind.MANUAL_UPLOAD.value,
                enabled=True,
                cron_expr="0 0 31 2 *",
                catch_up=False,
                config={},
                checkpoint={},
            )
        )
        await repo.create(Source(name="legacy-bot", kind="telegram_bot"))
        await repo.create(Source(name="retired-secretline", kind="secretline"))
        # A malformed schedule must leave the valid source eligible for the same tick.
        await repo.create(
            Source(
                name="bad-cron",
                kind=SourceKind.TELEGRAM_CHANNEL.value,
                enabled=True,
                cron_expr="not a valid cron",
                catch_up=True,
                config={},
                checkpoint={"last_run": "2026-12-01 05:00:00"},
            )
        )
        due_src = await repo.create(
            Source(
                name="scheduled-telegram",
                kind=SourceKind.TELEGRAM_CHANNEL.value,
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
    # With the checkpoint unchanged, both ticks should submit the same deduplication ID.
    enqueued_1 = await tick_once(factory, pool)
    enqueued_2 = await tick_once(factory, pool)
    await engine.dispose()

    assert enqueued_1 == 1
    assert enqueued_2 == 0
    assert len(pool.calls) == 2
    assert pool.calls[0]["args"] == (str(due_src.id), "scheduled")
    assert pool.calls[0]["kwargs"]["_queue_name"] == "dwmon:jobs"
    job_id_1 = pool.calls[0]["kwargs"].get("_job_id")
    job_id_2 = pool.calls[1]["kwargs"].get("_job_id")
    assert job_id_1 is not None and job_id_1.startswith(f"sched:{due_src.id}:")
    assert job_id_1.endswith(":dwmon:jobs")
    assert job_id_1 == job_id_2


async def test_scheduler_advances_slot_id_when_last_run_does_not_advance() -> None:
    """Regression for D-01: a catch_up source whose last_run did not advance must not freeze across cron slots."""
    from app.domain.enums import SourceKind
    from app.workers.scheduler import tick_once

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with factory() as session:
        repo = SqlAlchemySourceRepository(session)
        src = await repo.create(
            Source(
                name="hourly-catchup-telegram",
                kind=SourceKind.TELEGRAM_CHANNEL.value,
                enabled=True,
                cron_expr="0 * * * *",
                catch_up=True,
                config={},
                checkpoint={"last_run": "2026-12-11 04:00:00"},
            )
        )
        await session.commit()

    pool = _FakeArqPool()
    # 05:00 slot fires; second tick at 05:01 deduplicates within the same slot.
    assert await tick_once(factory, pool, now=datetime(2026, 12, 11, 5, 0, 0, tzinfo=UTC)) == 1
    assert await tick_once(factory, pool, now=datetime(2026, 12, 11, 5, 1, 0, tzinfo=UTC)) == 0
    assert await tick_once(factory, pool, now=datetime(2026, 12, 11, 5, 59, 59, 999999, tzinfo=UTC)) == 0

    # Run ended without advancing checkpoint.last_run (e.g. Telegram max_run_minutes or ingest_errors).
    # Next scheduled cron window at 06:00 MUST get a new slot job_id and enqueue immediately.
    assert await tick_once(factory, pool, now=datetime(2026, 12, 11, 6, 0, 0, tzinfo=UTC)) == 1
    assert await tick_once(factory, pool, now=datetime(2026, 12, 11, 6, 1, 0, tzinfo=UTC)) == 0
    await engine.dispose()

    slot_05 = pool.calls[0]["kwargs"]["_job_id"]
    slot_06 = pool.calls[3]["kwargs"]["_job_id"]
    assert slot_05 == f"sched:{src.id}:{int(datetime(2026, 12, 11, 5, 0, 0, tzinfo=UTC).timestamp())}:dwmon:jobs"
    assert slot_06 == f"sched:{src.id}:{int(datetime(2026, 12, 11, 6, 0, 0, tzinfo=UTC).timestamp())}:dwmon:jobs"


async def test_retention_applies_private_permissions_at_size_limit(db_session, tmp_path):
    from stat import S_IMODE

    artifact_dir = tmp_path / "retained"
    service = ArtifactRetentionService(
        db_session,
        SqlAlchemyArtifactRepository(db_session),
        artifact_dir,
        cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
    )
    artifact = await service.retain_if_small(
        run_id=None,
        filename="../Synthetic fixture.html",
        content=b"x" * (1024 * 1024),
        max_mb=1,
        ttl_days=1,
    )
    assert artifact.storage_path is not None
    path = Path(artifact.storage_path)
    assert path.parent == artifact_dir
    assert S_IMODE(path.stat().st_mode) == 0o600
    assert S_IMODE(artifact_dir.stat().st_mode) == 0o700
    assert artifact.expires_at is not None
    assert artifact.purged_at is None


async def test_retained_artifact_is_encrypted_at_rest(db_session, tmp_path):
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    service = ArtifactRetentionService(db_session, SqlAlchemyArtifactRepository(db_session), tmp_path, cipher=cipher)
    content = b"synthetic-artifact-plaintext-marker"
    artifact = await service.retain_if_small(
        run_id=None, filename="fixture.txt", content=content, max_mb=1, ttl_days=1,
    )
    assert artifact.storage_path is not None
    stored = Path(artifact.storage_path).read_bytes()
    assert stored
    assert content not in stored
    assert service.read_retained(artifact) == content


# Use a checkpoint after yesterday's slot to isolate whether today's slot is due.
@pytest.mark.parametrize(
    "now, catch_up, expected",
    [
        (datetime(2030, 1, 2, 5, 0, 30, tzinfo=UTC), False, True),
        (datetime(2030, 1, 2, 5, 2, 1, tzinfo=UTC), False, False),
        (datetime(2030, 1, 2, 5, 2, 1, tzinfo=UTC), True, True),
        (datetime(2030, 1, 2, 4, 59, 59, tzinfo=UTC), True, False),
    ],
    ids=["recent-slot", "expired-slot", "catch-up", "not-yet-due"],
)
def test_scheduler_respects_catch_up_window(now, catch_up, expected):
    from app.workers.scheduler import is_source_due

    assert is_source_due("0 5 * * *", {"last_run": "2030-01-01 05:03:00"}, now, catch_up) is expected


async def test_pipeline_isolates_webhook_output_failure_and_preserves_findings_and_checkpoint(
    db_session, tmp_path: Path
) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(name="siem-outage-src", kind="fake_siem", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)

    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.output_settings = {
        "redis_streams_enabled": True,
        "webhook_enabled": True,
        "webhook_url": "https://siem.example.invalid/events",
        "event_schema": "dwmon",
    }
    await scope_repo.save(rule)

    obs = [
        RawObservation(
            domain="portal.monitored.example",
            username="p1user@monitored.example",
            password="ValidPlaintextPassword99!",
            source_label="Secretline: ulp dump",
        )
    ]
    col = _FakeCollector(obs)
    col.kind = "fake_siem"
    reg = CollectorRegistry()
    reg.register(col)

    fake_redis = _FakeRedis()

    class _FailingWebhook:
        async def publish(self, url: str, payload: dict) -> None:
            httpx.Response(503, request=httpx.Request("POST", url)).raise_for_status()

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(
            redis_publisher=RedisStreamPublisher(fake_redis),
            webhook_publisher=_FailingWebhook(),
        ),
        cipher=cipher,
        hibp=_NoopHibp(),
    )

    run = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()

    assert run.status == RunStatus.PARTIAL.value
    assert "upstream HTTP 503" in (run.error_summary or "")
    stages = {st.stage: st for st in await SqlAlchemyRunRepository(db_session).list_stages(run.id)}
    assert stages["ingest"].status == StageStatus.SUCCEEDED.value
    assert stages["output"].status == StageStatus.FAILED.value

    # Finding, checkpoint, Redis stream event, and new-account alert must all survive the webhook failure.
    stored_findings = await SqlAlchemyFindingRepository(db_session).list_all_active()
    assert len(stored_findings) == 1
    assert stored_findings[0].username == "p1user@monitored.example"
    reloaded_src = await SqlAlchemySourceRepository(db_session).get_by_id(src.id)
    assert reloaded_src is not None and reloaded_src.checkpoint == {"cursor": "next"}
    assert len(fake_redis.events) >= 1
    notifs, total_n = await SqlAlchemyNotificationRepository(db_session).list_notifications(uuid4(), unread_only=True)
    assert total_n >= 2
    assert any(n.title == "New account: p1user@monitored.example" for n, _ in notifs)
    assert any(
        n.level == "warning" and "completed partially (output error)" in n.title.lower()
        for n, _ in notifs
    )


async def test_pipeline_isolates_oversized_fields_and_invalid_exclusion_regex(
    db_session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event_loop_thread = get_ident()
    match_threads: set[int] = set()
    match = pipeline_runner.is_excluded_match

    def record_match_thread(domain: str, username: str, patterns: tuple[str, ...]) -> bool:
        match_threads.add(get_ident())
        return match(domain, username, patterns)

    monkeypatch.setattr(pipeline_runner, "is_excluded_match", record_match_thread)
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(name="malformed-obs-src", kind="fake_bad", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)

    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.exclusion_patterns = ["[invalid-regex", "falsematch1"]
    rule.output_settings = {"redis_streams_enabled": False, "webhook_enabled": False}
    await scope_repo.save(rule)

    obs = [
        RawObservation(
            domain=("a" * 260) + ".monitored.example",
            username="toolongdom@monitored.example",
            password="StrongPassword123!",
            source_label="Secretline: ulp dump",
        ),
        RawObservation(
            domain="portal.monitored.example",
            username="longpw@monitored.example",
            password="P" * 700,
            source_label="Secretline: ulp dump",
        ),
    ]
    col = _FakeCollector(obs)
    col.kind = "fake_bad"
    reg = CollectorRegistry()
    reg.register(col)

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=None),
        cipher=cipher,
        hibp=_NoopHibp(),
    )

    run = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()

    assert run.status == RunStatus.SUCCEEDED.value
    assert run.metrics["rejected"] == 1
    assert run.metrics["new_rows"] == 1
    assert match_threads and event_loop_thread not in match_threads
    stored_findings = await SqlAlchemyFindingRepository(db_session).list_all_active()
    assert len(stored_findings) == 1
    assert stored_findings[0].username == "longpw@monitored.example"
    assert len(stored_findings[0].password_masked) <= 512


async def test_pipeline_does_not_advance_checkpoint_when_ingest_error_occurs(
    db_session, tmp_path: Path
) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(
        name="ingest-err-src", kind="fake_ing_err", enabled=True, config={}, checkpoint={"cursor": "old"}
    )
    await SqlAlchemySourceRepository(db_session).create(src)

    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.output_settings = {"redis_streams_enabled": False, "webhook_enabled": False}
    await scope_repo.save(rule)

    obs = [
        RawObservation(
            domain="portal.monitored.example",
            username="failrow@monitored.example",
            password="StrongPassword123!",
            source_label="Secretline: ulp dump",
        )
    ]
    col = _FakeCollector(obs)
    col.kind = "fake_ing_err"
    reg = CollectorRegistry()
    reg.register(col)

    class _FailingFindingRepo(SqlAlchemyFindingRepository):
        async def add(self, finding):
            raise RuntimeError("simulated DB write error")

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=_FailingFindingRepo(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=None),
        cipher=cipher,
        hibp=_NoopHibp(),
    )

    run = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()
    assert run.status == RunStatus.PARTIAL.value
    assert run.metrics.get("ingest_errors") == 1
    reloaded = await SqlAlchemySourceRepository(db_session).get_by_id(src.id)
    assert reloaded is not None and reloaded.checkpoint == {"cursor": "old"}


async def test_ingest_error_logs_failure_notifies_and_marks_stage_failed(
    db_session, tmp_path: Path, caplog
) -> None:
    import logging

    from sqlalchemy import select

    from app.db.models import Notification

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(
        name="ingest-log-src", kind="fake_ing_log", enabled=True, config={}, checkpoint={"cursor": "old"}
    )
    await SqlAlchemySourceRepository(db_session).create(src)

    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.output_settings = {"redis_streams_enabled": False, "webhook_enabled": False}
    await scope_repo.save(rule)

    obs = [
        RawObservation(
            domain="portal.monitored.example",
            username="failrow@monitored.example",
            password="UltraSecretPassword99!",
            source_label="Secretline: ulp dump",
        )
    ]
    col = _FakeCollector(obs)
    col.kind = "fake_ing_log"
    reg = CollectorRegistry()
    reg.register(col)

    class _FailingFindingRepo(SqlAlchemyFindingRepository):
        async def add(self, finding):
            raise RuntimeError("simulated DB write error with UltraSecretPassword99!")

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    log_events: list[tuple[str, str]] = []

    class _SpyRunLogs:
        async def append(self, _run_id, level: str, message: str) -> None:
            log_events.append((level, message))

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=_FailingFindingRepo(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=None),
        cipher=cipher,
        hibp=_NoopHibp(),
        run_logs=_SpyRunLogs(),
    )

    with caplog.at_level(logging.WARNING, logger="app.pipeline.runner"):
        run = await runner.run_source(src.id, trigger="manual", report_progress=True)
    await db_session.commit()

    assert run.status == RunStatus.PARTIAL.value
    assert run.error_summary is not None and "unexpected error" in run.error_summary
    stages = {st.stage: st for st in await SqlAlchemyRunRepository(db_session).list_stages(run.id)}
    assert stages["ingest"].status == StageStatus.FAILED.value
    assert "unexpected error" in (stages["ingest"].log_excerpt or "")
    assert any(level == "WARN" and "portal.monitored.example" in msg and "unexpected error" in msg for level, msg in log_events)
    assert any("portal.monitored.example" in rec.message and "unexpected error" in rec.message for rec in caplog.records)
    notifs = (await db_session.scalars(select(Notification).where(Notification.run_id == run.id))).all()
    assert len(notifs) == 1 and "ingest" in notifs[0].title.lower()
    joined = " ".join([*(m for _, m in log_events), *(r.message for r in caplog.records), run.error_summary, notifs[0].body])
    assert "UltraSecretPassword99!" not in joined
    reloaded = await SqlAlchemySourceRepository(db_session).get_by_id(src.id)
    assert reloaded is not None and reloaded.checkpoint == {"cursor": "old"}


async def test_artifact_purge_preserves_newer_duplicate_retained_file(db_session, tmp_path: Path) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    repo = SqlAlchemyArtifactRepository(db_session)
    svc = ArtifactRetentionService(session=db_session, artifacts=repo, artifact_dir=tmp_path, cipher=cipher)

    payload = b"<html>identical evidence</html>"
    older = await svc.retain_if_small(run_id=None, filename="dump.html", content=payload, max_mb=1, ttl_days=1)
    newer = await svc.retain_if_small(run_id=None, filename="dump.html", content=payload, max_mb=1, ttl_days=10)
    assert older.storage_path != newer.storage_path

    # Expire only the older record and purge.
    older.expires_at = datetime.now(UTC) - timedelta(hours=1)
    await db_session.flush()
    purged = await svc.purge_expired()
    assert purged == 1
    assert older.storage_path is not None and not Path(older.storage_path).exists()
    assert newer.storage_path is not None and Path(newer.storage_path).exists()
    assert svc.read_retained(newer) == payload


async def test_artifact_purge_preserves_legacy_shared_storage_path_and_handles_long_filenames(
    db_session, tmp_path: Path
) -> None:
    from app.db.models import Artifact

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    repo = SqlAlchemyArtifactRepository(db_session)
    svc = ArtifactRetentionService(session=db_session, artifacts=repo, artifact_dir=tmp_path, cipher=cipher)

    # 1. Pre-upgrade legacy rows sharing the exact same storage_path must not delete the file while newer row is active.
    shared_path = tmp_path / "legacy_shared.enc"
    payload = b"<html>legacy shared evidence</html>"
    shared_path.write_bytes(cipher.encrypt_bytes(payload))
    old_legacy = Artifact(
        filename="shared.html",
        sha256="a" * 64,
        size_bytes=len(payload),
        storage_path=str(shared_path),
        expires_at=datetime.now(UTC) - timedelta(hours=1),
    )
    new_legacy = Artifact(
        filename="shared.html",
        sha256="a" * 64,
        size_bytes=len(payload),
        storage_path=str(shared_path),
        expires_at=datetime.now(UTC) + timedelta(days=5),
    )
    db_session.add_all([old_legacy, new_legacy])
    await db_session.flush()

    assert await svc.purge_expired() == 1
    assert shared_path.exists()
    assert svc.read_retained(new_legacy) == payload

    # 2. A 240-character filename must stay within the 255-byte filesystem component limit.
    long_name = ("x" * 235) + ".html"
    retained = await svc.retain_if_small(run_id=None, filename=long_name, content=payload, max_mb=1, ttl_days=1)
    assert retained.storage_path is not None
    assert len(Path(retained.storage_path).name.encode("utf-8")) <= 255
    assert svc.read_retained(retained) == payload

    # 3) Multibyte UTF-8 filename (<200 chars, >255 bytes with prefix) must truncate by UTF-8 bytes, not code points.
    multibyte_name = ("é" * 113) + ".html"
    retained_mb = await svc.retain_if_small(
        run_id=None, filename=multibyte_name, content=payload, max_mb=5, ttl_days=7
    )
    assert retained_mb.storage_path is not None
    assert len(Path(retained_mb.storage_path).name.encode("utf-8")) <= 255
    assert svc.read_retained(retained_mb) == payload


async def test_purge_expired_removes_stale_orphan_enc_files_and_keeps_fresh_ones(
    db_session, tmp_path: Path
) -> None:
    import os

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    repo = SqlAlchemyArtifactRepository(db_session)
    svc = ArtifactRetentionService(session=db_session, artifacts=repo, artifact_dir=tmp_path, cipher=cipher)

    tracked = await svc.retain_if_small(
        run_id=None, filename="tracked.html", content=b"tracked", max_mb=1, ttl_days=7
    )
    await db_session.commit()
    assert tracked.storage_path is not None

    stale_orphan = tmp_path / "deadbeef_rolledback.enc"
    stale_orphan.write_bytes(b"stale")
    fresh_orphan = tmp_path / "in_flight_worker.enc"
    fresh_orphan.write_bytes(b"fresh")
    now = datetime.now(UTC)
    old_epoch = (now - timedelta(hours=25)).timestamp()
    os.utime(stale_orphan, (old_epoch, old_epoch))

    purged = await svc.purge_expired(now=now)
    assert purged == 1
    assert not stale_orphan.exists()
    assert fresh_orphan.exists()
    assert Path(tracked.storage_path).exists()

    # Tracked artifact older than grace must still be kept until its DB expires_at passes.
    tracked_old = (now - timedelta(days=2)).timestamp()
    os.utime(tracked.storage_path, (tracked_old, tracked_old))
    assert await svc.purge_expired(now=now) == 0
    assert Path(tracked.storage_path).exists()


async def test_pipeline_run_does_not_wedge_when_on_run_started_fails(db_session, tmp_path: Path) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(name="hook-err-src", kind="fake_hook_err", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)
    await db_session.commit()

    col = _FakeCollector([])
    col.kind = "fake_hook_err"
    reg = CollectorRegistry()
    reg.register(col)

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=SqlAlchemyScopeRepository(db_session),
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=None),
        cipher=cipher,
        hibp=_NoopHibp(),
    )

    async def _broken_redis(_run_id):
        raise ConnectionError("redis down")

    with pytest.raises(ConnectionError):
        await runner.run_source(src.id, trigger="scheduled", report_progress=True, on_run_started=_broken_redis)

    runs, _ = await SqlAlchemyRunRepository(db_session).list_runs(source_id=src.id)
    assert len(runs) == 1
    assert runs[0].status == RunStatus.FAILED.value
    assert runs[0].finished_at is not None


def test_worker_settings_unified_queue_and_unlimited_timeout() -> None:
    from arq.worker import create_worker

    from app.workers import tasks

    assert hasattr(tasks, "WorkerSettings")
    assert not hasattr(tasks, "FastWorkerSettings")
    assert not hasattr(tasks, "HeavyWorkerSettings")
    assert tasks.WorkerSettings.queue_name == "dwmon:jobs"
    assert tasks.WorkerSettings.job_timeout == 86_400 * 30
    assert tasks.WorkerSettings.max_jobs == 1
    assert tasks.WorkerSettings.allow_abort_jobs is True
    assert not getattr(tasks.WorkerSettings, "cron_jobs", None)

    worker = create_worker(tasks.WorkerSettings)
    assert worker.queue_name == "dwmon:jobs"
    assert worker.max_jobs == 1
    assert worker.job_timeout_s == 86_400 * 30
    assert worker.allow_abort_jobs is True


async def test_run_source_job_renews_in_progress_and_cancel_leases(tmp_path: Path) -> None:
    import asyncio

    from arq.constants import in_progress_key_prefix
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.config import Settings
    from app.db.models import Base
    from app.workers.tasks import run_source_job

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with factory() as session:
        src = Source(name="lease-src", kind="fake_slow", enabled=True, config={}, checkpoint={})
        await SqlAlchemySourceRepository(session).create(src)
        await session.commit()
        src_id = src.id

    class _SlowCollector:
        kind = "fake_slow"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            from app.collectors.base import CollectorResult

            await asyncio.sleep(0.12)
            return CollectorResult(observations=[], updated_checkpoint=checkpoint)

    reg = CollectorRegistry()
    reg.register(_SlowCollector())

    class _FakeRedis:
        def __init__(self) -> None:
            self.set_calls: list[tuple[str, str, int | None]] = []
            self.pexpire_calls: list[tuple[str, int]] = []
            self.deleted: list[str] = []

        async def set(self, key: str, value: str, ex: int | None = None) -> None:
            self.set_calls.append((key, value, ex))

        async def pexpire(self, key: str, ms: int) -> None:
            self.pexpire_calls.append((key, ms))

        async def delete(self, key: str) -> None:
            self.deleted.append(key)

        async def xadd(self, *_args, **_kwargs) -> str:
            return "1-0"

    fake_redis = _FakeRedis()
    key = Fernet.generate_key().decode()
    cfg = Settings(
        dwmon_encryption_key=key,
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
        worker_lease_ttl_seconds=10,
        worker_lease_renew_seconds=0.03,
    )
    ctx = {
        "settings": cfg,
        "session_factory": factory,
        "redis_client": fake_redis,
        "cipher": FernetPasswordCipher(key),
        "registry": reg,
        "job_id": "job-lease-123",
    }
    status = await run_source_job(ctx, str(src_id), trigger="scheduled")
    await engine.dispose()

    assert status == RunStatus.SUCCEEDED.value
    in_prog_key = f"{in_progress_key_prefix}job-lease-123"
    in_prog_renewals = [ms for k, ms in fake_redis.pexpire_calls if k == in_prog_key]
    assert len(in_prog_renewals) >= 2
    assert all(ms == 10_000 for ms in in_prog_renewals)
    assert len(fake_redis.set_calls) == 1
    run_job_key = fake_redis.set_calls[0][0]
    assert run_job_key.startswith("dwmon:run:job:")
    assert any(k == run_job_key and ms == 10_000 for k, ms in fake_redis.pexpire_calls)
    assert run_job_key in fake_redis.deleted


async def test_scheduler_enqueues_daily_artifact_purge_at_04_utc() -> None:
    from datetime import UTC, datetime

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.workers.scheduler import tick_once

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory.begin() as session:
        session.add(Artifact(
            filename="fixture", sha256="a" * 64, size_bytes=100,
            storage_path="fixture.enc", created_at=datetime(2026, 12, 7, 3, 50, tzinfo=UTC),
            expires_at=datetime(2026, 12, 8, 3, 50, tzinfo=UTC),
        ))

    pool = _FakeArqPool()
    await tick_once(factory, pool, now=datetime(2026, 12, 8, 3, 59, 0, tzinfo=UTC))
    assert pool.calls == []

    await tick_once(factory, pool, now=datetime(2026, 12, 8, 4, 0, 15, tzinfo=UTC))
    assert len(pool.calls) == 1
    assert pool.calls[0]["func"] == "purge_expired_artifacts_job"
    assert pool.calls[0]["kwargs"]["_queue_name"] == "dwmon:jobs"
    assert pool.calls[0]["kwargs"]["_job_id"] == "purge:2026-12-08:dwmon:jobs"

    assert await tick_once(factory, pool, now=datetime(2026, 12, 8, 4, 5, tzinfo=UTC)) == 0
    assert pool.calls[1]["kwargs"]["_job_id"] == pool.calls[0]["kwargs"]["_job_id"]
    await engine.dispose()


async def test_scheduler_prunes_expired_run_logs_in_bounded_batches(monkeypatch):
    from sqlalchemy import select

    from app.workers.scheduler import tick_once

    monkeypatch.setattr("app.workers.scheduler._RUN_LOG_PURGE_BATCH_SIZE", 1, raising=False)
    now = datetime(2026, 12, 11, 6, tzinfo=UTC)
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with factory.begin() as session:
            source = Source(name="fixture", kind="manual_upload")
            session.add(source)
            await session.flush()
            run = PipelineRun(source_id=source.id, trigger="manual", status="succeeded")
            session.add(run)
            await session.flush()
            run_id = run.id
            for message, age in (("oldest", 32), ("old", 31), ("recent", 1)):
                session.add(RunLogEvent(run_id=run_id, level="info", message=message, timestamp=now - timedelta(days=age)))
        await tick_once(factory, _FakeArqPool(), now=now)
        async with factory() as session:
            assert list(await session.scalars(select(RunLogEvent.message).order_by(RunLogEvent.id))) == ["old", "recent"]
        await tick_once(factory, _FakeArqPool(), now=now)
        async with factory() as session:
            assert list(await session.scalars(select(RunLogEvent.message))) == ["recent"]
            assert await session.get(PipelineRun, run_id) is not None
    finally:
        await engine.dispose()


async def test_scheduler_catches_up_after_missing_the_purge_window() -> None:
    from app.workers.scheduler import tick_once

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory.begin() as session:
        session.add(Artifact(
            filename="fixture", sha256="a" * 64, size_bytes=100,
            storage_path="fixture.enc", created_at=datetime(2026, 12, 7, 3, 50, tzinfo=UTC),
            expires_at=datetime(2026, 12, 8, 3, 50, tzinfo=UTC),
        ))

    pool = _FakeArqPool()
    # The scheduler was down all day and comes back before the next 04:00 slot.
    enqueued = await tick_once(factory, pool, now=datetime(2026, 12, 9, 2, tzinfo=UTC))
    assert enqueued == 1
    assert pool.calls[0]["kwargs"]["_job_id"] == "purge:2026-12-08:dwmon:jobs"
    await engine.dispose()


async def test_artifact_purge_applies_saved_policy_to_legacy_expiration(db_session, tmp_path: Path) -> None:
    rule = await SqlAlchemyScopeRepository(db_session).get_or_create_default()
    rule.artifact_retention_ttl_days = 1
    await db_session.flush()
    service = ArtifactRetentionService(
        db_session, SqlAlchemyArtifactRepository(db_session), tmp_path,
        cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
    )
    artifact = await service.retain_if_small(
        run_id=None, filename="legacy.txt", content=b"fixture", max_mb=1, ttl_days=30,
    )
    assert artifact.storage_path is not None
    path = Path(artifact.storage_path)

    assert await service.purge_expired(artifact.created_at + timedelta(days=2)) == 1
    assert not path.exists()


async def test_purge_expired_artifacts_job_shortens_in_progress_lease(tmp_path: Path) -> None:
    from arq.constants import in_progress_key_prefix
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.config import Settings
    from app.db.models import Base
    from app.workers.tasks import purge_expired_artifacts_job

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    pexpire_calls: list[tuple[str, int]] = []

    class _FakeRedis:
        async def pexpire(self, key: str, ms: int) -> None:
            pexpire_calls.append((key, ms))

    key = Fernet.generate_key().decode()
    cfg = Settings(
        dwmon_encryption_key=key,
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
        worker_lease_ttl_seconds=120,
        worker_lease_renew_seconds=30.0,
    )
    purged = await purge_expired_artifacts_job(
        {
            "settings": cfg,
            "session_factory": factory,
            "redis_client": _FakeRedis(),
            "cipher": FernetPasswordCipher(key),
            "job_id": "purge:2026-12-08:dwmon:jobs",
        }
    )
    await engine.dispose()

    assert purged == 0
    assert (f"{in_progress_key_prefix}purge:2026-12-08:dwmon:jobs", 120_000) in pexpire_calls


async def test_interrupted_output_rolls_back_findings_and_checkpoint_for_siem_retry(tmp_path: Path) -> None:
    import asyncio

    from app.db.models import Base

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    async with factory() as session:
        src = Source(name="out-int-src", kind="fake_out_int", enabled=True, config={}, checkpoint={"cursor": "old"})
        await SqlAlchemySourceRepository(session).create(src)
        await session.commit()
        src_id = src.id

    obs = RawObservation(
        domain="monitored.example",
        username="alice@monitored.example",
        password="SyntheticPassword123!",
        occurred_date=None,
        source_label="synthetic:test",
    )
    col = _FakeCollector([obs])
    col.kind = "fake_out_int"
    reg = CollectorRegistry()
    reg.register(col)

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    published: list[str] = []
    interrupt_first = True

    class _InterruptOncePublisher:
        async def publish_finding(self, event_type, dto, output_settings) -> None:
            nonlocal interrupt_first
            if interrupt_first:
                interrupt_first = False
                raise asyncio.CancelledError("worker interrupted at output")
            published.append(dto.username)

        async def publish_run(self, dto, output_settings) -> None:
            pass

    pub = _InterruptOncePublisher()

    def _make_runner(session):
        return PipelineRunner(
            session=session,
            registry=reg,
            sources=SqlAlchemySourceRepository(session),
            runs=SqlAlchemyRunRepository(session),
            accounts=SqlAlchemyAccountRepository(session),
            findings=SqlAlchemyFindingRepository(session),
            scope_repo=SqlAlchemyScopeRepository(session),
            retention=ArtifactRetentionService(
                session, SqlAlchemyArtifactRepository(session), tmp_path / "artifacts", cipher=cipher
            ),
            notifications=NotificationService(session, SqlAlchemyNotificationRepository(session)),
            publisher=pub,
            cipher=cipher,
            hibp=_NoopHibp(),
        )

    async with factory() as session:
        with pytest.raises(asyncio.CancelledError):
            await _make_runner(session).run_source(src_id, trigger="scheduled", report_progress=True)

    # First run failed cleanly without stranding finding or advancing checkpoint.
    async with factory() as session:
        refreshed = await SqlAlchemySourceRepository(session).get_by_id(src_id)
        assert refreshed is not None and refreshed.checkpoint == {"cursor": "old"}
        assert published == []

    # Retry must ingest and publish the SIEM finding.
    async with factory() as session:
        retry_run = await _make_runner(session).run_source(src_id, trigger="scheduled", report_progress=True)
        assert retry_run.status == RunStatus.SUCCEEDED.value

    await engine.dispose()
    assert published == ["alice@monitored.example"]


async def test_interrupted_fetch_preserves_incremental_checkpoint_seen_ids(tmp_path: Path) -> None:
    import asyncio

    from app.db.models import Base

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    async with factory() as session:
        src = Source(
            name="tg-inc-cp",
            kind="fake_tg_inc",
            enabled=True,
            config={},
            checkpoint={"seen": [10], "last_run": "2026-12-01 05:00:00"},
        )
        await SqlAlchemySourceRepository(session).create(src)
        await session.commit()
        src_id = src.id

    class _InterruptingCollector:
        kind = "fake_tg_inc"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            await scope.save_checkpoint({**checkpoint, "seen": [10, 11, 12]})
            raise asyncio.CancelledError("interrupted mid-fetch")

    reg = CollectorRegistry()
    reg.register(_InterruptingCollector())

    class _NoopHibp:
        async def lookup_password(self, _pw: str) -> int | None:
            return None

    async with factory() as session:
        runner = PipelineRunner(
            session=session,
            registry=reg,
            sources=SqlAlchemySourceRepository(session),
            runs=SqlAlchemyRunRepository(session),
            accounts=SqlAlchemyAccountRepository(session),
            findings=SqlAlchemyFindingRepository(session),
            scope_repo=SqlAlchemyScopeRepository(session),
            retention=ArtifactRetentionService(
                session, SqlAlchemyArtifactRepository(session), tmp_path / "artifacts", cipher=cipher
            ),
            notifications=NotificationService(session, SqlAlchemyNotificationRepository(session)),
            publisher=CompositePublisher(redis_publisher=None),
            cipher=cipher,
            hibp=_NoopHibp(),
        )
        with pytest.raises(asyncio.CancelledError):
            await runner.run_source(src_id, trigger="scheduled", report_progress=True)

    async with factory() as session:
        refreshed = await SqlAlchemySourceRepository(session).get_by_id(src_id)
        assert refreshed is not None
        assert refreshed.checkpoint == {"seen": [10, 11, 12], "last_run": "2026-12-01 05:00:00"}

    await engine.dispose()


async def test_failed_archives_follow_run_retention_and_size_limit(db_session, tmp_path):
    from sqlalchemy import select

    from app.collectors.base import CollectorResult

    content = b"synthetic failed archive" * 60000
    archive = tmp_path / "broken.zip"
    archive.write_bytes(content)
    outcomes = []

    class FailedCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            callback = scope.on_failed_archive
            if callback:
                with archive.open("rb") as stream:
                    outcomes.append(await callback(stream, 81, ".zip"))
            return CollectorResult()

    src = Source(name="failed archive fixture", kind="telegram_channel", config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)
    scopes = SqlAlchemyScopeRepository(db_session)
    rule = await scopes.get_or_create_default()
    rule.artifact_retention_max_mb = 2
    rule.artifact_retention_ttl_days = 3
    registry = CollectorRegistry()
    registry.register(FailedCollector())
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    service = ArtifactRetentionService(db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "store", cipher)
    runner = PipelineRunner(
        db_session, registry, SqlAlchemySourceRepository(db_session), SqlAlchemyRunRepository(db_session),
        SqlAlchemyAccountRepository(db_session), SqlAlchemyFindingRepository(db_session), scopes, service,
        NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)), CompositePublisher(), cipher,
        HibpRangeEnricher(),
    )
    await runner.run_source(src.id, dry_run=True)
    assert not outcomes
    run = await runner.run_source(src.id, report_progress=True)
    assert outcomes == [True]
    artifact = (await db_session.scalars(select(Artifact))).one()
    assert artifact.run_id == run.id
    assert artifact.filename == "failed-telegram-81.zip"
    path = Path(artifact.storage_path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert content[:40] not in path.read_bytes()
    assert service.read_retained(artifact) == content
    stages = await SqlAlchemyRunRepository(db_session).list_stages(run.id)
    assert stages[0].metrics["failed_archives_retained"] == 1
    assert "artifacts=1" in stages[0].log_excerpt
    header, first, second = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(header + second + first)
    with pytest.raises(ValueError, match="integrity"):
        service.read_retained(artifact)
    assert await service.purge_expired(datetime.now(UTC) + timedelta(days=2)) == 0
    assert await service.purge_expired(datetime.now(UTC) + timedelta(days=4)) == 1
    assert not path.exists()
    rule.artifact_retention_max_mb = 1
    await runner.run_source(src.id)
    assert outcomes == [True, False]
    assert not list((tmp_path / "store").iterdir())


async def test_cancel_during_output_stops_publishing_and_rolls_back(db_session, tmp_path: Path, monkeypatch) -> None:
    from cryptography.fernet import Fernet
    from sqlalchemy import select

    from app.collectors.base import CollectorRegistry, CollectorResult, RawObservation
    from app.db.models import Finding, Source
    from app.pipeline.runner import PipelineRunner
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

    src = Source(name="cancel-out-src", kind="fake_cancel_out", enabled=True, config={}, checkpoint={"old": 1})
    await SqlAlchemySourceRepository(db_session).create(src)
    await db_session.commit()
    src_id = src.id

    class _BatchCollector:
        kind = "fake_cancel_out"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            return CollectorResult(
                observations=[
                    RawObservation(
                        domain="portal.monitored.example",
                        login_host="portal.monitored.example",
                        username=f"user{i}@monitored.example",
                        password=f"StrongPassword{i:02d}!",
                        source_label="Telegram: channel drop",
                    )
                    for i in range(25)
                ],
                updated_checkpoint={"old": 2},
            )

    published_findings: list[str] = []
    published_runs: list[str] = []
    cancel_requested = False

    class _CancellingPublisher:
        async def publish_finding(self, _event_type, dto, _output_settings) -> None:
            nonlocal cancel_requested
            published_findings.append(dto.username)
            if len(published_findings) == 1:
                cancel_requested = True

        async def publish_run(self, dto, _output_settings) -> None:
            published_runs.append(dto.status)

    class _NoopHibp:
        async def lookup_password(self, *_args, **_kwargs) -> int:
            return 0

    scopes = SqlAlchemyScopeRepository(db_session)
    rule = await scopes.get_or_create_default()
    rule.company_domains = ["monitored.example"]
    rule.output_settings = {"redis_streams_enabled": True}

    registry = CollectorRegistry()
    registry.register(_BatchCollector())
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    runner = PipelineRunner(
        db_session,
        registry,
        SqlAlchemySourceRepository(db_session),
        SqlAlchemyRunRepository(db_session),
        SqlAlchemyAccountRepository(db_session),
        SqlAlchemyFindingRepository(db_session),
        scopes,
        ArtifactRetentionService(db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "store", cipher),
        NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        _CancellingPublisher(),
        cipher,
        _NoopHibp(),
    )

    async def _fake_is_cancelled(_run) -> bool:
        return cancel_requested

    orig_get_run = runner._runs.get_run

    async def _get_run_with_cancel(run_id):
        found = await orig_get_run(run_id)
        if found is not None and cancel_requested:
            found.status = RunStatus.CANCELLED.value
        return found

    monkeypatch.setattr(runner, "_is_cancelled", _fake_is_cancelled)
    monkeypatch.setattr(runner._runs, "get_run", _get_run_with_cancel)

    result = await runner.run_source(src_id, report_progress=True)
    assert result.status == RunStatus.CANCELLED.value

    # Must stop publishing promptly mid-loop, skip publish_run, and roll back findings/checkpoint.
    assert len(published_findings) == 10
    assert published_runs == []
    assert (await db_session.scalars(select(Finding))).all() == []
    refreshed_src = await SqlAlchemySourceRepository(db_session).get_by_id(src_id)
    assert refreshed_src is not None and refreshed_src.checkpoint == {"old": 1}


async def test_worker_startup_reaps_stale_runs_without_live_lease(tmp_path: Path, monkeypatch) -> None:
    from cryptography.fernet import Fernet
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.config import Settings
    from app.db.models import Base, PipelineRun, RunStage, Source
    from app.domain.enums import StageName
    from app.workers import tasks as worker_tasks

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'reap.db'}"
    engine = create_async_engine(db_url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(UTC)
    async with factory.begin() as session:
        src = Source(name="reap-src", kind="telegram_channel", enabled=True, config={})
        session.add(src)
        await session.flush()

        stale_run = PipelineRun(
            source_id=src.id, trigger="scheduled", status=RunStatus.RUNNING.value, started_at=now - timedelta(minutes=5)
        )
        live_sibling_run = PipelineRun(
            source_id=src.id, trigger="scheduled", status=RunStatus.RUNNING.value, started_at=now - timedelta(hours=2)
        )
        fresh_run = PipelineRun(
            source_id=src.id, trigger="scheduled", status=RunStatus.RUNNING.value, started_at=now - timedelta(seconds=10)
        )
        manual_run = PipelineRun(
            source_id=src.id, trigger="manual", status=RunStatus.RUNNING.value, started_at=now - timedelta(minutes=10)
        )
        session.add_all([stale_run, live_sibling_run, fresh_run, manual_run])
        await session.flush()

        session.add_all([
            RunStage(run_id=stale_run.id, stage=StageName.FETCH.value, status=StageStatus.RUNNING.value, started_at=stale_run.started_at),
            RunStage(run_id=live_sibling_run.id, stage=StageName.FETCH.value, status=StageStatus.RUNNING.value, started_at=live_sibling_run.started_at),
            RunStage(run_id=manual_run.id, stage=StageName.FETCH.value, status=StageStatus.RUNNING.value, started_at=manual_run.started_at),
        ])
        stale_id, live_id, fresh_id, manual_id = stale_run.id, live_sibling_run.id, fresh_run.id, manual_run.id

    class _FakeRedis:
        def __init__(self, alive_keys: set[str]) -> None:
            self.alive_keys = alive_keys

        async def exists(self, key: str) -> int:
            return 1 if key in self.alive_keys else 0

        async def aclose(self) -> None:
            pass

    fake_redis = _FakeRedis({f"dwmon:run:job:{live_id}"})
    reaped = await worker_tasks.reap_stale_running_runs(factory, fake_redis, lease_ttl_seconds=120, now=now)
    assert reaped == 1

    async with factory() as session:
        stale_db = await session.get(PipelineRun, stale_id)
        live_db = await session.get(PipelineRun, live_id)
        fresh_db = await session.get(PipelineRun, fresh_id)
        manual_db = await session.get(PipelineRun, manual_id)
        assert stale_db is not None and stale_db.status == RunStatus.FAILED.value
        assert stale_db.error_summary == "Worker lost"
        assert stale_db.finished_at is not None
        assert live_db is not None and live_db.status == RunStatus.RUNNING.value
        assert fresh_db is not None and fresh_db.status == RunStatus.RUNNING.value
        assert manual_db is not None and manual_db.status == RunStatus.RUNNING.value

        stale_stages = await SqlAlchemyRunRepository(session).list_stages(stale_id)
        assert stale_stages[0].status == StageStatus.FAILED.value
        assert "Worker lost" in (stale_stages[0].log_excerpt or "")
        live_stages = await SqlAlchemyRunRepository(session).list_stages(live_id)
        assert live_stages[0].status == StageStatus.RUNNING.value

    # Verify startup(ctx) invokes reap_stale_running_runs on worker boot.
    reap_called: list[int] = []
    orig_reap = worker_tasks.reap_stale_running_runs

    async def _spy_reap(*args, **kwargs):
        res = await orig_reap(*args, **kwargs)
        reap_called.append(res)
        return res

    cfg = Settings(
        _env_file=None,
        database_url=db_url,
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
    )
    monkeypatch.setattr(worker_tasks, "get_settings", lambda: cfg)
    monkeypatch.setattr(worker_tasks, "reap_stale_running_runs", _spy_reap)
    monkeypatch.setattr(worker_tasks.aioredis, "from_url", lambda *_a, **_kw: fake_redis)
    ctx: dict = {}
    await worker_tasks.startup(ctx)
    await worker_tasks.shutdown(ctx)
    assert reap_called == [0]
    await engine.dispose()


async def test_pipeline_notifies_for_new_company_accounts_only_once_and_skips_p1_dupes(
    db_session, tmp_path: Path
) -> None:
    src = Source(name="acct-notif-src", kind="fake_test", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)
    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.company_domains = ["monitored.example"]
    rule.exclusion_patterns = []
    rule.output_settings = {"redis_stream_enabled": False, "webhooks": []}
    await db_session.commit()

    class _NoopHibp:
        async def lookup_password(self, source_id, password: str):
            return None

    run1_obs = [
        # New company_email (P2 on external site) -> should notify "New account:"
        RawObservation(
            domain="forum.example",
            username="bob@monitored.example",
            password="ReusedPassword99!",
            source_label="Telegram: channel drop",
        ),
        # New company_local (info / no password) -> should notify "New account:"
        RawObservation(
            domain="portal.monitored.example",
            username="jdoe_local",
            password="",
            source_label="Telegram: channel drop",
        ),
        # New tenant_variant (P2) -> should notify "New account:"
        RawObservation(
            domain="other.example",
            username="carol@monitored.onmicrosoft.com",
            password="TenantPassword88!",
            source_label="Telegram: channel drop",
        ),
        # New company_email with BOTH a P2 and a P1 candidate in same run -> ONLY P1 alert, no duplicate "New account:"
        RawObservation(
            domain="forum.example",
            username="alice@monitored.example",
            password="SharedPassword77!",
            source_label="Telegram: channel drop",
        ),
        RawObservation(
            domain="sso.monitored.example",
            username="alice@monitored.example",
            password="SharedPassword77!",
            source_label="Telegram: channel drop",
        ),
        # New third_party (non-company email on company host) -> must NOT notify
        RawObservation(
            domain="portal.monitored.example",
            username="guest@gmail.com",
            password="GuestPassword66!",
            source_label="Telegram: channel drop",
        ),
        # New external_site -> must NOT notify
        RawObservation(
            domain="random.example",
            username="outsider@external.example",
            password="OuterPassword55!",
            source_label="Telegram: channel drop",
        ),
    ]

    col = _FakeCollector(run1_obs)
    reg = CollectorRegistry()
    reg.register(col)
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path, cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(),
        cipher=cipher,
        hibp=_NoopHibp(),
    )

    # Dry run must not emit any notifications.
    dry_run = await runner.run_source(src.id, trigger="manual", dry_run=True)
    await db_session.commit()
    assert dry_run.status == RunStatus.SUCCEEDED.value
    dry_notifs, dry_total = await SqlAlchemyNotificationRepository(db_session).list_notifications(uuid4())
    assert dry_total == 0

    # Real run 1: expect 4 new-account info alerts (bob, jdoe_local, carol, alice) and zero P1 candidate alerts.
    run1 = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()
    assert run1.status == RunStatus.SUCCEEDED.value

    notifs, total = await SqlAlchemyNotificationRepository(db_session).list_notifications(uuid4(), limit=50)
    assert total == 4
    by_title = {n.title: n for n, _ in notifs}
    assert not any("p1 candidate" in t.lower() for t in by_title)
    for uname in (
        "alice@monitored.example",
        "bob@monitored.example",
        "jdoe_local",
        "carol@monitored.onmicrosoft.com",
    ):
        n = by_title[f"New account: {uname}"]
        assert n.level == "info"
        assert n.run_id == run1.id
        assert n.finding_id is not None
        assert "Password" not in n.body
    assert "p1_candidate" in by_title["New account: alice@monitored.example"].body
    assert not any("guest@gmail.com" in t or "outsider@external.example" in t for t in by_title)

    # Run 2: new P1 + P2 findings for already-existing company accounts must NOT fire any notification.
    col._obs = [
        RawObservation(
            domain="other-forum.example",
            username="bob@monitored.example",
            password="AnotherPassword11!",
            source_label="Telegram: channel drop",
        ),
        RawObservation(
            domain="sso.monitored.example",
            username="alice@monitored.example",
            password="AnotherP1Password22!",
            source_label="Telegram: channel drop",
        ),
    ]
    run2 = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()
    assert run2.status == RunStatus.SUCCEEDED.value
    assert run2.metrics["new_rows"] == 2
    assert run2.metrics["p1_candidates"] == 1
    _, total_after = await SqlAlchemyNotificationRepository(db_session).list_notifications(uuid4(), limit=50)
    assert total_after == 4


async def test_pipeline_promotes_account_identity_class_on_higher_ranked_finding(db_session, tmp_path: Path) -> None:
    from app.domain.enums import IdentityClass

    src = Source(
        name="id-promo-source",
        kind="fake_test",
        enabled=True,
        config={},
        checkpoint={},
    )
    await SqlAlchemySourceRepository(db_session).create(src)
    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.company_domains = ["monitored.example"]
    await scope_repo.save(rule)

    col = _FakeCollector([
        RawObservation(
            domain="external-site.example",
            username="jdoe_promo",
            password="ExternalPassword1!",
            source_label="Telegram: channel drop",
        ),
        RawObservation(
            domain="portal.monitored.example",
            username="jdoe_promo",
            password="CompanyPassword2!",
            source_label="Telegram: channel drop",
        ),
    ])
    reg = CollectorRegistry()
    reg.register(col)

    class _NoopHibp:
        async def lookup_password(self, _password: str) -> int | None:
            return None

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path,
            cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=CompositePublisher(redis_publisher=None, webhook_publisher=None),
        cipher=FernetPasswordCipher(Fernet.generate_key().decode()),
        hibp=_NoopHibp(),
    )

    run = await runner.run_source(src.id, trigger="manual")
    await db_session.commit()
    assert run.status == RunStatus.SUCCEEDED.value

    acc = await SqlAlchemyAccountRepository(db_session).get_by_username_lower("jdoe_promo")
    assert acc is not None
    assert acc.identity_class == IdentityClass.COMPANY_LOCAL.value
    assert acc.finding_count == 2


async def test_reap_orphaned_api_runs_marks_manual_and_dry_run_failed_leaves_scheduled() -> None:
    from app.db.models import RunStage
    from app.workers.tasks import reap_orphaned_api_runs

    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        now = datetime.now(UTC)
        async with factory() as session:
            src = Source(name="orphan-test", kind="fake_test", enabled=True, config={}, checkpoint={})
            await SqlAlchemySourceRepository(session).create(src)

            manual_run = PipelineRun(
                source_id=src.id, trigger="manual", status=RunStatus.RUNNING.value, started_at=now, metrics={}
            )
            dry_run = PipelineRun(
                source_id=src.id, trigger="dry_run", status=RunStatus.RUNNING.value, started_at=now, metrics={}
            )
            sched_run = PipelineRun(
                source_id=src.id, trigger="scheduled", status=RunStatus.RUNNING.value, started_at=now, metrics={}
            )
            session.add_all([manual_run, dry_run, sched_run])
            await session.flush()

            manual_stage = RunStage(
                run_id=manual_run.id, stage="fetch", status=StageStatus.RUNNING.value, started_at=now, metrics={}
            )
            manual_done_stage = RunStage(
                run_id=manual_run.id, stage="process", status=StageStatus.SUCCEEDED.value, started_at=now, metrics={}
            )
            sched_stage = RunStage(
                run_id=sched_run.id, stage="fetch", status=StageStatus.RUNNING.value, started_at=now, metrics={}
            )
            session.add_all([manual_stage, manual_done_stage, sched_stage])
            await session.commit()
            manual_id, dry_id, sched_id = manual_run.id, dry_run.id, sched_run.id
            manual_stage_id, manual_done_stage_id, sched_stage_id = (
                manual_stage.id, manual_done_stage.id, sched_stage.id
            )

        reap_ts = now + timedelta(minutes=1)
        reaped = await reap_orphaned_api_runs(factory, now=reap_ts)
        assert reaped == 2

        async with factory() as session:
            m = await session.get(PipelineRun, manual_id)
            d = await session.get(PipelineRun, dry_id)
            s = await session.get(PipelineRun, sched_id)
            assert m is not None and d is not None and s is not None
            assert m.status == RunStatus.FAILED.value
            assert m.error_summary == "API restarted before completion"
            assert m.finished_at is not None
            assert d.status == RunStatus.FAILED.value
            assert d.error_summary == "API restarted before completion"
            assert d.finished_at is not None
            assert s.status == RunStatus.RUNNING.value
            assert s.finished_at is None

            ms = await session.get(RunStage, manual_stage_id)
            mds = await session.get(RunStage, manual_done_stage_id)
            ss = await session.get(RunStage, sched_stage_id)
            assert ms is not None and ms.status == StageStatus.FAILED.value
            assert ms.log_excerpt == "API restarted before completion"
            assert mds is not None and mds.status == StageStatus.SUCCEEDED.value
            assert ss is not None and ss.status == StageStatus.RUNNING.value
    finally:
        await engine.dispose()


@pytest.mark.parametrize(
    "cause,expected_reason",
    [
        (ConnectionRefusedError("refused"), "connection refused"),
        (
            httpx.ConnectError("gai", request=httpx.Request("POST", "https://hook.example:8443/secret?token=SECRET")),
            "connection failed",
        ),
        (
            httpx.ReadTimeout("slow", request=httpx.Request("POST", "https://hook.example:8443/secret?token=SECRET")),
            "timed out",
        ),
        (
            httpx.HTTPStatusError(
                "bad gateway",
                request=httpx.Request("POST", "https://hook.example:8443/secret?token=SECRET"),
                response=httpx.Response(502),
            ),
            "upstream HTTP 502",
        ),
        (ValueError("Private IP blocked for https://hook.example:8443/secret?token=SECRET"), "blocked by outbound URL policy"),
    ],
)
def test_output_delivery_error_formats_host_port_only_and_hides_secrets(cause: Exception, expected_reason: str) -> None:
    from app.publishers.sinks import OutputDeliveryError, _safe_host_port
    from app.services.run_log_failures import safe_failure

    target = _safe_host_port("https://user:pass@hook.example:8443/secret/path?token=SECRET#frag")
    assert target == "hook.example:8443"
    err = OutputDeliveryError("webhook", target, cause)
    msg = safe_failure(ExceptionGroup("out", [err]), output=True)
    assert msg == f"webhook (hook.example:8443): {expected_reason}"
    for leak in ("user", "pass", "/secret", "SECRET", "frag"):
        assert leak not in msg


def test_output_delivery_error_dns_tls_and_redis_reasons() -> None:
    import socket
    import ssl

    from app.publishers.sinks import OutputDeliveryError
    from app.services.run_log_failures import safe_failure

    dns_cause = httpx.ConnectError("dns")
    dns_cause.__cause__ = socket.gaierror(-2, "name or service not known")
    assert safe_failure(OutputDeliveryError("webhook", "hook.example", dns_cause), output=True) == (
        "webhook (hook.example): DNS lookup failed"
    )

    tls_cause = httpx.ConnectError("tls")
    tls_cause.__cause__ = ssl.SSLError("certificate verify failed")
    assert safe_failure(OutputDeliveryError("webhook", "hook.example:443", tls_cause), output=True) == (
        "webhook (hook.example:443): TLS handshake failed"
    )

    redis_err = OutputDeliveryError("redis", None, ConnectionError("down"))
    assert safe_failure(redis_err, output=True) == "redis: connection failed"


async def test_output_stage_refreshes_scope_output_settings_mid_run(db_session, tmp_path: Path) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    src = Source(name="midrun-toggle-src", kind="fake_midrun", enabled=True, config={}, checkpoint={})
    await SqlAlchemySourceRepository(db_session).create(src)

    scope_repo = SqlAlchemyScopeRepository(db_session)
    rule = await scope_repo.get_or_create_default()
    rule.output_settings = {
        "redis_streams_enabled": False,
        "webhook_enabled": True,
        "webhook_url": "https://hook.example/events",
        "event_schema": "dwmon",
    }
    await scope_repo.save(rule)

    seen_settings: list[dict] = []

    class _RecordingPublisher:
        async def publish_finding(self, _event_type, _dto, output_settings):
            seen_settings.append(dict(output_settings))

        async def publish_run(self, _dto, output_settings):
            seen_settings.append(dict(output_settings))

    class _TogglingCollector:
        kind = "fake_midrun"

        async def collect(self, _config, _checkpoint, dry_run=False, *, scope=None):
            # Simulate disabling webhook in DB while fetch is in flight.
            from sqlalchemy import update

            from app.collectors.base import CollectorResult
            from app.db.models import ScopeRule

            await db_session.execute(
                update(ScopeRule)
                .where(ScopeRule.id == 1)
                .values(
                    output_settings={
                        "redis_streams_enabled": False,
                        "webhook_enabled": False,
                        "webhook_url": "https://hook.example/events",
                        "event_schema": "dwmon",
                    }
                )
            )
            return CollectorResult(observations=[], updated_checkpoint={"done": True})

    reg = CollectorRegistry()
    reg.register(_TogglingCollector())

    runner = PipelineRunner(
        session=db_session,
        registry=reg,
        sources=SqlAlchemySourceRepository(db_session),
        runs=SqlAlchemyRunRepository(db_session),
        accounts=SqlAlchemyAccountRepository(db_session),
        findings=SqlAlchemyFindingRepository(db_session),
        scope_repo=scope_repo,
        retention=ArtifactRetentionService(
            db_session, SqlAlchemyArtifactRepository(db_session), tmp_path / "artifacts", cipher=cipher
        ),
        notifications=NotificationService(db_session, SqlAlchemyNotificationRepository(db_session)),
        publisher=_RecordingPublisher(),
        cipher=cipher,
        hibp=None,
    )

    run = await runner.run_source(src.id, trigger="manual")
    assert run.status == RunStatus.SUCCEEDED.value
    assert seen_settings == [
        {
            "redis_streams_enabled": False,
            "webhook_enabled": False,
            "webhook_url": "https://hook.example/events",
            "event_schema": "dwmon",
        }
    ]






