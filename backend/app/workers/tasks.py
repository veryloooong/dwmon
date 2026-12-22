import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from arq.connections import RedisSettings
from arq.constants import in_progress_key_prefix
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.base import CollectorRegistry
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.rest_api import RestApiCollector
from app.collectors.scripted import ScriptedCollector
from app.collectors.telegram_channel import TelegramChannelCollector
from app.collectors.web_bs4 import WebBs4Collector
from app.config import Settings, get_settings
from app.db.models import PipelineRun, RunStage
from app.db.session import create_engine_and_sessionmaker
from app.db.source_runs import SourceAlreadyRunning, create_source_run_factory, source_run_session
from app.domain.enums import RunStatus, SourceKind, StageStatus
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner, SourceUnavailable, UnsupportedSourceKind
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher, WebhookPublisher
from app.repositories.quota import SqlAlchemySourceQuotaRepository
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
from app.security.crypto import FernetPasswordCipher
from app.services.notification_service import NotificationService
from app.services.retention_service import ArtifactRetentionService


def build_default_registry(settings: Settings, factory: async_sessionmaker[AsyncSession]) -> CollectorRegistry:
    reg = CollectorRegistry()
    reg.register(WebBs4Collector())
    reg.register(ManualUploadCollector())
    reg.register(RestApiCollector())
    reg.register(ScriptedCollector(settings, factory))
    reg.register(TelegramChannelCollector(settings=settings))
    if set(reg.list_kinds()) != set(SourceKind):
        raise RuntimeError("Default collectors and source kinds must match")
    return reg


_logger = logging.getLogger(__name__)


async def reap_stale_running_runs(
    factory: async_sessionmaker[AsyncSession],
    redis_client: Any,
    *,
    lease_ttl_seconds: int,
    now: datetime | None = None,
) -> int:
    """Mark worker runs whose Redis lease expired after a crash or hard kill as failed."""
    ts = now or datetime.now(UTC)
    cutoff = ts - timedelta(seconds=max(1, lease_ttl_seconds))
    reaped = 0
    async with factory() as session:
        candidates = (
            await session.scalars(
                select(PipelineRun).where(
                    PipelineRun.status == RunStatus.RUNNING.value,
                    PipelineRun.trigger.notin_(("manual", "dry_run")),
                    PipelineRun.started_at <= cutoff,
                )
            )
        ).all()
        for run in candidates:
            if redis_client is not None and hasattr(redis_client, "exists"):
                try:
                    if await redis_client.exists(f"dwmon:run:job:{run.id}"):
                        continue
                except Exception:
                    continue
            run.status = RunStatus.FAILED.value
            run.finished_at = ts
            run.error_summary = "Worker lost"
            stages = (
                await session.scalars(
                    select(RunStage).where(
                        RunStage.run_id == run.id,
                        RunStage.status == StageStatus.RUNNING.value,
                    )
                )
            ).all()
            for stage in stages:
                stage.status = StageStatus.FAILED.value
                stage.finished_at = ts
                if not stage.log_excerpt:
                    stage.log_excerpt = "Worker lost"
            reaped += 1
        if reaped:
            await session.commit()
    return reaped


async def reap_orphaned_api_runs(
    factory: async_sessionmaker[AsyncSession],
    *,
    now: datetime | None = None,
) -> int:
    """Mark in-process API runs (manual/dry_run) left running across an API restart as failed."""
    ts = now or datetime.now(UTC)
    reaped = 0
    async with factory() as session:
        candidates = (
            await session.scalars(
                select(PipelineRun).where(
                    PipelineRun.status == RunStatus.RUNNING.value,
                    PipelineRun.trigger.in_(("manual", "dry_run")),
                )
            )
        ).all()
        for run in candidates:
            run.status = RunStatus.FAILED.value
            run.finished_at = ts
            run.error_summary = "API restarted before completion"
            stages = (
                await session.scalars(
                    select(RunStage).where(
                        RunStage.run_id == run.id,
                        RunStage.status == StageStatus.RUNNING.value,
                    )
                )
            ).all()
            for stage in stages:
                stage.status = StageStatus.FAILED.value
                stage.finished_at = ts
                if not stage.log_excerpt:
                    stage.log_excerpt = "API restarted before completion"
            reaped += 1
        if reaped:
            await session.commit()
    return reaped


async def startup(ctx: dict[str, Any]) -> None:
    cfg = get_settings()
    engine, factory = create_engine_and_sessionmaker(cfg.database_url)
    ctx["settings"] = cfg
    ctx["engine"] = engine
    ctx["session_factory"] = factory
    ctx["source_run_factory"] = create_source_run_factory(factory)
    ctx["redis_client"] = aioredis.from_url(cfg.redis_url, decode_responses=True)
    ctx["cipher"] = FernetPasswordCipher(cfg.resolved_encryption_key())
    ctx["registry"] = build_default_registry(cfg, factory)
    try:
        reaped = await reap_stale_running_runs(
            factory,
            ctx["redis_client"],
            lease_ttl_seconds=int(getattr(cfg, "worker_lease_ttl_seconds", 120)),
        )
        if reaped:
            _logger.warning("Reaped %d orphaned running pipeline run(s) on worker startup", reaped)
    except Exception as exc:
        _logger.warning("Skipping stale run reap on worker startup (%s)", type(exc).__name__)


async def shutdown(ctx: dict[str, Any]) -> None:
    await ctx["redis_client"].aclose()
    run_engine = ctx["source_run_factory"].kw["bind"]
    if run_engine is not ctx["engine"]:
        await run_engine.dispose()
    await ctx["engine"].dispose()


@asynccontextmanager
async def _lease_heartbeat(
    redis_client: Any,
    job_id: str | None,
    get_tracked_key: Callable[[], str | None],
    *,
    ttl_seconds: int,
    renew_seconds: float,
) -> AsyncIterator[None]:
    """Keep ARQ in-progress and run->job cancel keys alive while an unbounded job runs."""
    if not job_id or redis_client is None or not hasattr(redis_client, "pexpire"):
        yield
        return

    in_progress_key = f"{in_progress_key_prefix}{job_id}"
    ttl_ms = max(1_000, int(ttl_seconds * 1000))
    interval = max(0.01, float(renew_seconds))

    async def _renew_once() -> None:
        try:
            await redis_client.pexpire(in_progress_key, ttl_ms)
        except Exception:
            pass
        tracked = get_tracked_key()
        if tracked:
            try:
                await redis_client.pexpire(tracked, ttl_ms)
            except Exception:
                pass

    await _renew_once()

    async def _loop() -> None:
        while True:
            await asyncio.sleep(interval)
            await _renew_once()

    task = asyncio.create_task(_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


async def run_source_job(
    ctx: dict[str, Any], source_id_str: str, trigger: str = "scheduled", retry_of: str | None = None
) -> str:
    cfg = ctx["settings"]
    factory = ctx["session_factory"]
    source_id = UUID(source_id_str)
    run_factory = ctx.get("source_run_factory")
    if run_factory is None:
        run_factory = ctx["source_run_factory"] = create_source_run_factory(factory)
    async with source_run_session(run_factory) as locked:
        session = locked.session
        runner = PipelineRunner(
            session=session,
            registry=ctx["registry"],
            sources=SqlAlchemySourceRepository(session),
            runs=SqlAlchemyRunRepository(session),
            accounts=SqlAlchemyAccountRepository(session),
            findings=SqlAlchemyFindingRepository(session),
            scope_repo=SqlAlchemyScopeRepository(session),
            retention=ArtifactRetentionService(
                session, SqlAlchemyArtifactRepository(session), Path(cfg.artifact_dir), cipher=ctx["cipher"]
            ),
            notifications=NotificationService(session, SqlAlchemyNotificationRepository(session)),
            publisher=CompositePublisher(
                redis_publisher=RedisStreamPublisher(ctx["redis_client"]),
                webhook_publisher=WebhookPublisher(),
            ),
            cipher=ctx["cipher"],
            hibp=HibpRangeEnricher(),
            run_logs=SqlAlchemyRunLogRepository(factory),
            hibp_quota=SqlAlchemySourceQuotaRepository(session, factory),
            acquire_run_lock=locked.acquire,
        )
        redis_client = ctx.get("redis_client")
        job_id = ctx.get("job_id")
        tracked_key: str | None = None
        lease_ttl = max(1, int(getattr(cfg, "worker_lease_ttl_seconds", 120)))
        lease_renew = float(getattr(cfg, "worker_lease_renew_seconds", 30.0))

        async def _register_job(run_id: UUID) -> None:
            nonlocal tracked_key
            if job_id and redis_client is not None and hasattr(redis_client, "set"):
                key = f"dwmon:run:job:{run_id}"
                try:
                    await redis_client.set(key, str(job_id), ex=lease_ttl)
                    tracked_key = key
                except Exception:
                    pass

        try:
            async with _lease_heartbeat(
                redis_client,
                str(job_id) if job_id else None,
                lambda: tracked_key,
                ttl_seconds=lease_ttl,
                renew_seconds=lease_renew,
            ):
                run = await runner.run_source(
                    source_id, trigger=trigger, retry_of=retry_of, report_progress=True, on_run_started=_register_job
                )
            return run.status
        except SourceAlreadyRunning:
            return "skipped"
        except (SourceUnavailable, UnsupportedSourceKind):
            if trigger != "scheduled":
                raise
            return "skipped"
        finally:
            if tracked_key and redis_client is not None and hasattr(redis_client, "delete"):
                try:
                    await redis_client.delete(tracked_key)
                except Exception:
                    pass


async def purge_expired_artifacts_job(ctx: dict[str, Any]) -> int:
    cfg = ctx["settings"]
    job_id = ctx.get("job_id")
    lease_ttl = max(1, int(getattr(cfg, "worker_lease_ttl_seconds", 120)))
    lease_renew = float(getattr(cfg, "worker_lease_renew_seconds", 30.0))
    async with _lease_heartbeat(
        ctx.get("redis_client"),
        str(job_id) if job_id else None,
        lambda: None,
        ttl_seconds=lease_ttl,
        renew_seconds=lease_renew,
    ):
        async with ctx["session_factory"]() as session:
            svc = ArtifactRetentionService(
                session, SqlAlchemyArtifactRepository(session), Path(cfg.artifact_dir), cipher=ctx["cipher"]
            )
            purged = await svc.purge_expired()
            await session.commit()
            return purged


def _redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(get_settings().redis_url)


class WorkerSettings:
    queue_name = get_settings().worker_queue_name
    functions = [run_source_job, purge_expired_artifacts_job]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _redis_settings()
    max_jobs = get_settings().worker_max_jobs
    job_timeout = 86_400 * 30  # 30-day ceiling (ARQ 0.28 rejects None across >1 funcs); heartbeat keeps lease at 120s
    allow_abort_jobs = True
