import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from arq.connections import RedisSettings
from arq.constants import in_progress_key_prefix
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.base import CollectorRegistry
from app.collectors.custom.secretline import SecretlineCollector
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.rest_api import RestApiCollector
from app.collectors.scripted import ScriptedCollector
from app.collectors.telegram_channel import TelegramChannelCollector
from app.collectors.web_bs4 import WebBs4Collector
from app.config import Settings, get_settings
from app.db.models import Source
from app.db.session import create_engine_and_sessionmaker
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher, WebhookPublisher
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
    reg.register(SecretlineCollector())
    reg.register(TelegramChannelCollector())
    return reg


async def startup(ctx: dict[str, Any]) -> None:
    cfg = get_settings()
    engine, factory = create_engine_and_sessionmaker(cfg.database_url)
    ctx["settings"] = cfg
    ctx["engine"] = engine
    ctx["session_factory"] = factory
    ctx["redis_client"] = aioredis.from_url(cfg.redis_url, decode_responses=True)
    ctx["cipher"] = FernetPasswordCipher(cfg.resolved_encryption_key())
    ctx["registry"] = build_default_registry(cfg, factory)


async def shutdown(ctx: dict[str, Any]) -> None:
    await ctx["redis_client"].aclose()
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


async def run_source_job(ctx: dict[str, Any], source_id_str: str, trigger: str = "scheduled") -> str:
    cfg = ctx["settings"]
    factory = ctx["session_factory"]
    source_id = UUID(source_id_str)
    async with factory() as session:
        if trigger == "scheduled":
            source = await session.get(Source, source_id)
            if source is None or not source.enabled:
                return "skipped"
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
                    source_id, trigger=trigger, report_progress=True, on_run_started=_register_job
                )
            return run.status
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
