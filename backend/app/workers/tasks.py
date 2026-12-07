from pathlib import Path
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from arq import cron
from arq.connections import RedisSettings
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
        )
        run = await runner.run_source(source_id, trigger=trigger, report_progress=True)
        return run.status


async def purge_expired_artifacts_job(ctx: dict[str, Any]) -> int:
    cfg = ctx["settings"]
    async with ctx["session_factory"]() as session:
        svc = ArtifactRetentionService(
            session, SqlAlchemyArtifactRepository(session), Path(cfg.artifact_dir), cipher=ctx["cipher"]
        )
        purged = await svc.purge_expired()
        await session.commit()
        return purged


def _redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(get_settings().redis_url)


class FastWorkerSettings:
    queue_name = "dwmon:fast"
    functions = [run_source_job, purge_expired_artifacts_job]
    cron_jobs = [cron(purge_expired_artifacts_job, hour=4, minute=0)]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _redis_settings()
    job_timeout = 3600


class HeavyWorkerSettings:
    queue_name = "dwmon:heavy"
    functions = [run_source_job]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = _redis_settings()
    job_timeout = 21_600
