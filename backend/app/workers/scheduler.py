import asyncio
import logging
from datetime import UTC, datetime, timedelta

from arq import create_pool
from arq.connections import RedisSettings
from croniter import croniter
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import SourceKind
from app.domain.fetch_retry import FetchRetry
from app.repositories.sqlalchemy import (
    SqlAlchemyArtifactRepository,
    SqlAlchemyRunRepository,
    SqlAlchemySourceRepository,
)

logger = logging.getLogger("dwmon.scheduler")
_RUN_LOG_RETENTION = timedelta(days=30)
_RUN_LOG_PURGE_BATCH_SIZE = 5_000


def is_source_due(
    cron_expr: str,
    checkpoint: dict,
    now: datetime,
    catch_up: bool = True,
) -> bool:
    """Determine if a source should run now based on cron_expr and last_run."""
    last_raw = checkpoint.get("last_run")
    if not last_raw:
        return True
    try:
        last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return True
    next_run = croniter(cron_expr, last_dt).get_next(datetime)
    if next_run.tzinfo is None:
        next_run = next_run.replace(tzinfo=UTC)
    if not catch_up:
        prev_run = croniter(cron_expr, now).get_prev(datetime)
        if prev_run.tzinfo is None:
            prev_run = prev_run.replace(tzinfo=UTC)
        return last_dt < prev_run and (now - prev_run).total_seconds() <= 120
    return next_run <= now


def scheduled_slot_id(
    source_id: object,
    cron_expr: str,
    checkpoint: dict,
    now: datetime,
    catch_up: bool = True,
    queue_name: str | None = None,
) -> str:
    """Deterministic job_id for the current cron fire window to dedupe 60s ticks without freezing across slots."""
    del checkpoint, catch_up
    slot_dt = croniter(cron_expr, now + timedelta(microseconds=1)).get_prev(datetime)
    if slot_dt.tzinfo is None:
        slot_dt = slot_dt.replace(tzinfo=UTC)
    suffix = f":{queue_name}" if queue_name else ""
    return f"sched:{source_id}:{int(slot_dt.timestamp())}{suffix}"


async def tick_once(
    session_factory: async_sessionmaker[AsyncSession],
    redis_pool,
    *,
    now: datetime | None = None,
) -> int:
    now = now or datetime.now(UTC)
    queue_name = get_settings().worker_queue_name
    enqueued = 0
    async with session_factory() as session:
        sources = await SqlAlchemySourceRepository(session).list_enabled()
        for src in sources:
            if src.kind not in SourceKind or src.kind == SourceKind.MANUAL_UPLOAD.value:
                continue
            try:
                retry = FetchRetry.read(src.quota_state)
                if retry is not None and retry.is_blocked(now):
                    continue
                if not is_source_due(src.cron_expr, src.checkpoint, now, catch_up=src.catch_up):
                    continue
                job_args: tuple[str, ...] = (str(src.id), "scheduled")
                if retry is None:
                    job_id = scheduled_slot_id(
                        src.id, src.cron_expr, src.checkpoint, now, catch_up=src.catch_up, queue_name=queue_name
                    )
                else:
                    job_id = f"sched:{src.id}:retry:{retry.failed_run_id}:{queue_name}"
                    job_args = (*job_args, str(retry.failed_run_id))
                job = await redis_pool.enqueue_job(
                    "run_source_job",
                    *job_args,
                    _queue_name=queue_name,
                    _job_id=job_id,
                )
                if job is not None:
                    enqueued += 1
                    logger.info("Enqueued source=%s queue=%s job_id=%s", src.name, queue_name, job_id)
                else:
                    logger.debug("Skipped already-queued source=%s queue=%s job_id=%s", src.name, queue_name, job_id)
            except Exception as exc:
                logger.exception("Scheduler evaluation error for source=%s: %s", src.name, exc)

        purge_at = now.astimezone(UTC).replace(hour=4, minute=0, second=0, microsecond=0)
        if now < purge_at:
            purge_at -= timedelta(days=1)
        try:
            if await SqlAlchemyArtifactRepository(session).has_expired(purge_at):
                purge_job_id = f"purge:{purge_at:%Y-%m-%d}:{queue_name}"
                purge_job = await redis_pool.enqueue_job(
                    "purge_expired_artifacts_job",
                    _queue_name=queue_name,
                    _job_id=purge_job_id,
                )
                if purge_job is not None:
                    enqueued += 1
                    logger.info("Enqueued artifact purge queue=%s job_id=%s", queue_name, purge_job_id)
        except Exception as exc:
            logger.exception("Scheduler artifact purge enqueue error: %s", exc)

    try:
        async with session_factory.begin() as session:
            purged = await SqlAlchemyRunRepository(session).purge_log_events_before(
                now - _RUN_LOG_RETENTION, limit=_RUN_LOG_PURGE_BATCH_SIZE,
            )
        if purged:
            logger.info("Purged %s expired run log events", purged)
    except Exception:
        logger.exception("Could not purge expired run log events")
    return enqueued


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    cfg = get_settings()
    engine, factory = create_engine_and_sessionmaker(cfg.database_url)
    redis_pool = await create_pool(RedisSettings.from_dsn(cfg.redis_url))
    try:
        while True:
            try:
                await tick_once(factory, redis_pool)
            except Exception as exc:
                logger.exception("Scheduler tick error: %s", exc)
            await asyncio.sleep(60)
    finally:
        await redis_pool.aclose()
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
