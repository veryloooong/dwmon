import asyncio
import logging
from datetime import UTC, datetime

from arq import create_pool
from arq.connections import RedisSettings
from croniter import croniter
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.db.session import create_engine_and_sessionmaker
from app.repositories.sqlalchemy import SqlAlchemySourceRepository

logger = logging.getLogger("dwmon.scheduler")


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


async def tick_once(session_factory: async_sessionmaker[AsyncSession], redis_pool) -> int:
    now = datetime.now(UTC)
    enqueued = 0
    async with session_factory() as session:
        sources = await SqlAlchemySourceRepository(session).list_enabled()
        for src in sources:
            if not is_source_due(src.cron_expr, src.checkpoint, now, catch_up=src.catch_up):
                continue
            queue_name = "dwmon:heavy" if src.queue == "heavy" else "dwmon:fast"
            await redis_pool.enqueue_job("run_source_job", str(src.id), "scheduled", _queue_name=queue_name)
            enqueued += 1
            logger.info("Enqueued source=%s queue=%s", src.name, queue_name)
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
