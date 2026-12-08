import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import get_active_jwt_user
from app.domain.enums import Role, RunStatus, StageStatus
from app.repositories.sqlalchemy import SqlAlchemyRunLogRepository, SqlAlchemyRunRepository
from app.security.auth import TokenClaims

_ACTIVE = {RunStatus.RUNNING.value, RunStatus.QUEUED.value}
_POLL_SECONDS = 1
_HEARTBEAT_SECONDS = 10
_BATCH_SIZE = 200


def _event(timestamp: datetime, stage: str, level: str, message: str) -> str:
    data = {
        "timestamp": (timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp.astimezone(UTC)).isoformat(),
        "stage": stage,
        "level": level,
        "message": message,
    }
    return f"data: {json.dumps(data)}\n\n"


def _stage_level(status: str, metrics: dict | None) -> str:
    ingest_errors = int((metrics or {}).get("ingest_errors", 0) or 0)
    if status == StageStatus.FAILED.value or ingest_errors > 0:
        return "ERROR"
    if status in {StageStatus.SKIPPED.value, StageStatus.CANCELLED.value}:
        return "WARN"
    return "INFO"


async def run_log_events(
    factory: async_sessionmaker[AsyncSession], run_id: UUID, *, jwt_claims: TokenClaims | None = None,
) -> AsyncIterator[str]:
    log_repo = SqlAlchemyRunLogRepository(factory)
    cursor = 0
    started = False
    emitted_stages: set[UUID] = set()
    clock = asyncio.get_running_loop()
    heartbeat_at = clock.time()
    while True:
        # Read status before progress so a terminal snapshot includes the last committed collector event.
        async with factory() as session:
            if jwt_claims is not None:
                user = await get_active_jwt_user(session, UUID(jwt_claims.sub), jwt_claims)
                if user is None or user.role not in {Role.ADMIN.value, Role.ANALYST.value}:
                    return
            runs = SqlAlchemyRunRepository(session)
            run = await runs.get_run(run_id)
            if run is None:
                return
            finished = run.status not in _ACTIVE
            stages = await runs.list_stages(run_id)

        events = await log_repo.list_after(run_id, cursor, _BATCH_SIZE)
        if not started and (run.status == RunStatus.RUNNING.value or events):
            started = True
            yield _event(run.started_at, "fetch", "INFO", "Collector started")
        for entry in events:
            cursor = entry.id
            yield _event(entry.timestamp, "fetch", entry.level, entry.message)
        if len(events) == _BATCH_SIZE:
            continue

        for stage in stages:
            if stage.id in emitted_stages:
                continue
            if not finished and stage.status == StageStatus.RUNNING.value:
                continue
            emitted_stages.add(stage.id)
            level = _stage_level(stage.status, stage.metrics)
            excerpt = (stage.log_excerpt or "").strip()
            summary = f"status={stage.status}"
            message = f"{summary}\n{excerpt}" if excerpt else summary
            yield _event(stage.finished_at or stage.started_at or run.started_at, stage.stage, level, message)

        if finished:
            if not stages:
                level = "WARN" if run.status == RunStatus.CANCELLED.value else (
                    "ERROR" if run.status == RunStatus.FAILED.value else "INFO"
                )
                yield _event(run.finished_at or run.started_at, "run", level, f"status={run.status}")
            yield "event: done\n\n"
            return

        if clock.time() >= heartbeat_at:
            yield ": heartbeat\n\n"
            heartbeat_at = clock.time() + _HEARTBEAT_SECONDS
        await asyncio.sleep(_POLL_SECONDS)
