import asyncio
import json
from collections.abc import AsyncGenerator, Iterator
from contextlib import aclosing, contextmanager, suppress
from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import Message, Receive, Scope, Send

from app.api.deps import get_active_jwt_user
from app.domain.enums import Role, RunStatus, StageStatus
from app.repositories.sqlalchemy import (
    SqlAlchemyApiKeyRepository,
    SqlAlchemyRunRepository,
    SqlAlchemyUserRepository,
)
from app.security.auth import TokenClaims
from app.services.auth_service import resolve_active_api_key

RUN_LOG_ROLES = (Role.ADMIN, Role.ANALYST)
RUN_LOG_SCOPES = ("findings:read", "admin")
_ACTIVE = {RunStatus.RUNNING.value, RunStatus.QUEUED.value}
_POLL_SECONDS = 1
_HEARTBEAT_SECONDS = 10
_BATCH_SIZE = 200
_MAX_STREAMS_PER_USER = 2
_MAX_STREAMS = 8
_STREAM_LIFETIME_SECONDS = 15 * 60


class RunLogStreamLimiter:
    def __init__(self, max_per_user: int | None = None, max_total: int | None = None) -> None:
        self._max_per_user = max_per_user
        self._max_total = max_total
        self._total = 0
        self._by_user: dict[UUID, int] = {}

    def acquire(self, user_id: UUID) -> bool:
        max_per_user = _MAX_STREAMS_PER_USER if self._max_per_user is None else self._max_per_user
        max_total = _MAX_STREAMS if self._max_total is None else self._max_total
        count = self._by_user.get(user_id, 0)
        if count >= max_per_user or self._total >= max_total:
            return False
        self._by_user[user_id] = count + 1
        self._total += 1
        return True

    def release(self, user_id: UUID) -> None:
        count = self._by_user.get(user_id, 0)
        if count <= 0:
            return
        self._total = max(0, self._total - 1)
        remaining = count - 1
        if remaining:
            self._by_user[user_id] = remaining
        else:
            del self._by_user[user_id]

    @contextmanager
    def slot(self, user_id: UUID) -> Iterator[bool]:
        if not self.acquire(user_id):
            yield False
            return
        try:
            yield True
        finally:
            self.release(user_id)


class RunLogResponse(StreamingResponse):
    def __init__(self, events: AsyncGenerator[str, None], limiter: RunLogStreamLimiter, user_id: UUID) -> None:
        super().__init__(
            events,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        self._events = events
        self._limiter = limiter
        self._user_id = user_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        with self._limiter.slot(self._user_id) as acquired:
            if not acquired:
                await JSONResponse(
                    {"detail": "Too many concurrent log streams"},
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Cache-Control": "no-store"},
                )(scope, receive, send)
                return
            async with aclosing(self._events):
                await super().__call__(scope, receive, send)

    async def stream_response(self, send: Send) -> None:
        started = False

        async def send_frame(message: Message) -> None:
            nonlocal started
            await send(message)
            if message["type"] == "http.response.start":
                started = True

        deadline = asyncio.timeout(_STREAM_LIFETIME_SECONDS)
        try:
            async with deadline:
                await super().stream_response(send_frame)
        except TimeoutError:
            if not deadline.expired() or not started:
                raise
            # EOF without a done event lets the UI reconnect. Bound writes to stalled clients, too.
            with suppress(TimeoutError):
                async with asyncio.timeout(1):
                    await send({"type": "http.response.body", "body": b"", "more_body": False})


def _event(timestamp: datetime, stage: str, level: str, message: str, *, event_id: int | None = None) -> str:
    data = {
        "timestamp": (timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp.astimezone(UTC)).isoformat(),
        "stage": stage,
        "level": level,
        "message": message,
    }
    prefix = f"id: {event_id}\n" if event_id is not None else ""
    return f"{prefix}data: {json.dumps(data)}\n\n"


def _stage_level(status: str, metrics: dict | None) -> str:
    ingest_errors = int((metrics or {}).get("ingest_errors", 0) or 0)
    if status == StageStatus.FAILED.value or ingest_errors > 0:
        return "ERROR"
    if status in {StageStatus.SKIPPED.value, StageStatus.CANCELLED.value}:
        return "WARN"
    return "INFO"


async def run_log_events(
    factory: async_sessionmaker[AsyncSession],
    run_id: UUID,
    *,
    jwt_claims: TokenClaims | None = None,
    api_key_identity: tuple[UUID, UUID] | None = None,
    after_id: int = 0,
) -> AsyncGenerator[str, None]:
    cursor = max(0, after_id)
    started = cursor > 0
    emitted_stages: set[UUID] = set()
    clock = asyncio.get_running_loop()
    heartbeat_at = clock.time()
    while True:
        # Read status before progress so a terminal snapshot includes the last committed collector event.
        async with factory() as session:
            if jwt_claims is not None:
                user = await get_active_jwt_user(session, UUID(jwt_claims.sub), jwt_claims)
                if user is None or user.role not in RUN_LOG_ROLES:
                    return
            elif api_key_identity is not None:
                key_id, owner_id = api_key_identity
                key = await SqlAlchemyApiKeyRepository(session).get_by_id(key_id)
                resolved = await resolve_active_api_key(key, SqlAlchemyUserRepository(session))
                if resolved is None:
                    return
                owner, current_key = resolved
                if (
                    owner.id != owner_id
                    or owner.role not in RUN_LOG_ROLES
                    or set(current_key.scopes or ()).isdisjoint(RUN_LOG_SCOPES)
                ):
                    return
            runs = SqlAlchemyRunRepository(session)
            run = await runs.get_run(run_id)
            if run is None:
                return
            finished = run.status not in _ACTIVE
            stages = await runs.list_stages(run_id)
            events = await runs.list_log_events_after(run_id, cursor, _BATCH_SIZE)

        if not started and (run.status == RunStatus.RUNNING.value or events):
            started = True
            yield _event(run.started_at, "fetch", "INFO", "Collector started")
        for entry in events:
            cursor = entry.id
            yield _event(entry.timestamp, "fetch", entry.level, entry.message, event_id=entry.id)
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
