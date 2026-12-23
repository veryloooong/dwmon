"""In-process detached job manager for streaming AI assistant chat requests."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import suppress
from dataclasses import dataclass, field
from time import monotonic
from typing import Any
from uuid import UUID, uuid4

_JOB_TTL_SECONDS = 300.0


@dataclass
class AssistantJob:
    job_id: UUID
    user_id: UUID
    message: str
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    done: bool = False
    finished_at: float | None = None
    condition: asyncio.Condition = field(default_factory=asyncio.Condition)
    task: asyncio.Task[None] | None = None

    async def publish(self, event: str, data: dict[str, Any]) -> None:
        async with self.condition:
            self.events.append((event, data))
            self.condition.notify_all()

    async def finish(self, event: str, data: dict[str, Any]) -> None:
        async with self.condition:
            if not self.done:
                self.events.append((event, data))
                self.done = True
                self.finished_at = monotonic()
                self.condition.notify_all()


class AssistantJobManager:
    """Tracks at most one active detached assistant chat job per user."""

    def __init__(self, ttl_seconds: float = _JOB_TTL_SECONDS) -> None:
        self._ttl_seconds = ttl_seconds
        self._jobs: dict[UUID, AssistantJob] = {}
        self._by_user: dict[UUID, UUID] = {}

    def _evict_expired(self) -> None:
        cutoff = monotonic() - self._ttl_seconds
        expired = [
            jid
            for jid, job in self._jobs.items()
            if job.done and job.finished_at is not None and job.finished_at <= cutoff
        ]
        for jid in expired:
            job = self._jobs.pop(jid)
            if self._by_user.get(job.user_id) == jid:
                del self._by_user[job.user_id]

    def get_active(self, user_id: UUID) -> AssistantJob | None:
        self._evict_expired()
        jid = self._by_user.get(user_id)
        if jid is None:
            return None
        job = self._jobs.get(jid)
        if job is None or job.done:
            return None
        return job

    def get_for_user(self, job_id: UUID, user_id: UUID) -> AssistantJob | None:
        self._evict_expired()
        job = self._jobs.get(job_id)
        if job is None or job.user_id != user_id:
            return None
        return job

    def create(self, user_id: UUID, message: str) -> AssistantJob:
        self._evict_expired()
        if self.get_active(user_id) is not None:
            raise ValueError("An assistant request is already in progress")
        job = AssistantJob(job_id=uuid4(), user_id=user_id, message=message)
        self._jobs[job.job_id] = job
        self._by_user[user_id] = job.job_id
        return job

    def remove(self, job_id: UUID) -> None:
        job = self._jobs.pop(job_id, None)
        if job is not None and self._by_user.get(job.user_id) == job_id:
            del self._by_user[job.user_id]

    async def subscribe(self, job: AssistantJob) -> AsyncGenerator[str, None]:
        idx = 0
        while True:
            async with job.condition:
                while idx >= len(job.events) and not job.done:
                    await job.condition.wait()
                batch = job.events[idx:]
                is_done = job.done
                idx += len(batch)
            for event, data in batch:
                yield f"event: {event}\ndata: {json.dumps(data)}\n\n"
            if is_done and idx >= len(job.events):
                return

    async def cancel_job(self, job_id: UUID, user_id: UUID) -> bool:
        job = self.get_for_user(job_id, user_id)
        if job is None:
            return False
        if not job.done and job.task is not None and not job.task.done():
            job.task.cancel()
            with suppress(asyncio.CancelledError):
                await job.task
        return True

    async def cancel_user(self, user_id: UUID) -> None:
        job = self.get_active(user_id)
        if job is not None and job.task is not None and not job.task.done():
            job.task.cancel()
            with suppress(asyncio.CancelledError):
                await job.task

    async def cancel_all(self) -> None:
        tasks = [
            job.task
            for job in list(self._jobs.values())
            if not job.done and job.task is not None and not job.task.done()
        ]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
