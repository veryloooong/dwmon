import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.collectors.base import CollectorResult
from app.db.models import Notification, PipelineRun, ScopeRule, Source
from app.pipeline import runner as pipeline_runner
from app.workers.scheduler import tick_once
from app.workers.tasks import run_source_job


class _JobQueue:
    def __init__(self):
        self.jobs = {}

    async def enqueue_job(self, name, *args, _job_id, _queue_name):
        if _job_id in self.jobs:
            return None
        self.jobs[_job_id] = (name, args)
        return _job_id


@pytest.mark.parametrize("interrupt_first_fetch", [False, True])
async def test_fetch_failures_back_off_pause_and_resume(
    api_app, api_client, login_as, monkeypatch, interrupt_first_fetch
):
    now = datetime(2032, 1, 1, 8, 0, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(pipeline_runner, "datetime", Clock)

    class Collector:
        kind = "telegram_channel"
        unavailable = True
        interrupted = False

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            if self.unavailable and not config.get("healthy"):
                if interrupt_first_fetch and not self.interrupted:
                    self.interrupted = True
                    raise asyncio.CancelledError
                raise RuntimeError("Synthetic source outage")
            return CollectorResult(
                observations=[],
                updated_checkpoint={**checkpoint, "last_run": now.strftime("%Y-%m-%d %H:%M:%S")},
            )

    collector = Collector()
    api_app.state.collector_registry.register(collector)
    headers = await login_as("admin")
    factory = api_app.state.session_factory
    async with factory() as session:
        source = Source(
            name="retry-source",
            kind=collector.kind,
            cron_expr="* * * * *",
            checkpoint={"cursor": 30, "last_run": "2032-01-01 04:00:00"},
            quota_state={"limit": 12, "used": 3},
        )
        independent = Source(name="independent", kind=collector.kind, config={"healthy": True}, enabled=False)
        session.add_all([source, independent, ScopeRule(output_settings={"redis_streams_enabled": False})])
        await session.commit()

    ctx = {
        "settings": api_app.state.settings,
        "session_factory": factory,
        "registry": api_app.state.collector_registry,
        "cipher": api_app.state.cipher,
        "redis_client": object(),
    }
    queue = _JobQueue()
    assert await tick_once(factory, queue, now=now) == 1
    if interrupt_first_fetch:
        with pytest.raises(asyncio.CancelledError):
            await run_source_job(ctx, str(source.id))
    else:
        assert await run_source_job(ctx, str(source.id)) == "failed"

    for minutes in (5, 10, 20, 40):
        retry_at = now + timedelta(minutes=minutes)
        now = retry_at - timedelta(seconds=1)
        assert await tick_once(factory, queue, now=now) == 0
        assert await run_source_job(ctx, str(source.id)) == "skipped"
        now = retry_at
        assert await tick_once(factory, queue, now=now) == 1
        assert await tick_once(factory, queue, now=now) == 0
        _, last_retry = list(queue.jobs.values())[-1]
        assert await run_source_job(ctx, *last_retry) == "failed"

    now += timedelta(days=1)
    assert await tick_once(factory, queue, now=now) == 0
    assert await run_source_job(ctx, str(source.id)) == "skipped"
    assert len(queue.jobs) == 5

    async with factory() as session:
        stored = await session.get(Source, source.id)
        assert stored.enabled is True
        assert stored.checkpoint == {"cursor": 30, "last_run": "2032-01-01 04:00:00"}
        assert (stored.quota_state["limit"], stored.quota_state["used"]) == (12, 3)
        runs = (await session.scalars(select(PipelineRun).where(PipelineRun.source_id == source.id))).all()
        assert len(runs) == 5
        assert all(run.status == "failed" for run in runs)
        alerts = (await session.scalars(select(Notification).order_by(Notification.created_at))).all()
        assert [alert.title for alert in alerts] == [
            "Source retry-source fetch failed",
            "Scheduled retries paused for retry-source",
        ]
        independent = await session.get(Source, independent.id)
        independent.enabled = True
        await session.commit()

    assert await tick_once(factory, queue, now=now) == 1
    assert list(queue.jobs.values())[-1][1] == (str(independent.id), "scheduled")
    assert await run_source_job(ctx, str(independent.id)) == "succeeded"

    source_path = f"/api/v1/sources/{source.id}"
    failed_manual = await api_client.post(f"{source_path}/run", headers=headers)
    assert failed_manual.json()["status"] == "failed"

    collector.unavailable = False
    dry_run = await api_client.post(f"{source_path}/test", headers=headers)
    assert dry_run.json()["status"] == "succeeded"
    assert await run_source_job(ctx, str(source.id)) == "skipped"

    recovered = await api_client.post(f"{source_path}/run", headers=headers)
    assert recovered.json()["status"] == "succeeded"
    now += timedelta(minutes=1, seconds=1)
    assert await run_source_job(ctx, *last_retry) == "skipped"
    assert await run_source_job(ctx, str(source.id)) == "succeeded"
    async with factory() as session:
        stored = await session.get(Source, source.id)
        assert stored.checkpoint["cursor"] == 30
        assert stored.quota_state == {"limit": 12, "used": 3}
        assert len((await session.scalars(select(Notification))).all()) == 2


async def test_busy_contention_does_not_pause_scheduled_retries(api_app, monkeypatch):
    from app.collectors.telegram_channel import TelegramSessionBusy
    from app.domain.fetch_retry import FETCH_RETRY_KEY

    now = datetime(2032, 2, 1, 5, 0, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(pipeline_runner, "datetime", Clock)

    class _BusyCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            raise TelegramSessionBusy("Telegram session is busy. Try again shortly.")

    api_app.state.collector_registry.register(_BusyCollector())
    factory = api_app.state.session_factory
    async with factory() as session:
        source = Source(
            name="busy-tg-source",
            kind="telegram_channel",
            cron_expr="0 * * * *",
            checkpoint={"last_run": "2032-02-01 04:00:00"},
            quota_state={},
        )
        session.add_all([source, ScopeRule(output_settings={"redis_streams_enabled": False})])
        await session.commit()
        source_id = source.id

    ctx = {
        "settings": api_app.state.settings,
        "session_factory": factory,
        "registry": api_app.state.collector_registry,
        "cipher": api_app.state.cipher,
        "redis_client": object(),
    }
    queue = _JobQueue()

    for step in range(6):
        tick_time = now + timedelta(hours=step)
        assert await tick_once(factory, queue, now=tick_time) == 1
        _, job_args = list(queue.jobs.values())[-1]
        assert await run_source_job(ctx, *job_args) == "failed"

    async with factory() as session:
        stored = await session.get(Source, source_id)
        assert stored is not None
        assert FETCH_RETRY_KEY not in (stored.quota_state or {})
        runs = (await session.scalars(select(PipelineRun).where(PipelineRun.source_id == source_id))).all()
        assert len(runs) == 6
        assert all("busy" in (r.error_summary or "").lower() for r in runs)
        assert (await session.scalars(select(Notification))).all() == []
