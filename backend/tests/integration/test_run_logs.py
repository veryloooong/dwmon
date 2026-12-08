import asyncio
import json

import httpx
import pytest

from app.collectors.base import CollectorResult
from app.db.models import PipelineRun, RunStage, ScopeRule, Source
from app.domain.run_logs import ProgressCode
from app.workers.tasks import run_source_job


@pytest.mark.parametrize("trigger", ["manual", "scheduled"])
async def test_active_run_streams_progress_before_collection_finishes(api_app, api_client, login_as, trigger):
    entered, report, finish = asyncio.Event(), asyncio.Event(), asyncio.Event()
    marker = "SyntheticSensitiveLogValue"

    class PausedCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            entered.set()
            await report.wait()
            await scope.report(ProgressCode.SKIP_OVERSIZED, item=12, size=4096)
            await finish.wait()
            raise httpx.ReadTimeout(marker)

    api_app.state.collector_registry.register(PausedCollector())
    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        source = Source(name="synthetic-log-source", kind="telegram_channel")
        session.add_all([source, ScopeRule(output_settings={"redis_streams_enabled": False})])
        await session.commit()

    if trigger == "manual":
        run_task = asyncio.create_task(api_client.post(f"/api/v1/sources/{source.id}/run", headers=headers))
    else:
        ctx = {
            "settings": api_app.state.settings,
            "session_factory": api_app.state.session_factory,
            "registry": api_app.state.collector_registry,
            "cipher": api_app.state.cipher,
            "redis_client": object(),
        }
        run_task = asyncio.create_task(run_source_job(ctx, str(source.id), trigger=trigger))
    stream_task = None
    try:
        await asyncio.wait_for(entered.wait(), 5)
        runs = await api_client.get("/api/v1/runs", headers=headers)
        run_id = runs.json()["items"][0]["id"]
        path = f"/api/v1/runs/{run_id}/logs"
        responses = asyncio.Queue()

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        stream_task = asyncio.create_task(api_app({
            "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1",
            "method": "GET", "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
            "headers": [(name.lower().encode(), value.encode()) for name, value in headers.items()],
            "client": ("127.0.0.1", 12345), "server": ("test", 80), "root_path": "",
        }, receive, responses.put))
        assert (await asyncio.wait_for(responses.get(), 5))["status"] == 200

        async def next_log():
            while True:
                frame = await asyncio.wait_for(responses.get(), 5)
                assert frame.get("more_body"), "Log stream closed before emitting the expected event"
                body = frame["body"].decode()
                if body.startswith("data: "):
                    return json.loads(body.removeprefix("data: "))

        first = await next_log()
        assert first["stage"] == "fetch"
        assert first["level"] == "INFO"
        assert first["timestamp"]
        report.set()
        skipped = await next_log()
        assert skipped["level"] == "WARN"
        assert "12" in skipped["message"] and "4096" in skipped["message"]
        assert "size limit" in skipped["message"]
        assert not run_task.done()

        finish.set()
        await asyncio.wait_for(run_task, 5)
        run = await api_client.get(f"/api/v1/runs/{run_id}", headers=headers)
        assert run.json()["status"] == "failed"
        assert marker not in run.text
        failure = await next_log()
        assert failure["level"] == "ERROR"
        assert "timed out" in failure["message"]
        assert marker not in failure["message"]
        await asyncio.wait_for(stream_task, 5)

        replay = await api_client.get(path, headers=headers)
        assert skipped in [json.loads(line[6:]) for line in replay.text.splitlines() if line.startswith("data: ")]
    finally:
        finish.set()
        if not report.is_set():
            run_task.cancel()
        if stream_task is not None and not stream_task.done():
            stream_task.cancel()
        await asyncio.gather(*(task for task in (run_task, stream_task) if task is not None), return_exceptions=True)


async def test_legacy_log_keeps_multiline_summary_and_redacts_unknown_content(api_app, api_client, login_as):
    headers = await login_as("analyst")
    async with api_app.state.session_factory() as session:
        source = Source(name="synthetic-web-log-source", kind="web_bs4")
        session.add(source)
        await session.flush()
        run = PipelineRun(source_id=source.id, trigger="manual", status="succeeded")
        session.add(run)
        await session.flush()
        session.add(RunStage(
            run_id=run.id, stage="fetch", status="succeeded",
            log_excerpt="page=1 cards=5\npage=2 cards=0\nSyntheticSensitiveLogValue",
        ))
        await session.commit()

    response = await api_client.get(f"/api/v1/runs/{run.id}/logs", headers=headers)
    assert response.status_code == 200
    [event] = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]
    assert "page=1 cards=5\npage=2 cards=0" in event["message"]
    assert "SyntheticSensitiveLogValue" not in response.text
    assert event["timestamp"]
    stages = await api_client.get(f"/api/v1/runs/{run.id}/stages", headers=headers)
    assert stages.json()[0]["log_excerpt"] == "page=1 cards=5\npage=2 cards=0\n[redacted]"


async def test_untrusted_collector_excerpt_is_redacted_at_write(api_app, api_client, login_as):
    class NoisyCollector:
        kind = "web_bs4"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            return CollectorResult(logs=["page=1 cards=2\nSyntheticSensitiveLogValue", "page=2 cards=0"])

    api_app.state.collector_registry.register(NoisyCollector())
    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        source = Source(name="synthetic-noisy-source", kind="web_bs4")
        session.add_all([source, ScopeRule(output_settings={"redis_streams_enabled": False})])
        await session.commit()

    response = await api_client.post(f"/api/v1/sources/{source.id}/run", headers=headers)
    assert response.status_code == 200
    stages = await api_client.get(f"/api/v1/runs/{response.json()['id']}/stages", headers=headers)
    excerpt = stages.json()[0]["log_excerpt"]
    assert excerpt.splitlines() == ["page=1 cards=2", "[redacted]", "page=2 cards=0"]
