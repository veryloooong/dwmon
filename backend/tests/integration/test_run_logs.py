import asyncio
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
import pytest

from app.api import run_logs
from app.db.models import ApiKey, PipelineRun, RunLogEvent, RunStage, ScopeRule, Source, User
from app.domain.run_logs import ProgressCode
from app.workers.tasks import run_source_job


@pytest.fixture
async def log_run(api_app):
    async with api_app.state.session_factory.begin() as session:
        source = Source(name="synthetic-stream-limit", kind="web_bs4")
        session.add(source)
        await session.flush()
        run = PipelineRun(source_id=source.id, trigger="manual", status="running")
        session.add(run)
        await session.flush()
        return run


def _stream_scope(path, headers):
    return {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
        "method": "GET", "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers.items()],
        "client": ("127.0.0.1", 12345), "server": ("test", 80), "root_path": "",
    }


@pytest.mark.parametrize("change", ["revoked", "expired", "disabled", "role", "scopes"])
async def test_api_key_log_stream_closes_when_access_ends(api_app, api_client, login_as, log_run, change):
    admin = await login_as("admin")
    created = await api_client.post("/api/v1/auth/api-keys", headers=admin, json={"name": "fixture-run-log-key"})
    assert created.status_code == 201
    key_id = UUID(created.json()["id"])
    headers = {"Authorization": f"Bearer {created.json()['api_key']}"}
    path = f"/api/v1/runs/{log_run.id}/logs"
    responses = asyncio.Queue()
    disconnected = asyncio.Event()

    async def receive():
        await disconnected.wait()
        return {"type": "http.disconnect"}

    stream = asyncio.create_task(api_app(_stream_scope(path, headers), receive, responses.put))
    try:
        assert (await asyncio.wait_for(responses.get(), 3))["status"] == 200
        assert b"Collector started" in (await asyncio.wait_for(responses.get(), 3))["body"]
        assert (await asyncio.wait_for(responses.get(), 3))["body"] == b": heartbeat\n\n"

        if change == "revoked":
            revoked = await api_client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=admin)
            assert revoked.status_code == 204
        async with api_app.state.session_factory.begin() as session:
            if change == "expired":
                key = await session.get(ApiKey, key_id)
                key.expires_at = datetime.now(UTC) - timedelta(seconds=1)
            elif change == "scopes":
                key = await session.get(ApiKey, key_id)
                key.scopes = ["findings:write"]
            elif change in {"disabled", "role"}:
                key = await session.get(ApiKey, key_id)
                owner = await session.get(User, key.user_id)
                if change == "disabled":
                    owner.active = False
                else:
                    owner.role = "read_only"
            run = await session.get(PipelineRun, log_run.id)
            run.status = "succeeded"
            session.add(RunLogEvent(run_id=run.id, level="INFO", message="Synthetic final progress"))

        assert await asyncio.wait_for(responses.get(), 3) == {
            "type": "http.response.body", "body": b"", "more_body": False,
        }
    finally:
        disconnected.set()
        await asyncio.wait_for(stream, 3)


@pytest.mark.parametrize("same_user", [True, False])
async def test_run_log_stream_capacity_recovers_after_disconnect(api_app, api_client, login_as, log_run, monkeypatch, same_user):
    monkeypatch.setattr(run_logs, "_MAX_STREAMS_PER_USER", 1, raising=False)
    monkeypatch.setattr(run_logs, "_MAX_STREAMS", 2 if same_user else 1, raising=False)
    admin = await login_as("admin")
    other = admin if same_user else await login_as("analyst")
    path = f"/api/v1/runs/{log_run.id}/logs"
    opened = asyncio.Event()
    disconnected = asyncio.Event()

    async def receive():
        await disconnected.wait()
        return {"type": "http.disconnect"}

    async def send(frame):
        if frame["type"] == "http.response.start":
            assert frame["status"] == 200
            opened.set()
            await asyncio.Event().wait()

    first = asyncio.create_task(api_app(_stream_scope(path, admin), receive, send))
    try:
        await asyncio.wait_for(opened.wait(), 3)
        # A completed run gives the second request an immediate EOF even without the cap.
        async with api_app.state.session_factory.begin() as session:
            completed = await session.get(PipelineRun, log_run.id)
            completed.status = "succeeded"
        response = await api_client.get(path, headers=other)
        assert response.status_code == 429
    finally:
        disconnected.set()
        await asyncio.wait_for(first, 3)
    replay = await api_client.get(path, headers=other)
    assert replay.status_code == 200
    assert "event: done" in replay.text


async def test_run_log_stream_expiry_releases_slot_without_marking_run_done(api_app, login_as, log_run, monkeypatch):
    monkeypatch.setattr(run_logs, "_STREAM_LIFETIME_SECONDS", 0.25, raising=False)
    monkeypatch.setattr(run_logs, "_MAX_STREAMS_PER_USER", 1, raising=False)
    headers = await login_as("admin")
    path = f"/api/v1/runs/{log_run.id}/logs"

    async def open_and_expire():
        disconnected = asyncio.Event()
        frames = []

        async def receive():
            await disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(frame):
            frames.append(frame)
            if frame.get("more_body"):
                await disconnected.wait()

        task = asyncio.create_task(api_app(_stream_scope(path, headers), receive, send))
        try:
            completed, _ = await asyncio.wait({task}, timeout=1.5)
            assert task in completed, "Stream stayed open beyond its configured lifetime"
        finally:
            disconnected.set()
            await asyncio.wait_for(task, 3)
        assert frames[0]["status"] == 200
        assert frames[-1] == {"type": "http.response.body", "body": b"", "more_body": False}
        body = b"".join(frame.get("body", b"") for frame in frames)
        assert b"Collector started" in body
        assert b"event: done" not in body

    await open_and_expire()
    await open_and_expire()


async def test_run_log_poll_reads_status_stages_and_events_in_one_session(api_app, log_run):
    opened_sessions = []

    def open_session():
        session = api_app.state.session_factory()
        opened_sessions.append(session)
        return session

    stream = run_logs.run_log_events(open_session, log_run.id)
    try:
        assert "Collector started" in await anext(stream)
        assert len(opened_sessions) == 1
        assert not opened_sessions[0].in_transaction()
    finally:
        await stream.aclose()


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
                for line in body.splitlines():
                    if line.startswith("data: "):
                        return json.loads(line.removeprefix("data: "))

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


async def test_legacy_log_keeps_multiline_summary_and_diagnostics(api_app, api_client, login_as):
    headers = await login_as("analyst")
    async with api_app.state.session_factory() as session:
        source = Source(name="synthetic-web-log-source", kind="web_bs4")
        session.add(source)
        await session.flush()
        run = PipelineRun(
            source_id=source.id,
            trigger="manual",
            status="succeeded",
            error_summary="Custom diagnostic note",
        )
        session.add(run)
        await session.flush()
        session.add(RunStage(
            run_id=run.id, stage="fetch", status="succeeded",
            log_excerpt="page=1 cards=5\npage=2 cards=0\nDetail line preserved",
        ))
        await session.commit()

    response = await api_client.get(f"/api/v1/runs/{run.id}/logs", headers=headers)
    assert response.status_code == 200
    [event] = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]
    assert "page=1 cards=5\npage=2 cards=0\nDetail line preserved" in event["message"]
    assert event["timestamp"]
    stages = await api_client.get(f"/api/v1/runs/{run.id}/stages", headers=headers)
    assert stages.json()[0]["log_excerpt"] == "page=1 cards=5\npage=2 cards=0\nDetail line preserved"
    detail = await api_client.get(f"/api/v1/runs/{run.id}", headers=headers)
    assert detail.json()["error_summary"] == "Custom diagnostic note"


async def test_active_run_streams_completed_stages_and_classifies_ingest_errors(api_app):
    from app.api.run_logs import run_log_events

    async with api_app.state.session_factory() as session:
        source = Source(name="synthetic-stage-stream-src", kind="web_bs4")
        session.add(source)
        await session.flush()
        run = PipelineRun(source_id=source.id, trigger="scheduled", status="running")
        session.add(run)
        await session.flush()
        session.add_all([
            RunStage(run_id=run.id, stage="fetch", status="succeeded", log_excerpt="artifacts=0 raw_observations=3"),
            RunStage(run_id=run.id, stage="process", status="succeeded", log_excerpt="accepted=3 rejected=0"),
            RunStage(
                run_id=run.id,
                stage="ingest",
                status="succeeded",
                metrics={"new_rows": 1, "dupes": 0, "p1_candidates": 0, "ingest_errors": 2},
                log_excerpt="new_rows=1 dupes=0 p1_candidates=0 errors=2",
            ),
            RunStage(run_id=run.id, stage="output", status="running", log_excerpt=""),
        ])
        await session.commit()
        run_id = run.id

    stream = run_log_events(api_app.state.session_factory, run_id)
    received = []
    try:
        for _ in range(4):
            chunk = await asyncio.wait_for(anext(stream), 3)
            if chunk.startswith("data: "):
                received.append(json.loads(chunk[6:]))
    finally:
        await stream.aclose()

    stages = {ev["stage"]: ev for ev in received if ev["message"].startswith("status=")}
    assert set(stages.keys()) == {"fetch", "process", "ingest"}
    assert stages["fetch"]["level"] == "INFO"
    assert stages["process"]["level"] == "INFO"
    assert stages["ingest"]["level"] == "ERROR"
    assert "errors=2" in stages["ingest"]["message"]


async def test_telegram_dry_run_preserves_candidate_preview_in_fetch_excerpt():
    from app.domain.run_logs import ProgressCode

    line = ProgressCode.PREVIEW_FILE.format(item=42, size=2048)[1]
    assert line == "Found candidate message 42 (2048 bytes)"


async def test_run_log_stream_emits_ids_and_resumes_from_after_id(api_app, api_client, login_as):
    from app.db.models import RunLogEvent

    headers = await login_as("analyst")
    async with api_app.state.session_factory() as session:
        source = Source(name="resume-log-src", kind="telegram_channel")
        session.add(source)
        await session.flush()
        run = PipelineRun(source_id=source.id, trigger="scheduled", status="succeeded")
        session.add(run)
        await session.flush()
        ev1 = RunLogEvent(run_id=run.id, level="INFO", message="Line 1")
        ev2 = RunLogEvent(run_id=run.id, level="INFO", message="Line 2")
        ev3 = RunLogEvent(run_id=run.id, level="WARN", message="Line 3")
        session.add_all([ev1, ev2, ev3])
        await session.flush()
        id1, id2 = ev1.id, ev2.id
        await session.commit()
        run_id = run.id

    full = await api_client.get(f"/api/v1/runs/{run_id}/logs", headers=headers)
    assert full.status_code == 200
    assert f"id: {id1}\n" in full.text
    assert f"id: {id2}\n" in full.text

    resumed = await api_client.get(f"/api/v1/runs/{run_id}/logs", params={"after_id": id2}, headers=headers)
    assert resumed.status_code == 200
    messages = [json.loads(line[6:])["message"] for line in resumed.text.splitlines() if line.startswith("data: ")]
    assert "Collector started" not in messages
    assert "Line 1" not in messages
    assert "Line 2" not in messages
    assert "Line 3" in messages

    header_resumed = await api_client.get(
        f"/api/v1/runs/{run_id}/logs", headers={**headers, "Last-Event-ID": str(id2)}
    )
    assert header_resumed.status_code == 200
    hdr_msgs = [
        json.loads(line[6:])["message"] for line in header_resumed.text.splitlines() if line.startswith("data: ")
    ]
    assert hdr_msgs == messages
