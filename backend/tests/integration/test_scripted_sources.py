import asyncio
import hashlib

from sqlalchemy import select

from app.db.models import CollectorScript, Finding, Source, User
from app.domain.enums import Role
from app.script_runtime.runner import read_frame, write_frame


async def test_script_requires_independent_approval_and_rechecks_revocation(api_app, api_client, login_as, tmp_path):
    api_app.state.settings.scratch_dir = str(tmp_path)
    admin = await login_as("admin")
    async with api_app.state.session_factory() as session:
        reviewer = User(username="reviewer", role=Role.ADMIN.value, password_hash="unused")
        session.add(reviewer)
        await session.commit()
    token = api_app.state.jwt_provider.create_access_token(str(reviewer.id), reviewer.username, Role.ADMIN)
    review = {"Authorization": f"Bearer {token}"}
    code = "print('{}')\n"
    draft = await api_client.post("/api/v1/collector-scripts", headers=admin, json={
        "name": "fixture", "code": code,
        "policy": {"pages": {"listing.example.test": ["/public"]}, "downloads": {"files.example.test": ["/free"]}},
    })
    assert draft.status_code == 201
    version = draft.json()
    assert version["sha256"] == hashlib.sha256(code.encode()).hexdigest()
    path = f"/api/v1/collector-scripts/{version['id']}"
    source = {"name": "scripted-fixture", "kind": "scripted", "config": {"version_id": version["id"]}}
    assert (await api_client.post("/api/v1/sources", headers=admin, json=source)).status_code == 409
    assert (await api_client.post(path + "/approve", headers=admin, json={"sha256": version["sha256"]})).status_code == 409
    assert (await api_client.post(path + "/approve", headers=review, json={"sha256": "0" * 64})).status_code == 409
    assert (await api_client.post(path + "/approve", headers=review, json={"sha256": version["sha256"]})).status_code == 200
    created = await api_client.post("/api/v1/sources", headers=admin, json=source)
    assert created.status_code == 201
    assert (await api_client.post(path + "/revoke", headers=review)).status_code == 200

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    events = audit.json()["items"]
    # Review events identify the reviewer and exact version without retaining script text.
    for action in ("collector_script.approve", "collector_script.revoke"):
        (event,) = [row for row in events if row["action"] == action and row["target_id"] == version["id"]]
        assert event["actor"] == "reviewer"
        assert event["target_type"] == "collector_script"
        assert event["diff"] == {"sha256": version["sha256"]}

    (binding,) = [row for row in events if row["action"] == "collector_script.bind"]
    assert binding["actor"] == "admin"
    assert binding["target_type"] == "source"
    assert binding["target_id"] == created.json()["id"]
    assert binding["diff"] == {"version_id": version["id"], "sha256": version["sha256"]}

    executed = await api_client.post(f"/api/v1/sources/{created.json()['id']}/run", headers=admin)
    assert executed.json()["status"] == "failed"
    assert "approved" in executed.json()["error_summary"]


async def test_scripted_files_enter_normal_scope_and_checkpoint_only_on_success(api_app, api_client, login_as, tmp_path):
    settings = api_app.state.settings
    settings.scratch_dir = str(tmp_path)
    settings.script_runner_socket = str(tmp_path / "r.sock")
    api_app.state.redis_client = None
    valid_response = False

    async def fixture_runner(reader, writer):
        try:
            request = await read_frame(reader)
            assert request["sha256"] == hashlib.sha256(request["code"].encode()).hexdigest()
            sample = b"example.com:discard@other.test:\nonmonitored.test:scripted-fixture@monitored.example:\n"
            await write_frame(writer, {"status": "file", "id": "item1", "size": len(sample)})
            writer.write(sample)
            await writer.drain()
            await write_frame(writer, {"status": "done", "items": 1, "skipped": 0} if valid_response else {"status": "failed"})
        finally:
            writer.close()
            await writer.wait_closed()

    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        admin = await session.scalar(select(User).where(User.username == "admin"))
        code = "print('{}')"
        version = CollectorScript(
            name="fixture", code=code, sha256=hashlib.sha256(code.encode()).hexdigest(),
            policy={"pages": {"listing.example.test": ["/"]}, "downloads": {}},
            uploader_id=admin.id, status="approved",
        )
        session.add(version)
        await session.commit()
    created = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "scripted-transfer", "kind": "scripted", "config": {"version_id": str(version.id)},
    })
    assert created.status_code == 201
    source_id = created.json()["id"]
    server = await asyncio.start_unix_server(fixture_runner, settings.script_runner_socket)
    async with server:
        path = f"/api/v1/sources/{source_id}/run"
        failed = await api_client.post(path, headers=headers)
        assert failed.json()["status"] == "failed"
        async with api_app.state.session_factory() as session:
            source = await session.scalar(select(Source).where(Source.name == "scripted-transfer"))
            assert source.checkpoint == {}
        valid_response = True
        succeeded = await api_client.post(path, headers=headers)
        assert succeeded.json()["status"] == "succeeded"
        assert succeeded.json()["metrics"]["new_rows"] == 1
        async with api_app.state.session_factory() as session:
            source = await session.scalar(select(Source).where(Source.name == "scripted-transfer"))
            assert source.checkpoint["seen_ids"] == ["item1"]
            finding = await session.scalar(select(Finding).where(Finding.source_id == source.id))
            assert (finding.username, finding.source_label, finding.external_record_id) == (
                "scripted-fixture@monitored.example", "Scripted collector", "item1",
            )


async def test_scripted_collector_retries_busy_and_raises_busy_error_when_exhausted(
    api_app, api_client, login_as, tmp_path, monkeypatch
):
    from uuid import UUID

    import pytest

    from app.collectors.base import CollectionScope, CollectorBusyError
    from app.collectors.scripted import ScriptedCollector

    headers = await login_as("admin")
    settings = api_app.state.settings
    settings.script_runner_socket = str(tmp_path / "busy.sock")
    api_app.state.redis_client = None
    async with api_app.state.session_factory() as session:
        admin = await session.scalar(select(User).where(User.username == "admin"))
        code = "print('{}')"
        version = CollectorScript(
            name="busy-fixture", code=code, sha256=hashlib.sha256(code.encode()).hexdigest(),
            policy={"pages": {"listing.example.test": ["/"]}, "downloads": {}},
            uploader_id=admin.id, status="approved",
        )
        session.add(version)
        await session.commit()
    created = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "scripted-busy", "kind": "scripted", "config": {"version_id": str(version.id)},
    })
    assert created.status_code == 201
    source_id = created.json()["id"]

    calls = 0
    always_busy = False

    async def busy_runner(reader, writer):
        nonlocal calls
        await read_frame(reader)
        calls += 1
        if always_busy or calls == 1:
            await write_frame(writer, {"status": "busy"})
        else:
            await write_frame(writer, {"status": "done", "skipped": 0, "items": 0})
        writer.close()

    collector = api_app.state.collector_registry.get("scripted")
    assert isinstance(collector, ScriptedCollector)
    monkeypatch.setattr(collector, "busy_wait_seconds", 0.2)
    monkeypatch.setattr(collector, "busy_poll_seconds", 0.01)

    server = await asyncio.start_unix_server(busy_runner, settings.script_runner_socket)
    async with server:
        # 1. Transient busy once -> retries cleanly and succeeds.
        ok = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=headers)
        assert ok.status_code == 200
        assert ok.json()["status"] == "succeeded"
        assert calls >= 2

        # 2. Persistent busy -> raises CollectorBusyError with busy message, no fetch_retry pause count.
        always_busy = True
        with pytest.raises(CollectorBusyError):
            await collector.collect(
                {"version_id": str(version.id)}, {}, dry_run=True,
                scope=CollectionScope(company_domains=("monitored.example",), exclusion_patterns=()),
            )
        busy_run = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=headers)
        assert busy_run.json()["status"] == "failed"
        assert "busy" in (busy_run.json()["error_summary"] or "").lower()
        async with api_app.state.session_factory() as session:
            src = await session.get(Source, UUID(source_id))
            assert "fetch_retry" not in (src.quota_state or {})
