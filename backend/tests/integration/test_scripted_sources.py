import asyncio
import hashlib

import pytest
from sqlalchemy import select

from app.db.models import CollectorScript, PipelineRun, Source, User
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


async def test_secretline_switch_preserves_source_and_rollback_restores_config(api_app, api_client, login_as):
    headers = await login_as("admin")
    checkpoint = {"seen_ids": ["previous-item"], "last_run": "2026-11-30 05:00:00"}
    original = {"base_url": "https://collection.example.test"}
    async with api_app.state.session_factory() as session:
        admin = await session.scalar(select(User).where(User.username == "admin"))
        source = Source(name="synthetic-legacy", kind="secretline", enabled=True, checkpoint=checkpoint, config=original)
        code = "print('{}')"
        version = CollectorScript(
            name="fixture", code=code, sha256=hashlib.sha256(code.encode()).hexdigest(),
            policy={"pages": {"listing.example.test": ["/"]}, "downloads": {}}, uploader_id=admin.id, status="approved",
        )
        session.add_all([source, version])
        await session.commit()

    base = f"/api/v1/collector-scripts/sources/{source.id}"
    body = {"version_id": str(version.id)}
    assert (await api_client.post(base + "/switch", headers=headers, json=body)).status_code == 409
    await api_client.patch(f"/api/v1/sources/{source.id}", headers=headers, json={"enabled": False})
    assert (await api_client.post(base + "/switch", headers=headers, json=body)).json() == {"kind": "scripted"}
    async with api_app.state.session_factory() as session:
        switched = await session.get(Source, source.id)
        assert switched.checkpoint == checkpoint
        assert switched.cron_expr == source.cron_expr
        assert switched.config == body
    assert (await api_client.post(base + "/rollback", headers=headers)).json() == {"kind": "secretline"}
    async with api_app.state.session_factory() as session:
        restored = await session.get(Source, source.id)
        assert restored.config == original
        assert restored.checkpoint == checkpoint
        assert restored.script_rollback is None

    audit = (await api_client.get("/api/v1/audit", headers=headers)).json()["items"]
    source_events = {
        e["action"]: e for e in audit if e["target_type"] == "source" and e["target_id"] == str(source.id)
    }
    assert source_events["collector_script.bind"]["diff"] == {
        "version_id": str(version.id),
        "sha256": version.sha256,
    }
    assert source_events["collector_script.rollback"]["diff"] == {"version_id": str(version.id)}


@pytest.mark.parametrize(("action", "kind"), [("switch", "secretline"), ("rollback", "scripted")])
async def test_active_run_blocks_collector_type_change(api_app, api_client, login_as, action, kind):
    headers = await login_as("admin")
    original_config = {"base_url": "https://collection.example.test"}
    checkpoint = {"seen_ids": ["previous-item"]}
    async with api_app.state.session_factory() as session:
        admin = await session.scalar(select(User).where(User.username == "admin"))
        code = "print('{}')"
        version = CollectorScript(
            name="fixture", code=code, sha256=hashlib.sha256(code.encode()).hexdigest(),
            policy={"pages": {"listing.example.test": ["/"]}, "downloads": {}},
            uploader_id=admin.id, status="approved",
        )
        session.add(version)
        await session.flush()
        binding = {"version_id": str(version.id)}
        config = original_config if action == "switch" else binding
        rollback = {"config": original_config, "checkpoint": checkpoint} if action == "rollback" else None
        source = Source(
            name="paused-fixture", kind=kind, enabled=False, config=config,
            checkpoint=checkpoint, script_rollback=rollback,
        )
        session.add(source)
        await session.flush()
        # Pausing a source leaves an existing run active until it finishes.
        session.add(PipelineRun(source_id=source.id, status="running", trigger="manual"))
        await session.commit()

    path = f"/api/v1/collector-scripts/sources/{source.id}/{action}"
    response = await api_client.post(path, headers=headers, json=binding if action == "switch" else None)
    assert response.status_code == 409
    async with api_app.state.session_factory() as session:
        stored = await session.get(Source, source.id)
        assert (stored.kind, stored.config, stored.checkpoint, stored.script_rollback) == (
            kind, config, checkpoint, rollback,
        )
