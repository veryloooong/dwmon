import pytest
from sqlalchemy import select

from app.db.models import AuditEvent, Source
from app.domain.enums import SourceKind
from app.workers.tasks import run_source_job


async def test_only_admin_can_provision_upload_source(api_app, api_client, login_as, tmp_path):
    api_app.state.settings.artifact_dir = str(tmp_path)
    api_app.state.settings.scratch_dir = str(tmp_path)
    admin = await login_as("admin")
    analyst = await login_as("analyst")
    issued = await api_client.post(
        "/api/v1/auth/api-keys", headers=admin, json={"name": "upload-only", "scopes": ["findings:write"]}
    )
    uploader = {"Authorization": f"Bearer {issued.json()['api_key']}"}
    endpoint = "/api/v1/uploads/oathnet-html"
    files = {"file": ("sample.html", b"<div data-stealer-results></div>", "text/html")}

    for headers in (analyst, uploader):
        denied = await api_client.post(endpoint, headers=headers, files=files)
        assert denied.status_code == 403

    factory = api_app.state.session_factory
    async with factory() as session:
        assert await session.scalar(select(Source).where(Source.name == "manual-upload")) is None

    for headers in (admin, analyst, uploader):
        response = await api_client.post(endpoint, headers=headers, files=files)
        assert response.status_code == 200
        assert response.json()["status"] == "succeeded"
        assert response.json()["metrics"]["new_rows"] == 0

    async with factory() as session:
        source = await session.scalar(select(Source).where(Source.name == "manual-upload"))
        (event,) = await session.scalars(
            select(AuditEvent).where(AuditEvent.action == "source.create", AuditEvent.target_id == source.id)
        )
        assert event.actor == "admin"
        assert event.diff["kind"] == "manual_upload"


@pytest.mark.parametrize(
    ("kind", "config", "expected"),
    [
        ("telegram_bot", {}, 422),
        ("secretline", {"base_url": "https://secretline.top"}, 201),
        ("secretline", {"base_url": "https://fixture.invalid"}, 422),
    ],
)
async def test_source_creation_matches_supported_collectors(api_app, api_client, login_as, kind, config, expected):
    headers = await login_as("admin")
    response = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "fixture", "kind": kind, "config": config,
    })
    assert response.status_code == expected
    assert set(api_app.state.collector_registry.list_kinds()) == set(SourceKind)


async def test_stored_unsupported_source_cannot_run(api_app, api_client, login_as):
    headers = await login_as("admin")
    factory = api_app.state.session_factory
    async with factory() as session:
        source = Source(name="legacy-bot", kind="telegram_bot", enabled=True)
        session.add(source)
        await session.commit()

    base = f"/api/v1/sources/{source.id}"
    for action in ("run", "test"):
        assert (await api_client.post(f"{base}/{action}", headers=headers)).status_code == 422
    ctx = {
        "settings": api_app.state.settings,
        "session_factory": factory,
        "registry": api_app.state.collector_registry,
        "cipher": api_app.state.cipher,
        "redis_client": object(),
    }
    assert await run_source_job(ctx, str(source.id)) == "skipped"
    runs = await api_client.get("/api/v1/runs", headers=headers, params={"source_id": str(source.id)})
    assert runs.json()["total"] == 0
