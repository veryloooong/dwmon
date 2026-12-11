import asyncio
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import select

from app.api.pipeline_routers import stream_run_logs
from app.db.models import PipelineRun, RunLogEvent, Source, User
from app.security import auth as jwt_auth


async def test_logout_revokes_only_the_current_browser_session(api_client, login_as, monkeypatch):
    issued_at = datetime.now(UTC)

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return issued_at

    monkeypatch.setattr(jwt_auth, "datetime", FixedClock)
    first = await login_as("analyst")
    second = await login_as("analyst")
    assert (await api_client.get("/api/v1/auth/me", headers=first)).status_code == 200

    assert (await api_client.post("/api/v1/auth/logout", headers=first)).status_code == 204

    assert (await api_client.get("/api/v1/auth/me", headers=first)).status_code == 401
    assert (await api_client.get("/api/v1/auth/me", headers=second)).status_code == 200


async def test_password_reset_revokes_existing_sessions_and_allows_new_login(api_client, login_as):
    admin = await login_as("admin")
    first = await login_as("analyst")
    second = await login_as("analyst")
    user = (await api_client.get("/api/v1/auth/me", headers=first)).json()
    password = "SyntheticReplacement1!"

    reset = await api_client.patch(f"/api/v1/users/{user['id']}", headers=admin, json={"password": password})
    assert reset.status_code == 200

    for session_headers in (first, second):
        assert (await api_client.get("/api/v1/auth/me", headers=session_headers)).status_code == 401
    assert (await api_client.get("/api/v1/auth/me", headers=admin)).status_code == 200
    login = await api_client.post("/api/v1/auth/login", json={"username": "analyst", "password": password})
    assert login.status_code == 200
    renewed = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert (await api_client.get("/api/v1/auth/me", headers=renewed)).status_code == 200


async def test_account_reactivation_does_not_restore_previous_sessions(api_client, login_as):
    admin = await login_as("admin")
    old_session = await login_as("analyst")
    user = (await api_client.get("/api/v1/auth/me", headers=old_session)).json()
    path = f"/api/v1/users/{user['id']}"
    for active in (False, True):
        assert (await api_client.patch(path, headers=admin, json={"active": active})).status_code == 200
        assert (await api_client.get("/api/v1/auth/me", headers=old_session)).status_code == 401
    assert (await api_client.get("/api/v1/auth/me", headers=await login_as("analyst"))).status_code == 200


async def test_account_role_round_trip_revokes_sessions_and_no_op_preserves_them(api_client, login_as):
    admin = await login_as("admin")
    old_session = await login_as("analyst")
    user = (await api_client.get("/api/v1/auth/me", headers=old_session)).json()
    path = f"/api/v1/users/{user['id']}"
    assert (await api_client.patch(path, headers=admin, json={"active": True, "role": "analyst"})).status_code == 200
    assert (await api_client.get("/api/v1/auth/me", headers=old_session)).status_code == 200
    for role in ("read_only", "analyst"):
        assert (await api_client.patch(path, headers=admin, json={"role": role})).status_code == 200
    assert (await api_client.get("/api/v1/auth/me", headers=old_session)).status_code == 401


async def test_logout_does_not_revoke_api_keys(api_client, login_as):
    admin = await login_as("admin")
    created = await api_client.post("/api/v1/auth/api-keys", headers=admin, json={"name": "fixture-key"})
    key_headers = {"Authorization": f"Bearer {created.json()['api_key']}"}

    assert (await api_client.post("/api/v1/auth/logout", headers=key_headers)).status_code == 403
    assert (await api_client.get("/api/v1/auth/me", headers=key_headers)).status_code == 200


async def test_active_log_stream_closes_after_password_reset(api_app, api_client, login_as):
    admin = await login_as("admin")
    analyst = await login_as("analyst")
    factory = api_app.state.session_factory
    async with factory.begin() as session:
        user = await session.scalar(select(User).where(User.username == "analyst"))
        source = Source(name="fixture", kind="web_bs4")
        session.add(source)
        await session.flush()
        run = PipelineRun(source_id=source.id, trigger="manual", status="running")
        session.add(run)
        await session.flush()
        run_id = run.id

    request = Request({"type": "http", "app": api_app})
    request.state.jwt_claims = api_app.state.jwt_provider.decode_token(analyst["Authorization"].split()[1])
    async with factory() as session:
        response = await stream_run_logs(run_id, request, user, session)
    stream = response.body_iterator
    try:
        assert "Collector started" in await anext(stream)
        assert await anext(stream) == ": heartbeat\n\n"
        reset = await api_client.patch(
            f"/api/v1/users/{user.id}", headers=admin, json={"password": "SyntheticReplacement1!"}
        )
        assert reset.status_code == 200
        async with factory.begin() as session:
            session.add(RunLogEvent(run_id=run_id, level="INFO", message="Synthetic progress"))
        assert await asyncio.wait_for(anext(stream, None), timeout=5) is None
    finally:
        await stream.aclose()
