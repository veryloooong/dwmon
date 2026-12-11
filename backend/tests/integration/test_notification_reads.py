from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.db.models import AuditEvent, Notification


@pytest.fixture
async def shared_alerts(api_app):
    async with api_app.state.session_factory() as session:
        legacy = Notification(
            title="Legacy alert", body="Fixture notification", read=True,
            created_at=datetime(2026, 12, 8, tzinfo=UTC),
        )
        current = Notification(
            title="Current alert", body="Fixture notification",
            created_at=datetime(2026, 12, 9, tzinfo=UTC),
        )
        session.add_all((legacy, current))
        await session.commit()
        return str(legacy.id), str(current.id)


async def test_notification_read_state_and_pagination_are_personal(api_client, login_as, shared_alerts):
    legacy_id, current_id = shared_alerts
    analyst = await login_as("analyst")
    admin = await login_as("admin")
    marked = await api_client.patch(f"/api/v1/notifications/{current_id}/read", headers=analyst)
    assert marked.status_code == 200
    assert marked.json()["read"] is True

    analyst_unread = await api_client.get("/api/v1/notifications?unread_only=true&limit=1", headers=analyst)
    assert analyst_unread.json()["total"] == 1
    assert [item["id"] for item in analyst_unread.json()["items"]] == [legacy_id]
    admin_unread = await api_client.get("/api/v1/notifications?unread_only=true&limit=1", headers=admin)
    assert admin_unread.json()["total"] == 2
    assert [item["id"] for item in admin_unread.json()["items"]] == [current_id]

    all_alerts = await api_client.get("/api/v1/notifications", headers=analyst)
    assert [(item["id"], item["read"]) for item in all_alerts.json()["items"]] == [
        (current_id, True), (legacy_id, False),
    ]


async def test_read_only_user_can_view_but_cannot_mark_alerts(api_client, login_as, shared_alerts):
    _, current_id = shared_alerts
    viewer = await login_as("viewer")
    response = await api_client.get("/api/v1/notifications", headers=viewer)
    assert response.status_code == 200
    assert response.json()["items"][0]["id"] == current_id

    denied = await api_client.patch(f"/api/v1/notifications/{current_id}/read", headers=viewer)
    assert denied.status_code == 403
    assert (await api_client.patch("/api/v1/notifications/read-all", headers=viewer)).status_code == 403


@pytest.mark.parametrize(("scope", "expected"), [("findings:write", 403), ("admin", 403), ("notifications:write", 200)])
async def test_api_key_requires_notification_write_scope(api_client, login_as, shared_alerts, scope, expected):
    _, current_id = shared_alerts
    admin = await login_as("admin")
    issued = await api_client.post(
        "/api/v1/auth/api-keys", headers=admin, json={"name": "fixture-key", "scopes": [scope]},
    )
    assert issued.status_code == 201
    headers = {"Authorization": f"Bearer {issued.json()['api_key']}"}
    response = await api_client.patch(f"/api/v1/notifications/{current_id}/read", headers=headers)
    assert response.status_code == expected
    assert (await api_client.patch("/api/v1/notifications/read-all", headers=headers)).status_code == expected
    if expected == 200:
        listed = await api_client.get("/api/v1/notifications", headers=headers)
        assert listed.status_code == 200
        assert listed.json()["items"][0]["read"] is True


async def test_mark_all_acknowledges_every_page_for_the_caller_once(api_app, api_client, login_as):
    async with api_app.state.session_factory.begin() as session:
        alerts = [Notification(title=f"Fixture alert {index}", body="Test alert") for index in range(502)]
        session.add_all(alerts)
        await session.flush()
        first_id = alerts[0].id

    analyst = await login_as("analyst")
    admin = await login_as("admin")
    already_read = await api_client.patch(f"/api/v1/notifications/{first_id}/read", headers=analyst)
    assert already_read.status_code == 200

    path = "/api/v1/notifications/read-all"
    marked = await api_client.patch(path, headers=analyst)
    assert marked.status_code == 200
    assert marked.json() == {"marked": 500, "has_more": True}
    repeated = await api_client.patch(path, headers=analyst)
    assert repeated.json() == {"marked": 1, "has_more": False}
    assert (await api_client.patch(path, headers=analyst)).json() == {"marked": 0, "has_more": False}

    unread = "/api/v1/notifications?unread_only=true&limit=20"
    assert (await api_client.get(unread, headers=analyst)).json()["total"] == 0
    assert (await api_client.get(unread, headers=admin)).json()["total"] == 502
    async with api_app.state.session_factory() as session:
        events = list(await session.scalars(select(AuditEvent).where(AuditEvent.action == "notification.read_all")))
    assert sorted(event.diff["marked"] for event in events) == [1, 500]
    assert {event.actor for event in events} == {"analyst"}
