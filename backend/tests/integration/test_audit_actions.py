from datetime import UTC, datetime, timedelta

import pytest

from app.collectors.base import CollectorResult
from app.db.models import Artifact, Notification


async def test_editing_only_finding_notes_writes_an_audit_entry(api_client, login_as):
    analyst = await login_as("analyst")
    admin = await login_as("admin")
    findings = await api_client.get("/api/v1/findings", headers=analyst)
    assert findings.status_code == 200
    (finding,) = findings.json()["items"]
    note = "Synthetic triage note"

    updated = await api_client.patch(
        f"/api/v1/findings/{finding['id']}", headers=analyst, json={"admin_notes": note},
    )
    assert updated.status_code == 200

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    # A note-only edit has its own event type and records who changed it.
    (event,) = [row for row in audit.json()["items"] if row["action"] == "finding.edit_notes"]
    assert (event["actor"], event["target_type"], event["target_id"]) == ("analyst", "finding", finding["id"])
    assert event["diff"] == {"admin_notes": {"from": None, "to": note}}


async def test_retention_settings_change_writes_an_audit_entry(api_client, login_as):
    admin = await login_as("admin")
    settings = await api_client.get("/api/v1/settings", headers=admin)
    assert settings.status_code == 200
    field = "artifact_retention_ttl_days"
    old_ttl = settings.json()[field]
    new_ttl = 1 if old_ttl != 1 else 2

    updated = await api_client.patch("/api/v1/settings", headers=admin, json={field: new_ttl})
    assert updated.status_code == 200

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    (event,) = [row for row in audit.json()["items"] if row["action"] == "settings.edit"]
    assert (event["actor"], event["target_type"], event["target_id"]) == ("admin", "settings", None)
    assert event["diff"] == {field: {"from": old_ttl, "to": new_ttl}}


async def test_lower_retention_limits_reschedule_existing_artifacts(api_app, api_client, login_as):
    admin = await login_as("admin")
    created = datetime(2020, 1, 1, tzinfo=UTC)
    new_deadline = created + timedelta(days=1)
    old_deadline = created + timedelta(days=30)
    early_deadline = created + timedelta(hours=6)
    async with api_app.state.session_factory() as session:
        old_ttl = Artifact(filename="old", sha256="a" * 64, size_bytes=100, storage_path="old.enc",
                           created_at=created, expires_at=old_deadline)
        early = Artifact(filename="early", sha256="b" * 64, size_bytes=100, storage_path="early.enc",
                         created_at=created, expires_at=early_deadline)
        purged = Artifact(filename="purged", sha256="c" * 64, size_bytes=100, storage_path="purged.enc",
                          created_at=created, expires_at=old_deadline, purged_at=old_deadline)
        # This artifact exceeds the new size limit, even though its new TTL is in the future.
        recent = datetime.now(UTC)
        oversized = Artifact(filename="large", sha256="d" * 64, size_bytes=2 * 1024 * 1024,
                             storage_path="large.enc", created_at=recent, expires_at=recent + timedelta(days=30))
        artifacts = [old_ttl, early, purged, oversized]
        session.add_all(artifacts)
        await session.commit()
        ids = [artifact.id for artifact in artifacts]

    changed = await api_client.patch("/api/v1/settings", headers=admin, json={
        "artifact_retention_ttl_days": 1,
        "artifact_retention_max_mb": 1,
    })
    assert changed.status_code == 200

    # Raising the limits again cannot extend a previously shortened expiration.
    raised = await api_client.patch("/api/v1/settings", headers=admin, json={
        "artifact_retention_ttl_days": 30,
        "artifact_retention_max_mb": 50,
    })
    assert raised.status_code == 200
    async with api_app.state.session_factory() as session:
        retimed, kept_early, kept_purged, due = [await session.get(Artifact, ident) for ident in ids]
        assert retimed.expires_at.replace(tzinfo=UTC) == new_deadline
        assert kept_early.expires_at.replace(tzinfo=UTC) == early_deadline
        assert kept_purged.expires_at.replace(tzinfo=UTC) == old_deadline
        assert recent <= due.expires_at.replace(tzinfo=UTC) <= datetime.now(UTC)

    audit = await api_client.get("/api/v1/audit", headers=admin)
    events = [row for row in audit.json()["items"] if row["action"] == "settings.edit"]
    assert events[1]["diff"]["retained_artifacts_rescheduled"] == 2


async def test_reclassifying_findings_writes_an_audit_entry(api_client, login_as):
    admin = await login_as("admin")
    reclassified = await api_client.post("/api/v1/settings/reclassify", headers=admin)
    assert reclassified.status_code == 200

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    # The audit records the operation and scan counts without copying findings.
    (event,) = [row for row in audit.json()["items"] if row["action"] == "findings.reclassify"]
    assert (event["actor"], event["target_type"], event["target_id"]) == ("admin", "settings", None)
    assert event["diff"] == {"updated_findings": reclassified.json()["updated_findings"], "total_scanned": 1}


class MissingAuditEntry(AssertionError):
    """An approved audit policy has yet to be implemented."""


def _expect_event(events, action, actor, target_type, target_id):
    matching = [row for row in events if row["action"] == action]
    if not matching:
        raise MissingAuditEntry(f"Missing audit action {action}")
    (event,) = matching
    assert (event["actor"], event["target_type"], event["target_id"]) == (actor, target_type, target_id)
    return event


async def _audit_entries(api_client, admin):
    response = await api_client.get("/api/v1/audit", headers=admin)
    assert response.status_code == 200
    return response.json()["items"]




async def test_api_key_creation_audits_metadata_without_key_material(api_client, login_as):
    admin = await login_as("admin")
    payload = {"name": "synthetic-audit-key", "scopes": ["findings:read"], "expires_at": "2040-01-01T00:00:00Z"}
    response = await api_client.post("/api/v1/auth/api-keys", headers=admin, json=payload)
    assert response.status_code == 201
    issued = response.json()

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    if issued["api_key"] in audit.text:
        pytest.fail("The API key appeared in the audit response")
    event = _expect_event(audit.json()["items"], "api_key.create", "admin", "api_key", issued["id"])
    assert event["diff"] == {**payload, "expires_at": issued["expires_at"]}


@pytest.fixture
def web_source_config():
    return {
        "base_url": "https://collection.example.invalid",
        "item_selector": "article",
        "fields": {"domain": ".domain", "username": ".user", "password": ".password"},
        "headers": {"X-API-Key": "fixture-header-value-for-audit-test"},
    }


async def test_creating_source_audits_actor_and_source_without_config_secrets(api_client, login_as, web_source_config):
    admin = await login_as("admin")
    created = await api_client.post("/api/v1/sources", headers=admin, json={
        "name": "synthetic-audit-source", "kind": "web_bs4", "config": web_source_config,
    })
    assert created.status_code == 201

    events = await _audit_entries(api_client, admin)
    assert web_source_config["headers"]["X-API-Key"] not in str(events)
    _expect_event(events, "source.create", "admin", "source", created.json()["id"])


@pytest.mark.parametrize("changes", [
    {"enabled": False}, {"enabled": True}, {"cron_expr": "0 8 * * *"}, {"catch_up": False},
    {"config": {"base_url": "https://updated.example.invalid"}},
], ids=["pause", "enable", "schedule", "catch-up", "config"])
async def test_effective_source_edit_audits_once_without_config_secrets(
    api_client, login_as, web_source_config, changes,
):
    admin = await login_as("admin")
    created = await api_client.post("/api/v1/sources", headers=admin, json={
        "name": "synthetic-audit-source", "kind": "web_bs4", "config": web_source_config,
        "enabled": not changes.get("enabled", False),
    })
    assert created.status_code == 201
    source_id = created.json()["id"]
    if "config" in changes:
        changes = {"config": {**created.json()["config"], **changes["config"]}}

    path = f"/api/v1/sources/{source_id}"
    updated = await api_client.patch(path, headers=admin, json=changes)
    assert updated.status_code == 200
    assert all(updated.json()[field] == value for field, value in changes.items())
    events = await _audit_entries(api_client, admin)
    assert web_source_config["headers"]["X-API-Key"] not in str(events)
    _expect_event(events, "source.update", "admin", "source", source_id)

    # Replaying the same value must not add another change event.
    replayed = await api_client.patch(path, headers=admin, json=changes)
    assert replayed.status_code == 200
    assert await _audit_entries(api_client, admin) == events


@pytest.fixture
async def run_audit_source(api_app, api_client, login_as, request):
    terminal_status = getattr(request, "param", "succeeded")

    class EmptyCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope=None):
            if terminal_status == "failed":
                raise RuntimeError("Synthetic fetch failure")
            return CollectorResult()

    api_app.state.collector_registry.register(EmptyCollector())
    api_app.state.redis_client = None
    admin = await login_as("admin")
    response = await api_client.post("/api/v1/sources", headers=admin, json={
        "name": "synthetic-run-audit-source", "kind": "telegram_channel",
    })
    assert response.status_code == 201
    return admin, response.json()["id"], terminal_status


@pytest.mark.parametrize("run_audit_source", ["succeeded", "failed"], indirect=True)
async def test_triggering_manual_run_writes_an_audit_entry(api_client, run_audit_source):
    admin, source_id, terminal_status = run_audit_source
    response = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=admin)
    assert response.status_code == 200
    assert response.json()["status"] == terminal_status

    _expect_event(await _audit_entries(api_client, admin), "run.trigger", "admin", "pipeline_run", response.json()["id"])


async def test_dry_run_adds_no_audit_entry(api_client, run_audit_source):
    admin, source_id, _ = run_audit_source
    before = await _audit_entries(api_client, admin)
    response = await api_client.post(f"/api/v1/sources/{source_id}/test", headers=admin)
    assert response.status_code == 200
    assert response.json()["status"] == "succeeded"
    assert await _audit_entries(api_client, admin) == before


async def test_sign_in_audits_success_without_password_or_token(api_client, login_as):
    admin = await login_as("admin")
    before_ids = {row["id"] for row in await _audit_entries(api_client, admin)}
    password = "AnalystFixturePass!"
    response = await api_client.post("/api/v1/auth/login", json={"username": "analyst", "password": password})
    assert response.status_code == 200
    token = response.json()["access_token"]
    identity = await api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert identity.status_code == 200

    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert audit.status_code == 200
    if password in audit.text or token in audit.text:
        pytest.fail("The sign-in password or token appeared in the audit response")
    new_entries = [row for row in audit.json()["items"] if row["id"] not in before_ids]
    _expect_event(new_entries, "auth.login", "analyst", "user", identity.json()["id"])


async def test_failed_sign_in_adds_no_audit_entry(api_client, login_as):
    admin = await login_as("admin")
    before = await _audit_entries(api_client, admin)
    response = await api_client.post("/api/v1/auth/login", json={"username": "analyst", "password": "fixture-wrong-password"})
    assert response.status_code == 401
    assert await _audit_entries(api_client, admin) == before


async def test_marking_notification_read_audits_the_actor_once(api_app, api_client, login_as):
    admin = await login_as("admin")
    analyst = await login_as("analyst")
    async with api_app.state.session_factory() as session:
        notice = Notification(title="Synthetic notice", body="Fixture notification")
        session.add(notice)
        await session.commit()

    before = await _audit_entries(api_client, admin)
    path = f"/api/v1/notifications/{notice.id}/read"
    for _ in range(2):
        response = await api_client.patch(path, headers=analyst)
        assert response.status_code == 200
        assert response.json()["read"] is True

    seen = {event["id"] for event in before}
    (event,) = [row for row in await _audit_entries(api_client, admin) if row["id"] not in seen]
    assert (event["actor"], event["action"], event["target_type"], event["target_id"], event["diff"]) == (
        "analyst", "notification.read", "notification", str(notice.id), {},
    )


@pytest.mark.parametrize(("actor", "status"), [("viewer", 403), ("anonymous", 401)])
async def test_denied_password_reveal_has_a_separate_audit_action(api_client, login_as, actor, status):
    admin = await login_as("admin")
    viewer = await login_as("viewer")
    findings = await api_client.get("/api/v1/findings", headers=viewer)
    assert findings.status_code == 200
    (finding,) = findings.json()["items"]
    denied = await api_client.post(f"/api/v1/findings/{finding['id']}/reveal", headers=viewer if status == 403 else None)
    assert denied.status_code == status

    events = await _audit_entries(api_client, admin)
    assert not any(row["action"] == "password.reveal" for row in events)
    assert "UltraSecret99!" not in str(events)
    _expect_event(events, "password.reveal_denied", actor, "finding", finding["id"])


@pytest.mark.parametrize(("actor", "status"), [("admin", 409), ("viewer", 403), ("anonymous", 401)])
async def test_rejected_script_approval_has_a_separate_audit_action(api_app, api_client, login_as, tmp_path, actor, status):
    api_app.state.settings.scratch_dir = str(tmp_path)
    admin = await login_as("admin")
    script_text = "# synthetic approval fixture\n"
    scripts = "/api/v1/collector-scripts"
    created = await api_client.post(scripts, headers=admin, json={
        "name": "synthetic draft", "code": script_text,
        "policy": {"pages": {"fixture.example.invalid": ["/public"]}, "downloads": {}},
    })
    assert created.status_code == 201
    version = created.json()
    headers = admin if actor == "admin" else None
    if actor == "viewer":
        headers = await login_as("viewer")
    denied = await api_client.post(f"{scripts}/{version['id']}/approve", headers=headers, json={"sha256": version["sha256"]})
    assert denied.status_code == status

    events = await _audit_entries(api_client, admin)
    assert not any(row["action"] == "collector_script.approve" for row in events)
    assert all("code" not in row["diff"] for row in events)
    assert "synthetic approval fixture" not in str(events)
    _expect_event(events, "collector_script.approve_denied", actor, "collector_script", version["id"])


async def test_ordinary_reads_add_no_audit_entries(api_client, login_as):
    admin = await login_as("admin")
    before = await _audit_entries(api_client, admin)
    for path in ("/findings", "/accounts", "/sources", "/runs"):
        response = await api_client.get(f"/api/v1{path}", headers=admin)
        assert response.status_code == 200
    assert await _audit_entries(api_client, admin) == before
