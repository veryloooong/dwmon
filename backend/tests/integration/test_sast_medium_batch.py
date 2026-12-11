from uuid import uuid4

from app.db.models import PipelineRun, Source
from app.domain.enums import VerificationStatus


async def test_soft_deleted_finding_cannot_be_revealed_or_viewed_by_readonly_and_updates_account_count(
    api_client, login_as
):
    analyst = await login_as("analyst")
    admin = await login_as("admin")
    viewer = await login_as("viewer")
    (finding,) = (await api_client.get("/api/v1/findings", headers=analyst)).json()["items"]
    fid = finding["id"]
    account_id = finding["account_id"]

    deleted = await api_client.request(
        "DELETE", f"/api/v1/findings/{fid}", headers=analyst, json={"reason": "false lead"}
    )
    assert deleted.status_code == 200

    # Soft-deleted finding cannot be revealed and records password.reveal_denied.
    reveal = await api_client.post(f"/api/v1/findings/{fid}/reveal", headers=analyst)
    assert reveal.status_code == 409
    audit = (await api_client.get("/api/v1/audit", headers=admin)).json()["items"]
    assert any(
        e["action"] == "password.reveal_denied"
        and e["actor"] == "analyst"
        and e["target_id"] == fid
        and e["diff"].get("status_code") == 409
        for e in audit
    )

    # Read-only viewer cannot view soft-deleted finding directly or via include_deleted=true.
    assert (await api_client.get(f"/api/v1/findings/{fid}", headers=viewer)).status_code == 404
    assert (
        await api_client.get("/api/v1/findings", params={"include_deleted": "true"}, headers=viewer)
    ).status_code == 403

    # Account finding_count reflects only active findings.
    acc_after_del = (await api_client.get(f"/api/v1/accounts/{account_id}", headers=analyst)).json()
    assert acc_after_del["account"]["finding_count"] == 0

    # Restoring re-enables reveal and restores account finding_count.
    restored = await api_client.post(f"/api/v1/findings/{fid}/restore", headers=admin)
    assert restored.status_code == 200
    assert (await api_client.post(f"/api/v1/findings/{fid}/reveal", headers=analyst)).status_code == 200
    acc_after_restore = (await api_client.get(f"/api/v1/accounts/{account_id}", headers=analyst)).json()
    assert acc_after_restore["account"]["finding_count"] == 1


async def test_settings_restricted_to_admin_only(api_client, login_as):
    admin = await login_as("admin")
    analyst = await login_as("analyst")
    viewer = await login_as("viewer")
    secret_hook = "https://siem.example.invalid/hec/secret-token-xyz"

    updated = await api_client.patch(
        "/api/v1/settings",
        headers=admin,
        json={
            "output_settings": {
                "redis_streams_enabled": True,
                "webhook_enabled": True,
                "webhook_url": secret_hook,
                "event_schema": "dwmon",
            }
        },
    )
    assert updated.status_code == 200
    assert updated.json()["output_settings"]["webhook_url"] == secret_hook

    for headers in (analyst, viewer):
        resp = await api_client.get("/api/v1/settings", headers=headers)
        assert resp.status_code == 403
        assert secret_hook not in resp.text


async def test_read_only_cannot_read_run_stages_or_logs(api_app, api_client, login_as):
    viewer = await login_as("viewer")
    analyst = await login_as("analyst")
    async with api_app.state.session_factory() as session:
        src = Source(name=f"ro-logs-{uuid4().hex[:6]}", kind="manual_upload")
        session.add(src)
        await session.flush()
        run = PipelineRun(source_id=src.id, trigger="manual", status="succeeded")
        session.add(run)
        await session.commit()
        run_id = str(run.id)

    assert (await api_client.get(f"/api/v1/runs/{run_id}/stages", headers=viewer)).status_code == 403
    assert (await api_client.get(f"/api/v1/runs/{run_id}/logs", headers=viewer)).status_code == 403
    assert (await api_client.get(f"/api/v1/runs/{run_id}/stages", headers=analyst)).status_code == 200
    assert (await api_client.get(f"/api/v1/runs/{run_id}/logs", headers=analyst)).status_code == 200


async def test_exports_exclude_false_positive_and_verified_invalid_findings(api_client, login_as):
    analyst = await login_as("analyst")
    (finding,) = (await api_client.get("/api/v1/findings", headers=analyst)).json()["items"]
    fid = finding["id"]

    # Baseline export includes the active unverified finding.
    before = await api_client.get("/api/v1/exports/csv", headers=analyst)
    assert before.status_code == 200
    assert finding["username"] in before.text

    for status_val in (VerificationStatus.FALSE_POSITIVE.value, VerificationStatus.VERIFIED_INVALID.value):
        patched = await api_client.patch(
            f"/api/v1/findings/{fid}", headers=analyst, json={"verification_status": status_val}
        )
        assert patched.status_code == 200
        exported = await api_client.get("/api/v1/exports/csv", headers=analyst)
        assert exported.status_code == 200
        assert finding["username"] not in exported.text


async def test_settings_reject_empty_company_domains_and_invalid_exclusion_regex(api_client, login_as):
    admin = await login_as("admin")

    empty_domains = await api_client.patch("/api/v1/settings", headers=admin, json={"company_domains": []})
    assert empty_domains.status_code == 422

    blank_domains = await api_client.patch("/api/v1/settings", headers=admin, json={"company_domains": ["   "]})
    assert blank_domains.status_code == 422

    bad_regex = await api_client.patch(
        "/api/v1/settings", headers=admin, json={"exclusion_patterns": ["[unterminated"]}
    )
    assert bad_regex.status_code == 422


async def test_settings_reject_oversized_exclusion_lists(api_client, login_as):
    admin = await login_as("admin")
    patterns = [f"team-{number}" for number in range(65)]

    response = await api_client.patch("/api/v1/settings", headers=admin, json={"exclusion_patterns": patterns})

    assert response.status_code == 422


async def test_settings_store_unique_exclusion_patterns_in_order(api_client, login_as):
    admin = await login_as("admin")
    response = await api_client.patch(
        "/api/v1/settings", headers=admin, json={"exclusion_patterns": [" internal ", "external", "internal"]}
    )

    assert response.status_code == 200
    saved = await api_client.get("/api/v1/settings", headers=admin)
    assert saved.json()["exclusion_patterns"] == ["internal", "external"]


async def test_last_active_admin_cannot_be_demoted_or_deactivated(api_app, api_client, login_as):
    from app.domain.enums import Role
    from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
    from app.security.auth import PasswordHasher
    from app.services.auth_service import AuthService

    admin_h = await login_as("admin")
    # Provision a second admin via AuthService (CLI path), deactivate the first, then verify last-admin guard.
    async with api_app.state.session_factory() as session:
        svc = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=api_app.state.jwt_provider,
        )
        second = await svc.create_user("second-admin-guard", "SecondAdminPass123!", Role.ADMIN)
        await session.commit()
        second_id = str(second.id)

    users = (await api_client.get("/api/v1/users", headers=admin_h)).json()
    first_id = next(u["id"] for u in users if u["username"] == "admin")

    # Second admin deactivates first admin -> allowed because second admin remains active.
    login2 = await api_client.post(
        "/api/v1/auth/login", json={"username": "second-admin-guard", "password": "SecondAdminPass123!"}
    )
    admin2_h = {"Authorization": f"Bearer {login2.json()['access_token']}"}
    deact1 = await api_client.patch(f"/api/v1/users/{first_id}", headers=admin2_h, json={"active": False})
    assert deact1.status_code == 200

    # Now second-admin-guard is the only active admin; demoting or deactivating must fail.
    assert (
        await api_client.patch(f"/api/v1/users/{second_id}", headers=admin2_h, json={"role": "analyst"})
    ).status_code == 400
    assert (
        await api_client.patch(f"/api/v1/users/{second_id}", headers=admin2_h, json={"active": False})
    ).status_code == 400


async def test_sources_reject_invalid_cron_expressions(api_client, login_as):
    admin = await login_as("admin")
    bad_create = await api_client.post(
        "/api/v1/sources",
        headers=admin,
        json={"name": "bad-cron-src", "kind": "telegram_channel", "cron_expr": "not a cron"},
    )
    assert bad_create.status_code == 422


async def test_web_bs4_validates_skip_if_regex_and_pagination_max_pages(api_client, login_as):
    """Regression for D-06: skip_if_regex and pagination.max_pages must be validated on write."""
    admin = await login_as("admin")
    base = {
        "base_url": "https://board.example.invalid/list",
        "item_selector": ".card",
        "fields": {"lines": "pre"},
    }
    for bad_extra in (
        {"skip_if_regex": "[unclosed"},
        {"skip_if_regex": "a" * 300},
        {"pagination": {"param": "page", "max_pages": 0}},
        {"pagination": {"param": "page", "max_pages": 101}},
        {"pagination": {"param": "page", "max_pages": True}},
    ):
        resp = await api_client.post(
            "/api/v1/sources",
            headers=admin,
            json={"name": "bad-web-bs4", "kind": "web_bs4", "config": {**base, **bad_extra}},
        )
        assert resp.status_code == 422

    ok = await api_client.post(
        "/api/v1/sources",
        headers=admin,
        json={
            "name": "good-web-bs4",
            "kind": "web_bs4",
            "config": {**base, "skip_if_regex": r"\[vip\]", "pagination": {"param": "page", "max_pages": 10}},
        },
    )
    assert ok.status_code == 201

    good = await api_client.post(
        "/api/v1/sources",
        headers=admin,
        json={"name": "good-cron-src", "kind": "telegram_channel", "cron_expr": "0 5 * * *"},
    )
    assert good.status_code == 201
    sid = good.json()["id"]

    bad_patch = await api_client.patch(
        f"/api/v1/sources/{sid}", headers=admin, json={"cron_expr": "99 99 * * *"}
    )
    assert bad_patch.status_code == 422
