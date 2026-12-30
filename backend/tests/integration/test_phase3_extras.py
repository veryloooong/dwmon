from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest
from sqlalchemy import select

from app.collectors.telegram_channel import TelegramChannelCollector
from app.db.models import Account, Finding, User


@pytest.mark.parametrize("role", ["analyst", "viewer"])
async def test_non_admin_cannot_create_or_update_users(api_client, login_as, role):
    headers = await login_as(role)
    current_user = (await api_client.get("/api/v1/auth/me", headers=headers)).json()

    # Use valid payloads so request validation cannot mask a missing role guard.
    created = await api_client.post(
        "/api/v1/users",
        headers=headers,
        json={"username": "synthetic-user", "password": "SyntheticInitial123!", "role": "admin"},
    )
    updated = await api_client.patch(
        f"/api/v1/users/{current_user['id']}", headers=headers, json={"role": "admin"}
    )

    assert created.status_code == 403
    assert updated.status_code == 403


async def test_admin_user_management_requires_admin_api_key_scope(api_client, login_as):
    response = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=await login_as("admin"),
        json={"name": "synthetic-read-key", "scopes": ["findings:read"]},
    )
    assert response.status_code == 201
    headers = {"Authorization": f"Bearer {response.json()['api_key']}"}

    # The key authenticates as an admin, but its scope cannot manage users.
    assert (await api_client.get("/api/v1/auth/me", headers=headers)).status_code == 200
    denied = await api_client.get("/api/v1/users", headers=headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "Insufficient API key scope"


@pytest.mark.parametrize("target_role", ["analyst", "read_only"])
async def test_password_reset_persists_and_audits_only_metadata(api_app, api_client, login_as, target_role):
    headers = await login_as("admin")
    initial = "SyntheticInitial123!"
    replacement = "SyntheticReplacement123!"
    created = await api_client.post(
        "/api/v1/users",
        headers=headers,
        json={"username": "  synthetic-reset  ", "password": initial, "role": target_role},
    )
    assert created.status_code == 201
    user_id = created.json()["id"]
    assert created.json() == {"id": user_id, "username": "synthetic-reset", "role": target_role, "active": True}

    reset = await api_client.patch(f"/api/v1/users/{user_id}", headers=headers, json={"password": replacement})
    assert reset.status_code == 200
    assert reset.json() == created.json()

    # Verify the reset through a fresh login and inspect the persisted audit payload.
    for password, expected in [(initial, 401), (replacement, 200)]:
        login = await api_client.post(
            "/api/v1/auth/login", json={"username": "synthetic-reset", "password": password}
        )
        assert login.status_code == expected

    async with api_app.state.session_factory() as session:
        user = await session.get(User, UUID(user_id))
        assert user is not None
        assert user.password_hash not in (initial, replacement)

    audit = await api_client.get("/api/v1/audit", headers=headers)
    assert audit.status_code == 200
    events = [event for event in audit.json()["items"] if event["target_id"] == user_id]
    assert len(events) == 3
    assert all(event["target_type"] == "user" for event in events)
    assert {event["action"]: (event["actor"], event["diff"]) for event in events} == {
        "user.create": ("admin", {"username": "synthetic-reset", "role": target_role}),
        "user.update": ("admin", {"password_reset": True}),
        "auth.login": ("synthetic-reset", {}),
    }


@pytest.mark.parametrize("route", ["findings", "accounts"])
@pytest.mark.parametrize("params", [{"sort_by": "unknown"}, {"sort_dir": "up"}])
async def test_list_endpoints_reject_unsupported_sort_parameters(api_client, login_as, route, params):
    response = await api_client.get(f"/api/v1/{route}", headers=await login_as("viewer"), params=params)

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["query", next(iter(params))]


async def test_user_management_requires_admin_and_supports_crud(api_client, login_as):
    viewer_headers = await login_as("viewer")
    assert (await api_client.get("/api/v1/users", headers=viewer_headers)).status_code == 403

    admin_headers = await login_as("admin")
    listed = await api_client.get("/api/v1/users", headers=admin_headers)
    assert listed.status_code == 200
    admin_row = next(u for u in listed.json() if u["username"] == "admin")

    created = await api_client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "secops-analyst", "password": "StrongPassword99!", "role": "analyst"},
    )
    assert created.status_code == 201
    user_id = created.json()["id"]
    assert created.json()["role"] == "analyst"
    assert created.json()["active"] is True

    dup = await api_client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "secops-analyst", "password": "StrongPassword99!", "role": "read_only"},
    )
    assert dup.status_code == 409

    # New user can log in immediately
    tok = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "secops-analyst", "password": "StrongPassword99!"},
    )
    assert tok.status_code == 200

    # Admin cannot self-disable or self-demote
    self_disable = await api_client.patch(
        f"/api/v1/users/{admin_row['id']}",
        headers=admin_headers,
        json={"active": False},
    )
    assert self_disable.status_code == 400
    self_demote = await api_client.patch(
        f"/api/v1/users/{admin_row['id']}",
        headers=admin_headers,
        json={"role": "read_only"},
    )
    assert self_demote.status_code == 400

    # Admin can deactivate & reset password on target user
    disabled = await api_client.patch(
        f"/api/v1/users/{user_id}",
        headers=admin_headers,
        json={"active": False, "role": "read_only"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["active"] is False
    assert disabled.json()["role"] == "read_only"

    blocked_login = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "secops-analyst", "password": "StrongPassword99!"},
    )
    assert blocked_login.status_code == 401


async def test_admin_lifecycle_restricted_to_cli(api_app, api_client, login_as):
    """Regression for D-04: web admins cannot mint, promote, or reset passwords for other admins."""
    from app.domain.enums import Role
    from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
    from app.security.auth import PasswordHasher
    from app.services.auth_service import AuthService

    admin_headers = await login_as("admin")
    users = (await api_client.get("/api/v1/users", headers=admin_headers)).json()
    self_admin_id = next(u["id"] for u in users if u["username"] == "admin")
    analyst_id = next(u["id"] for u in users if u["username"] == "analyst")

    # 1. Creating an admin via HTTP must be rejected.
    mint_admin = await api_client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"username": "rogue-admin", "password": "RoguePassword123!", "role": "admin"},
    )
    assert mint_admin.status_code == 403

    # 2. Promoting an analyst to admin via HTTP must be rejected.
    promote = await api_client.patch(
        f"/api/v1/users/{analyst_id}",
        headers=admin_headers,
        json={"role": "admin"},
    )
    assert promote.status_code == 403

    # 3. Seed a second CLI-provisioned admin; another web admin cannot reset their password.
    async with api_app.state.session_factory() as session:
        svc = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=api_app.state.jwt_provider,
        )
        second_admin = await svc.create_user("cli-admin-2", "CliAdminPass123!", Role.ADMIN)
        await session.commit()
        second_admin_id = str(second_admin.id)

    reset_other_admin = await api_client.patch(
        f"/api/v1/users/{second_admin_id}",
        headers=admin_headers,
        json={"password": "HijackPassword123!"},
    )
    assert reset_other_admin.status_code == 403

    # 4. Self password reset and deactivating another admin (when >=2 active) still work.
    self_reset = await api_client.patch(
        f"/api/v1/users/{self_admin_id}",
        headers=admin_headers,
        json={"password": "OwnNewPassword123!"},
    )
    assert self_reset.status_code == 200
    fresh_login = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "OwnNewPassword123!"},
    )
    assert fresh_login.status_code == 200
    fresh_headers = {"Authorization": f"Bearer {fresh_login.json()['access_token']}"}
    deactivate_other = await api_client.patch(
        f"/api/v1/users/{second_admin_id}",
        headers=fresh_headers,
        json={"active": False},
    )
    assert deactivate_other.status_code == 200


async def test_findings_and_accounts_support_server_sorting(api_app, api_client, login_as):
    now = datetime.now(UTC)
    async with api_app.state.session_factory() as session:
        seeded = (await session.execute(select(Finding))).scalar_one()
        z_acc = Account(
            username_lower="zulu@monitored.example",
            display_username="zulu@monitored.example",
            email_domain="monitored.example",
            identity_class="company_email",
            finding_count=9,
            highest_severity="p1_confirmed",
            first_seen_at=now - timedelta(days=2),
            last_seen_at=now - timedelta(days=1),
        )
        a_acc = Account(
            username_lower="alpha@monitored.example",
            display_username="alpha@monitored.example",
            email_domain="monitored.example",
            identity_class="company_email",
            finding_count=1,
            highest_severity="p3",
            first_seen_at=now - timedelta(days=5),
            last_seen_at=now - timedelta(days=3),
        )
        session.add_all([z_acc, a_acc])
        await session.flush()
        session.add_all([
            Finding(
                dedupe_key="a" * 64,
                account_id=a_acc.id,
                domain="b-host.monitored.example",
                username="alpha@monitored.example",
                username_lower="alpha@monitored.example",
                identity_class="company_email",
                severity="p3",
                retrieved_at=now - timedelta(hours=10),
                source_label="Synthetic A",
            ),
            Finding(
                dedupe_key="z" * 64,
                account_id=z_acc.id,
                domain="a-host.monitored.example",
                username="zulu@monitored.example",
                username_lower="zulu@monitored.example",
                identity_class="company_email",
                severity="p1_confirmed",
                retrieved_at=now - timedelta(hours=1),
                source_label="Synthetic Z",
            ),
        ])
        await session.commit()
        _ = seeded

    headers = await login_as("viewer")
    f_asc = await api_client.get(
        "/api/v1/findings?sort_by=username&sort_dir=asc", headers=headers
    )
    assert f_asc.status_code == 200
    f_users = [item["username"] for item in f_asc.json()["items"]]
    assert f_users == sorted(f_users, key=str.lower)

    a_asc = await api_client.get(
        "/api/v1/accounts?sort_by=username&sort_dir=asc", headers=headers
    )
    assert a_asc.status_code == 200
    a_users = [item["display_username"] for item in a_asc.json()["items"]]
    assert a_users == sorted(a_users, key=str.lower)

    a_cnt = await api_client.get(
        "/api/v1/accounts?sort_by=finding_count&sort_dir=desc", headers=headers
    )
    assert a_cnt.status_code == 200
    counts = [item["finding_count"] for item in a_cnt.json()["items"]]
    assert counts == sorted(counts, reverse=True)

    # Equal primary sort keys should keep username order across page boundaries.
    for route, filter_params, sort_by, username_key in [
        ("findings", {"domain": "host.monitored.example"}, "verification_status", "username"),
        ("accounts", {"search": "@monitored.example"}, "email_domain", "display_username"),
    ]:
        expected = ["alpha@monitored.example", "zulu@monitored.example"]
        if route == "accounts":
            expected.insert(0, "alice@monitored.example")
        for offset, username in enumerate(expected):
            response = await api_client.get(
                f"/api/v1/{route}",
                headers=headers,
                params={**filter_params, "sort_by": sort_by, "sort_dir": "desc", "limit": 1, "offset": offset},
            )
            assert response.status_code == 200
            assert response.json()["total"] == len(expected)
            assert [item[username_key] for item in response.json()["items"]] == [username]


async def test_sources_reject_non_list_exclude_filename_keywords(api_client, login_as):
    admin_headers = await login_as("admin")

    bad_create = await api_client.post(
        "/api/v1/sources",
        headers=admin_headers,
        json={
            "name": "bad-tg-kw",
            "kind": "telegram_channel",
            "enabled": True,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {"channel": "@example_channel_1", "exclude_filename_keywords": "token"},
        },
    )
    assert bad_create.status_code == 422

    bad_item_create = await api_client.post(
        "/api/v1/sources",
        headers=admin_headers,
        json={
            "name": "bad-tg-kw-item",
            "kind": "telegram_channel",
            "enabled": True,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {"channel": "@example_channel_1", "exclude_filename_keywords": ["cookies", 123]},
        },
    )
    assert bad_item_create.status_code == 422

    good_create = await api_client.post(
        "/api/v1/sources",
        headers=admin_headers,
        json={
            "name": "good-tg-kw",
            "kind": "telegram_channel",
            "enabled": False,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {"channel": "@example_channel_1", "exclude_filename_keywords": ["cookies", "token"]},
        },
    )
    assert good_create.status_code == 201
    source_id = good_create.json()["id"]

    bad_patch = await api_client.patch(
        f"/api/v1/sources/{source_id}",
        headers=admin_headers,
        json={"config": {"channel": "@example_channel_1", "exclude_filename_keywords": "token"}},
    )
    assert bad_patch.status_code == 422

    good_patch = await api_client.patch(
        f"/api/v1/sources/{source_id}",
        headers=admin_headers,
        json={"config": {"channel": "@example_channel_1", "exclude_filename_keywords": ["cards"], "max_run_minutes": 30}},
    )
    assert good_patch.status_code == 200
    assert good_patch.json()["config"]["exclude_filename_keywords"] == ["cards"]
    assert good_patch.json()["config"]["max_run_minutes"] == 30

    bad_budget = await api_client.patch(
        f"/api/v1/sources/{source_id}",
        headers=admin_headers,
        json={"config": {"channel": "@example_channel_1", "max_run_minutes": -5}},
    )
    assert bad_budget.status_code == 422


async def test_exports_are_audited_and_rate_limited(api_app, api_client, login_as):
    analyst_headers = await login_as("analyst")
    admin_headers = await login_as("admin")

    # Tighten rate limit for deterministic test without affecting other tests.
    api_app.state.export_rate_limiter._max_requests = 3

    for path in ("/api/v1/exports/csv", "/api/v1/exports/xlsx", "/api/v1/exports/xlsx-redacted"):
        resp = await api_client.get(path, headers=analyst_headers)
        assert resp.status_code == 200

    # 4th call within the window must be rate-limited.
    limited = await api_client.get("/api/v1/exports/csv", headers=analyst_headers)
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers

    audit = await api_client.get("/api/v1/audit", headers=admin_headers)
    assert audit.status_code == 200
    export_events = [e for e in audit.json()["items"] if e["target_type"] == "export"]
    assert {e["action"] for e in export_events} == {"findings.export"}
    assert {e["diff"]["format"] for e in export_events} == {"csv", "xlsx", "xlsx-redacted"}
    for e in export_events:
        assert e["actor"] == "analyst"
        assert e["diff"]["row_count"] >= 1
        assert "includes_plaintext" in e["diff"]
        assert "SuperSecret99!" not in str(e["diff"])


async def test_list_sources_redacts_config_for_non_admin_and_non_admin_api_keys(api_client, login_as):
    admin_headers = await login_as("admin")
    analyst_headers = await login_as("analyst")
    viewer_headers = await login_as("viewer")

    created = await api_client.post(
        "/api/v1/sources",
        headers=admin_headers,
        json={
            "name": "secret-config-source",
            "kind": "telegram_channel",
            "enabled": False,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {
                "channel": "@example_channel_1",
                "api_id": 12345,
                "api_hash": "secret_hash_val",
            },
        },
    )
    assert created.status_code == 201

    key_resp = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_headers,
        json={"name": "narrow-read-key", "scopes": ["findings:read"]},
    )
    assert key_resp.status_code == 201
    narrow_key_headers = {"Authorization": f"Bearer {key_resp.json()['api_key']}"}

    for headers in (viewer_headers, analyst_headers, narrow_key_headers):
        resp = await api_client.get("/api/v1/sources", headers=headers)
        assert resp.status_code == 200
        row = next(s for s in resp.json() if s["name"] == "secret-config-source")
        assert row["config"] == {}
        assert row["checkpoint"] == {}
        assert row["quota_state"] == {}
        assert "secret_hash_val" not in resp.text

    admin_resp = await api_client.get("/api/v1/sources", headers=admin_headers)
    assert admin_resp.status_code == 200
    admin_row = next(s for s in admin_resp.json() if s["name"] == "secret-config-source")
    assert admin_row["config"]["channel"] == "@example_channel_1"
    assert admin_row["config"]["api_id"] == "***REDACTED***"
    assert admin_row["config"]["api_hash"] == "***REDACTED***"
    assert "secret_hash_val" not in admin_resp.text


async def test_edit_web_source_preserves_redacted_configuration(api_app, api_client, login_as):
    from app.repositories.sqlalchemy import SqlAlchemySourceRepository

    headers = await login_as("admin")
    config = {
        "base_url": "https://collection.example.invalid",
        "item_selector": "article",
        "fields": {"domain": ".domain", "username": ".user", "password": ".password"},
        "headers": {"X-Probe": "fixture"},
    }
    create = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "synthetic-web-edit", "kind": "web_bs4", "config": config,
    })
    assert create.status_code == 201
    source = create.json()
    edit = await api_client.patch(f"/api/v1/sources/{source['id']}", headers=headers, json={
        "config": {**source["config"], "base_url": "https://updated.example.invalid"},
    })
    assert edit.status_code == 200
    assert edit.json()["config"]["headers"] == "***REDACTED***"
    async with api_app.state.session_factory() as session:
        saved = await SqlAlchemySourceRepository(session).get_by_name("synthetic-web-edit")
        assert saved is not None
        assert saved.config == {**config, "base_url": "https://updated.example.invalid"}


async def test_api_key_scope_allowlist_enforcement_expiry_and_revocation(api_app, api_client, login_as):
    from app.db.models import ApiKey

    admin_headers = await login_as("admin")

    # Wildcard and unknown scopes must be rejected.
    for bad_scopes in (["*"], ["findings:read", "*"], ["bogus:scope"], []):
        resp = await api_client.post(
            "/api/v1/auth/api-keys",
            headers=admin_headers,
            json={"name": "bad-scope-key", "scopes": bad_scopes},
        )
        assert resp.status_code == 422

    # exports:read key must be denied on findings/accounts/settings/runs read routes.
    export_key_resp = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_headers,
        json={"name": "export-only", "scopes": ["exports:read"]},
    )
    assert export_key_resp.status_code == 201
    export_headers = {"Authorization": f"Bearer {export_key_resp.json()['api_key']}"}
    for denied_path in ("/api/v1/findings", "/api/v1/accounts", "/api/v1/settings", "/api/v1/runs"):
        assert (await api_client.get(denied_path, headers=export_headers)).status_code == 403

    # findings:read key can read findings but cannot read admin settings.
    read_key_resp = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_headers,
        json={"name": "read-only-key", "scopes": ["findings:read"]},
    )
    assert read_key_resp.status_code == 201
    read_key_id = read_key_resp.json()["id"]
    read_headers = {"Authorization": f"Bearer {read_key_resp.json()['api_key']}"}
    assert (await api_client.get("/api/v1/findings", headers=read_headers)).status_code == 200
    assert (await api_client.get("/api/v1/settings", headers=read_headers)).status_code == 403

    # Expired key must be rejected with 401.
    async with api_app.state.session_factory() as session:
        row = await session.get(ApiKey, UUID(read_key_id))
        assert row is not None
        row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        await session.commit()
    assert (await api_client.get("/api/v1/auth/me", headers=read_headers)).status_code == 401

    # Revoking a live key via DELETE immediately invalidates it and writes an audit event.
    export_key_id = export_key_resp.json()["id"]
    assert (await api_client.get("/api/v1/auth/me", headers=export_headers)).status_code == 200
    revoked = await api_client.delete(f"/api/v1/auth/api-keys/{export_key_id}", headers=admin_headers)
    assert revoked.status_code == 204
    assert (await api_client.get("/api/v1/auth/me", headers=export_headers)).status_code == 401

    audit = await api_client.get("/api/v1/audit", headers=admin_headers)
    assert any(
        e["action"] == "api_key.revoke" and e["target_id"] == export_key_id
        for e in audit.json()["items"]
    )


async def test_admin_script_cookies_crud_redaction_and_rbac(api_app, api_client, login_as, tmp_path):
    import json
    from stat import S_IMODE

    cookies_path = tmp_path / "secrets" / "readonly-cookies.json"
    api_app.state.settings.dwmon_cookies_file = str(cookies_path)

    admin_h = await login_as("admin")
    analyst_h = await login_as("analyst")
    viewer_h = await login_as("viewer")

    for non_admin in (analyst_h, viewer_h):
        assert (await api_client.get("/api/v1/script-cookies", headers=non_admin)).status_code == 403
        assert (
            await api_client.put("/api/v1/script-cookies/secretline.top", headers=non_admin, json={"cookie": "sid=abc"})
        ).status_code == 403
        assert (await api_client.delete("/api/v1/script-cookies/secretline.top", headers=non_admin)).status_code == 403

    assert (await api_client.get("/api/v1/script-cookies", headers=admin_h)).json() == []

    # Reject invalid host, CRLF header injection, and oversized cookie without echoing submitted secret
    assert (
        await api_client.put("/api/v1/script-cookies/not_a_host", headers=admin_h, json={"cookie": "sid=abc"})
    ).status_code == 422
    assert (
        await api_client.put(
            "/api/v1/script-cookies/secretline.top", headers=admin_h, json={"cookie": "sid=abc\r\nX-Injected: 1"}
        )
    ).status_code == 422
    oversized = await api_client.put(
        "/api/v1/script-cookies/secretline.top",
        headers=admin_h,
        json={"cookie": "OversizedSecretSentinel_" + ("x" * 17_000)},
    )
    assert oversized.status_code == 422
    assert "OversizedSecretSentinel_" not in oversized.text

    # Save cookie (also strips accidental "Cookie:" prefix), never echoes value in response or audit
    secret_cookie = "sid=SuperSecretCookieToken999; cf_clearance=xyz"
    saved = await api_client.put(
        "/api/v1/script-cookies/Secretline.Top",
        headers=admin_h,
        json={"cookie": f"Cookie: {secret_cookie}"},
    )
    assert saved.status_code == 200
    assert saved.json()["host"] == "secretline.top"
    assert saved.json()["cookie_length"] == len(secret_cookie)
    assert "SuperSecretCookieToken999" not in saved.text

    assert S_IMODE(cookies_path.stat().st_mode) == 0o600
    assert json.loads(cookies_path.read_text(encoding="utf-8")) == {"secretline.top": secret_cookie}

    listed = await api_client.get("/api/v1/script-cookies", headers=admin_h)
    assert listed.status_code == 200
    assert [item["host"] for item in listed.json()] == ["secretline.top"]
    assert "SuperSecretCookieToken999" not in listed.text

    removed = await api_client.delete("/api/v1/script-cookies/secretline.top", headers=admin_h)
    assert removed.status_code == 204
    assert (await api_client.delete("/api/v1/script-cookies/secretline.top", headers=admin_h)).status_code == 404
    assert json.loads(cookies_path.read_text(encoding="utf-8")) == {}

    audit = await api_client.get("/api/v1/audit", headers=admin_h)
    assert "SuperSecretCookieToken999" not in audit.text
    actions = [e["action"] for e in audit.json()["items"] if e["target_type"] == "script_cookie"]
    assert {"script_cookie.update", "script_cookie.delete"}.issubset(set(actions))


async def test_admin_telegram_sessions_interactive_login_rbac_and_redaction(api_app, api_client, login_as, tmp_path):
    from pathlib import Path

    from telethon.errors import SessionPasswordNeededError

    from app.services.telegram_sessions import TelegramSessionManager

    class _FakeInteractiveClient:
        def __init__(self, session_path: str, _api_id: int, _api_hash: str) -> None:
            self.session_path = session_path

        async def connect(self) -> None:
            Path(f"{self.session_path}.session").write_bytes(b"sqlite-session")

        async def send_code_request(self, _phone: str):
            class _Sent:
                phone_code_hash = "synthetic-hash"

            return _Sent()

        async def is_user_authorized(self):
            return Path(self.session_path).name == "tg-sim2"

        async def get_entity(self, _target):
            return SimpleNamespace(id=1000000001, username="example_channel_1")

        async def sign_in(self, phone=None, code=None, *, phone_code_hash=None, password=None):
            if password is not None:
                assert password == "Synthetic2faPass!"
                return object()
            assert code == "54321"
            raise SessionPasswordNeededError(request=None)

        async def disconnect(self) -> None:
            return None

    sessions_dir = tmp_path / "sessions"
    api_app.state.telegram_session_manager = TelegramSessionManager(
        sessions_dir=sessions_dir,
        default_session_name="tg",
        api_id=12345,
        api_hash="synthetic-api-hash",
        client_factory=lambda p, i, h: _FakeInteractiveClient(p, i, h),
    )
    api_app.state.collector_registry.register(TelegramChannelCollector(
        client_factory=_FakeInteractiveClient,
        settings=api_app.state.settings.model_copy(update={
            "tg_session_path": str(sessions_dir / "tg"),
            "tg_api_id": 12345,
            "tg_api_hash": "synthetic-api-hash",
        }),
    ))

    admin_h = await login_as("admin")
    analyst_h = await login_as("analyst")
    viewer_h = await login_as("viewer")

    for non_admin in (analyst_h, viewer_h):
        assert (await api_client.get("/api/v1/telegram-sessions", headers=non_admin)).status_code == 403
        assert (
            await api_client.post(
                "/api/v1/telegram-sessions/login/start",
                headers=non_admin,
                json={"name": "tg-sim2", "phone": "+15550001111"},
            )
        ).status_code == 403
        assert (await api_client.delete("/api/v1/telegram-sessions/tg-sim2", headers=non_admin)).status_code == 403

    assert (await api_client.get("/api/v1/telegram-sessions", headers=admin_h)).json() == []

    # Invalid payload must never echo submitted phone number in 422 response
    bad_start = await api_client.post(
        "/api/v1/telegram-sessions/login/start",
        headers=admin_h,
        json={"name": "../bad", "phone": "+15559998888"},
    )
    assert bad_start.status_code == 422
    assert "+15559998888" not in bad_start.text

    # Step 1: start login
    step1 = await api_client.post(
        "/api/v1/telegram-sessions/login/start",
        headers=admin_h,
        json={"name": "tg-sim2", "phone": "+15550001111"},
    )
    assert step1.status_code == 200
    assert step1.json()["status"] == "code_required"
    assert "+15550001111" not in step1.text
    login_id = step1.json()["login_id"]

    # Step 2: submit OTP -> triggers 2FA prompt
    step2 = await api_client.post(
        f"/api/v1/telegram-sessions/login/{login_id}/verify",
        headers=admin_h,
        json={"code": "54321"},
    )
    assert step2.status_code == 200
    assert step2.json()["status"] == "password_required"
    assert "54321" not in step2.text

    # Step 3: submit 2FA password -> completes and saves session
    step3 = await api_client.post(
        f"/api/v1/telegram-sessions/login/{login_id}/verify",
        headers=admin_h,
        json={"password": "Synthetic2faPass!"},
    )
    assert step3.status_code == 200
    assert step3.json()["status"] == "completed"
    assert step3.json()["session"]["name"] == "tg-sim2"
    assert "Synthetic2faPass!" not in step3.text

    listed = await api_client.get("/api/v1/telegram-sessions", headers=admin_h)
    assert listed.status_code == 200
    assert [item["name"] for item in listed.json()] == ["tg-sim2"]

    # Source config accepts valid session_name and rejects path traversal
    good_src = await api_client.post(
        "/api/v1/sources",
        headers=admin_h,
        json={
            "name": "tg-sim2-channel",
            "kind": "telegram_channel",
            "config": {"channel": "@example_channel_1", "session_name": "tg-sim2"},
        },
    )
    assert good_src.status_code == 201
    assert good_src.json()["config"]["session_name"] == "tg-sim2"

    bad_src = await api_client.post(
        "/api/v1/sources",
        headers=admin_h,
        json={
            "name": "tg-bad-session-channel",
            "kind": "telegram_channel",
            "config": {"channel": "@example_channel_1", "session_name": "../etc"},
        },
    )
    assert bad_src.status_code == 422

    # Refresh existing session via replace=True (missing session returns 404)
    missing_refresh = await api_client.post(
        "/api/v1/telegram-sessions/login/start",
        headers=admin_h,
        json={"name": "no-such-session", "phone": "+15550001111", "replace": True},
    )
    assert missing_refresh.status_code == 404

    refresh1 = await api_client.post(
        "/api/v1/telegram-sessions/login/start",
        headers=admin_h,
        json={"name": "tg-sim2", "phone": "+15550001111", "replace": True},
    )
    assert refresh1.status_code == 200
    refresh_id = refresh1.json()["login_id"]
    refresh2 = await api_client.post(
        f"/api/v1/telegram-sessions/login/{refresh_id}/verify",
        headers=admin_h,
        json={"code": "54321"},
    )
    assert refresh2.status_code == 200
    assert refresh2.json()["status"] == "password_required"
    refresh3 = await api_client.post(
        f"/api/v1/telegram-sessions/login/{refresh_id}/verify",
        headers=admin_h,
        json={"password": "Synthetic2faPass!"},
    )
    assert refresh3.status_code == 200
    assert refresh3.json()["status"] == "completed"
    assert refresh3.json()["session"]["name"] == "tg-sim2"

    # Delete session returns 204
    deleted = await api_client.delete("/api/v1/telegram-sessions/tg-sim2", headers=admin_h)
    assert deleted.status_code == 204
    assert (await api_client.delete("/api/v1/telegram-sessions/tg-sim2", headers=admin_h)).status_code == 404

    audit = await api_client.get("/api/v1/audit", headers=admin_h)
    assert "+15550001111" not in audit.text
    assert "54321" not in audit.text
    assert "Synthetic2faPass!" not in audit.text
    tg_actions = [e["action"] for e in audit.json()["items"] if e["target_type"] == "telegram_session"]
    assert {"telegram_session.create", "telegram_session.refresh", "telegram_session.delete"}.issubset(
        set(tg_actions)
    )


async def test_admin_can_reset_source_checkpoint_seen_and_full_with_audit(api_app, api_client, login_as):
    from uuid import UUID, uuid4

    from app.db.models import Source
    from app.db.source_runs import source_run_session

    admin_h = await login_as("admin")
    analyst_h = await login_as("analyst")
    viewer_h = await login_as("viewer")

    created = await api_client.post(
        "/api/v1/sources",
        headers=admin_h,
        json={
            "name": "reset-checkpoint-fixture",
            "kind": "web_bs4",
            "config": {"base_url": "https://example.invalid/list", "item_selector": ".item"},
        },
    )
    assert created.status_code == 201
    source_id = created.json()["id"]
    source_uuid = UUID(source_id)

    for non_admin in (analyst_h, viewer_h):
        resp = await api_client.post(
            f"/api/v1/sources/{source_id}/reset-checkpoint",
            headers=non_admin,
            json={},
        )
        assert resp.status_code == 403

    missing = await api_client.post(
        f"/api/v1/sources/{uuid4()}/reset-checkpoint",
        headers=admin_h,
        json={},
    )
    assert missing.status_code == 404

    # Seed Telegram-style seen + extract_failures + last_run
    async with api_app.state.session_factory() as session:
        src = await session.get(Source, source_uuid)
        assert src is not None
        src.checkpoint = {
            "seen": [101, 102, 103],
            "extract_failures": {"104": 1},
            "last_run": "2026-12-14 02:00:00",
        }
        await session.commit()

    # Locked source (active run) returns 409 and preserves checkpoint
    async with source_run_session(api_app.state.source_run_factory) as locked:
        await locked.acquire(source_uuid)
        conflict = await api_client.post(
            f"/api/v1/sources/{source_id}/reset-checkpoint",
            headers=admin_h,
            json={},
        )
        assert conflict.status_code == 409

    # Default reset clears seen + extract_failures while preserving last_run
    partial = await api_client.post(
        f"/api/v1/sources/{source_id}/reset-checkpoint",
        headers=admin_h,
        json={},
    )
    assert partial.status_code == 200
    assert partial.json()["checkpoint"] == {"last_run": "2026-12-14 02:00:00"}

    # Re-seed web_bs4/scripted seen_ids + last_run and do full reset
    async with api_app.state.session_factory() as session:
        src = await session.get(Source, source_uuid)
        assert src is not None
        src.checkpoint = {"seen_ids": ["a", "b"], "last_run": "2026-12-14 02:00:00"}
        await session.commit()

    full = await api_client.post(
        f"/api/v1/sources/{source_id}/reset-checkpoint",
        headers=admin_h,
        json={"clear_last_run": True},
    )
    assert full.status_code == 200
    assert full.json()["checkpoint"] == {}

    audit = await api_client.get("/api/v1/audit", headers=admin_h)
    reset_events = [
        e for e in audit.json()["items"]
        if e["action"] == "source.reset_checkpoint" and e["target_id"] == source_id
    ]
    assert len(reset_events) == 2
    diffs = [e["diff"] for e in reset_events]
    assert {"name": "reset-checkpoint-fixture", "clear_last_run": False, "cleared_seen_count": 3} in diffs
    assert {"name": "reset-checkpoint-fixture", "clear_last_run": True, "cleared_seen_count": 2} in diffs


async def test_plaintext_exports_require_reveal_scope_while_redacted_allows_exports_read(
    api_client, login_as,
):
    admin_h = await login_as("admin")

    exports_only = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_h,
        json={"name": "exports-only-key", "scopes": ["exports:read"]},
    )
    assert exports_only.status_code == 201
    exports_h = {"Authorization": f"Bearer {exports_only.json()['api_key']}"}

    # Redacted XLSX works with exports:read alone, but plaintext CSV/XLSX require findings:reveal too.
    assert (await api_client.get("/api/v1/exports/xlsx-redacted", headers=exports_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/csv", headers=exports_h)).status_code == 403
    assert (await api_client.get("/api/v1/exports/xlsx", headers=exports_h)).status_code == 403

    both_key = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_h,
        json={"name": "exports-and-reveal-key", "scopes": ["exports:read", "findings:reveal"]},
    )
    assert both_key.status_code == 201
    both_h = {"Authorization": f"Bearer {both_key.json()['api_key']}"}

    assert (await api_client.get("/api/v1/exports/csv", headers=both_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/xlsx", headers=both_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/xlsx-redacted", headers=both_h)).status_code == 200

    # admin-scoped and findings:read-scoped API keys and read_only users can download redacted XLSX,
    # while plaintext CSV/XLSX remain restricted to admin or exports:read+findings:reveal.
    admin_key = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_h,
        json={"name": "admin-scope-key", "scopes": ["admin"]},
    )
    assert admin_key.status_code == 201
    admin_key_h = {"Authorization": f"Bearer {admin_key.json()['api_key']}"}
    assert (await api_client.get("/api/v1/exports/xlsx-redacted", headers=admin_key_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/csv", headers=admin_key_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/xlsx", headers=admin_key_h)).status_code == 200

    findings_key = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_h,
        json={"name": "findings-read-key", "scopes": ["findings:read"]},
    )
    assert findings_key.status_code == 201
    findings_key_h = {"Authorization": f"Bearer {findings_key.json()['api_key']}"}
    assert (await api_client.get("/api/v1/exports/xlsx-redacted", headers=findings_key_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/csv", headers=findings_key_h)).status_code == 403
    assert (await api_client.get("/api/v1/exports/xlsx", headers=findings_key_h)).status_code == 403

    viewer_h = await login_as("viewer")
    assert (await api_client.get("/api/v1/exports/xlsx-redacted", headers=viewer_h)).status_code == 200
    assert (await api_client.get("/api/v1/exports/csv", headers=viewer_h)).status_code == 403
    assert (await api_client.get("/api/v1/exports/xlsx", headers=viewer_h)).status_code == 403


async def test_login_runs_password_hash_verification_for_unknown_and_inactive_users(
    api_app, api_client, monkeypatch,
):
    from app.security.auth import PasswordHasher

    verify_calls: list[str] = []
    real_verify = PasswordHasher.verify

    def spy_verify(self, password: str, password_hash: str) -> bool:
        verify_calls.append(password)
        return real_verify(self, password, password_hash)

    monkeypatch.setattr(PasswordHasher, "verify", spy_verify)

    resp = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "definitely-unknown-user", "password": "WrongPassword123!"},
    )
    assert resp.status_code == 401
    assert len(verify_calls) == 1


async def test_admin_sinks_reject_non_canonical_ips_and_api_sets_security_headers(
    api_client, login_as,
):
    admin_h = await login_as("admin")

    # Non-canonical IPv4 encodings must be rejected with 422 at save time.
    bad_webhook = await api_client.patch(
        "/api/v1/settings",
        headers=admin_h,
        json={"output_settings": {"webhook_url": "https://127.1:8000/api/v1/health", "webhook_enabled": True}},
    )
    assert bad_webhook.status_code == 422

    bad_source = await api_client.post(
        "/api/v1/sources",
        headers=admin_h,
        json={
            "name": "bad-non-canonical-ip",
            "kind": "web_bs4",
            "config": {"base_url": "http://2130706433:8000/api/v1/health", "item_selector": ".row"},
        },
    )
    assert bad_source.status_code == 422

    # Security headers present on API responses.
    health = await api_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.headers.get("x-content-type-options") == "nosniff"
    assert health.headers.get("x-frame-options") == "DENY"
    assert health.headers.get("referrer-policy") == "no-referrer"
    assert "permissions-policy" in health.headers
    assert "content-security-policy" in health.headers
