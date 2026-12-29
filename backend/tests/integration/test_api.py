import io

import openpyxl
from httpx import AsyncClient


async def test_health_and_auth_rbac_redaction_and_triage(api_client: AsyncClient) -> None:
    health = await api_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Unauthenticated access blocked
    assert (await api_client.get("/api/v1/findings")).status_code == 401

    # Login as viewer & admin
    v_resp = await api_client.post("/api/v1/auth/login", json={"username": "viewer", "password": "ViewerPass123!"})
    assert v_resp.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {v_resp.json()['access_token']}"}

    a_resp = await api_client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    assert a_resp.status_code == 200
    admin_headers = {"Authorization": f"Bearer {a_resp.json()['access_token']}"}

    # Viewer can read findings, but plaintext password NEVER appears
    list_resp = await api_client.get("/api/v1/findings", headers=viewer_headers)
    assert list_resp.status_code == 200
    body_text = list_resp.text
    assert "UltraSecret99!" not in body_text
    assert "Ult***********" in body_text
    finding_id = list_resp.json()["items"][0]["id"]

    # Viewer cannot reveal, mutate, or access audit logs
    assert (await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=viewer_headers)).status_code == 403
    assert (
        await api_client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"admin_notes": "nope"},
            headers=viewer_headers,
        )
    ).status_code == 403
    assert (await api_client.get("/api/v1/audit", headers=viewer_headers)).status_code == 403

    # Admin reveal returns plaintext AND logs audit event
    rev = await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=admin_headers)
    assert rev.status_code == 200
    assert rev.json()["password"] == "UltraSecret99!"

    # Admin updates status + notes
    upd = await api_client.patch(
        f"/api/v1/findings/{finding_id}",
        json={"verification_status": "remediated", "severity": "p2", "admin_notes": "Reset in ADFS"},
        headers=admin_headers,
    )
    assert upd.status_code == 200
    assert upd.json()["admin_notes"] == "Reset in ADFS"

    # Admin soft-deletes & restores
    del_resp = await api_client.request(
        "DELETE",
        f"/api/v1/findings/{finding_id}",
        json={"reason": "Confirmed test fixture"},
        headers=admin_headers,
    )
    assert del_resp.status_code == 200
    assert (await api_client.get("/api/v1/findings", headers=admin_headers)).json()["total"] == 0

    rest = await api_client.post(f"/api/v1/findings/{finding_id}/restore", headers=admin_headers)
    assert rest.status_code == 200
    assert (await api_client.get("/api/v1/findings", headers=admin_headers)).json()["total"] == 1

    # Accounts endpoint works and never leaks plaintext
    accs = await api_client.get("/api/v1/accounts", headers=viewer_headers)
    assert accs.status_code == 200
    assert accs.json()["total"] == 1
    assert "UltraSecret99!" not in accs.text

    # Exports
    red_xlsx = await api_client.get("/api/v1/exports/xlsx-redacted", headers=admin_headers)
    assert red_xlsx.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(red_xlsx.content), read_only=True)
    assert wb.sheetnames == ["Leaked", "No Password or Garbage", "Third-Party"]

    # Audit log contains reveal, update, soft_delete, restore
    audit = await api_client.get("/api/v1/audit", headers=admin_headers)
    assert audit.status_code == 200
    actions = {e["action"] for e in audit.json()["items"]}
    assert {"password.reveal", "finding.update_status", "finding.soft_delete", "finding.restore"}.issubset(actions)

    # API key auth works
    key_resp = await api_client.post(
        "/api/v1/auth/api-keys",
        json={"name": "siem", "scopes": ["findings:read"]},
        headers=admin_headers,
    )
    assert key_resp.status_code == 201
    api_key = key_resp.json()["api_key"]
    assert (await api_client.get("/api/v1/findings", headers={"Authorization": f"Bearer {api_key}"})).status_code == 200


async def test_filtered_findings_keep_total_when_offset_is_past_last_row(api_client, login_as):
    headers = await login_as("viewer")
    params = {"username": "ALICE@MONITORED.EXAMPLE", "severity": "p1_candidate", "limit": 1}
    first = await api_client.get("/api/v1/findings", params=params, headers=headers)
    assert first.status_code == 200
    assert first.json()["total"] == 1
    assert [row["username"] for row in first.json()["items"]] == ["alice@monitored.example"]

    # Pagination metadata still describes the full filtered result when the page is empty.
    empty = await api_client.get("/api/v1/findings", params={**params, "offset": 1}, headers=headers)
    assert empty.json() == {"items": [], "total": 1, "limit": 1, "offset": 1}

    other = await api_client.get("/api/v1/findings", params={**params, "severity": "p3"}, headers=headers)
    assert other.json()["total"] == 0


async def test_deleted_finding_preserves_original_reason_and_audit(api_client, login_as):
    headers = await login_as("admin")
    findings = await api_client.get("/api/v1/findings", headers=headers)
    finding_id = findings.json()["items"][0]["id"]
    url = f"/api/v1/findings/{finding_id}"

    invalid = await api_client.request("DELETE", url, headers=headers, json={"reason": "   "})
    assert invalid.status_code == 422
    assert (await api_client.get("/api/v1/findings", headers=headers)).json()["total"] == 1

    # A retried delete must preserve the original triage reason and audit entry.
    for reason in ("  Synthetic triage reason  ", "Replacement reason"):
        deleted = await api_client.request("DELETE", url, headers=headers, json={"reason": reason})
        assert deleted.status_code == 200
        assert deleted.json()["deleted_at"] is not None
        assert deleted.json()["delete_reason"] == "Synthetic triage reason"

    listed = await api_client.get("/api/v1/findings?include_deleted=true", headers=headers)
    assert [row["id"] for row in listed.json()["items"]] == [finding_id]
    audit = await api_client.get("/api/v1/audit", headers=headers)
    deletes = [event for event in audit.json()["items"] if event["action"] == "finding.soft_delete"]
    assert [(event["actor"], event["target_id"], event["diff"]) for event in deletes] == [
        ("admin", finding_id, {"reason": "Synthetic triage reason"}),
    ]


async def test_analyst_reveal_is_audited_without_password_in_diff(api_client, login_as):
    analyst = await login_as("analyst")
    admin = await login_as("admin")
    findings = (await api_client.get("/api/v1/findings", headers=analyst)).json()["items"]
    finding_id = findings[0]["id"]

    reveal = await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=analyst)
    assert reveal.status_code == 200
    assert reveal.json()["password"] == "UltraSecret99!"

    audit = await api_client.get("/api/v1/audit", headers=admin)
    events = [event for event in audit.json()["items"] if event["target_id"] == finding_id]
    assert [(event["actor"], event["action"], event["target_id"]) for event in events] == [
        ("analyst", "password.reveal", finding_id),
    ]
    assert "UltraSecret99!" not in audit.text


async def test_api_key_list_omits_key_and_fingerprint(api_client, login_as):
    headers = await login_as("admin")
    created = await api_client.post(
        "/api/v1/auth/api-keys", headers=headers, json={"name": "fixture-reader", "scopes": ["findings:read"]}
    )
    assert created.status_code == 201
    issued = created.json()
    listed = await api_client.get("/api/v1/auth/api-keys", headers=headers)
    assert listed.status_code == 200
    key, = listed.json()
    assert key["id"] == issued["id"]
    assert key["scopes"] == ["findings:read"]
    assert "api_key" not in key
    assert "key_hash" not in key
    assert issued["api_key"] not in listed.text


async def test_findings_read_key_cannot_reveal_password(api_client, login_as):
    # Issue the key as an admin so the test isolates what the key's scope permits.
    admin = await login_as("admin")
    created = await api_client.post(
        "/api/v1/auth/api-keys", headers=admin, json={"name": "fixture-reader", "scopes": ["findings:read"]}
    )
    assert created.status_code == 201
    reader = {"Authorization": f"Bearer {created.json()['api_key']}"}
    listed = await api_client.get("/api/v1/findings", headers=reader)
    assert listed.status_code == 200
    finding_id = listed.json()["items"][0]["id"]

    rejected = await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=reader)
    assert rejected.status_code == 403


async def test_findings_reveal_key_can_reveal_password(api_client, api_app, login_as):
    from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
    from app.security.auth import JwtTokenProvider, PasswordHasher
    from app.services.auth_service import AuthService

    admin = await login_as("admin")
    created = await api_client.post(
        "/api/v1/auth/api-keys", headers=admin, json={"name": "fixture-revealer", "scopes": ["findings:reveal"]}
    )
    assert created.status_code == 201
    revealer = {"Authorization": f"Bearer {created.json()['api_key']}"}
    listed = await api_client.get("/api/v1/findings", headers=revealer)
    assert listed.status_code == 200
    finding_id = listed.json()["items"][0]["id"]

    revealed = await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=revealer)
    assert revealed.status_code == 200
    assert revealed.json()["password"] == "UltraSecret99!"

    # A reveal-scoped key still cannot export or perform admin mutations without matching scope.
    assert (await api_client.get("/api/v1/exports/csv", headers=revealer)).status_code == 403
    assert (await api_client.get("/api/v1/audit", headers=revealer)).status_code == 403

    # A read_only viewer user with a reveal-scoped API key is still blocked by RBAC role check.
    async with api_app.state.session_factory() as session:
        user_repo = SqlAlchemyUserRepository(session)
        viewer_user = await user_repo.get_by_username("viewer")
        assert viewer_user is not None
        auth = AuthService(
            users=user_repo,
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(api_app.state.settings.dwmon_jwt_secret),
        )
        viewer_key, _ = await auth.create_api_key(viewer_user.id, "viewer-revealer", ["findings:reveal"])
        await session.commit()

    viewer_headers = {"Authorization": f"Bearer {viewer_key}"}
    assert (await api_client.post(f"/api/v1/findings/{finding_id}/reveal", headers=viewer_headers)).status_code == 403


async def test_admin_cannot_revoke_another_admins_api_key(api_client, api_app, login_as):
    from app.domain.enums import Role
    from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
    from app.security.auth import JwtTokenProvider, PasswordHasher
    from app.services.auth_service import AuthService

    admin = await login_as("admin")
    async with api_app.state.session_factory() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(api_app.state.settings.dwmon_jwt_secret),
        )
        await auth.create_user("admin2", "AdminTwoPass123!", Role.ADMIN)
        await session.commit()

    login2 = await api_client.post("/api/v1/auth/login", json={"username": "admin2", "password": "AdminTwoPass123!"})
    assert login2.status_code == 200
    admin2 = {"Authorization": f"Bearer {login2.json()['access_token']}"}

    created = await api_client.post(
        "/api/v1/auth/api-keys", headers=admin2, json={"name": "admin2-key", "scopes": ["findings:read"]}
    )
    assert created.status_code == 201
    key_id = created.json()["id"]

    # Another admin must not be able to delete a key they do not own.
    cross_delete = await api_client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=admin)
    assert cross_delete.status_code == 404

    listed = await api_client.get("/api/v1/auth/api-keys", headers=admin2)
    assert listed.status_code == 200
    assert [row["id"] for row in listed.json()] == [key_id]

    own_delete = await api_client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=admin2)
    assert own_delete.status_code == 204


async def test_manual_findings_create_classifies_encrypts_enriches_and_enforces_rbac(
    api_client, api_app, login_as
):
    class _StubHibp:
        async def lookup_password(self, plaintext: str) -> int | None:
            return 33 if plaintext == "ManualSecret99!" else 0

    api_app.state.hibp_enricher = _StubHibp()

    viewer = await login_as("viewer")
    denied = await api_client.post(
        "/api/v1/findings/manual",
        headers=viewer,
        json={"items": [{"domain": "monitored.example", "username": "x@monitored.example"}]},
    )
    assert denied.status_code == 403

    analyst = await login_as("analyst")
    empty = await api_client.post("/api/v1/findings/manual", headers=analyst, json={"items": []})
    assert empty.status_code == 422

    resp = await api_client.post(
        "/api/v1/findings/manual",
        headers=analyst,
        json={
            "items": [
                {
                    "domain": "https://portal.monitored.example/login",
                    "username": "manual.user@monitored.example",
                    "password": "ManualSecret99!",
                    "source_label": "OathNet: credential leak",
                    "occurred_date": "2026-08-01",
                    "breach_name": "example-breach.invalid",
                    "admin_notes": "Added from offline note",
                },
                {
                    "domain": "https://portal.monitored.example/login",
                    "username": "manual.user@monitored.example",
                    "password": "ManualSecret99!",
                    "source_label": "OathNet: credential leak",
                    "occurred_date": "2026-08-01",
                },
                {
                    "domain": "thirdparty.invalid",
                    "username": "manual.user@monitored.example",
                    "password": "abc***",
                },
            ]
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["created_count"] == 2
    assert body["duplicate_count"] == 1
    assert body["rejected_count"] == 0
    assert len(body["findings"]) == 2
    assert "ManualSecret99!" not in resp.text

    first = body["findings"][0]
    assert first["domain"] == "portal.monitored.example"
    assert first["identity_class"] == "company_email"
    assert first["password_status"] == "leaked"
    assert first["severity"] == "p1_candidate"
    assert first["hibp_pwned_count"] == 33
    assert first["admin_notes"] == "Added from offline note"

    revealed = await api_client.post(f"/api/v1/findings/{first['id']}/reveal", headers=analyst)
    assert revealed.status_code == 200
    assert revealed.json()["password"] == "ManualSecret99!"

