from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.db.models import Account, Finding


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
