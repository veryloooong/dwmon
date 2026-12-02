import io

import openpyxl
import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.db.models import Account, Base, Finding
from app.db.session import create_engine_and_sessionmaker
from app.domain.classifiers import build_dedupe_key, mask_password, password_sha256_prefix
from app.domain.enums import IdentityClass, PasswordStatus, Role, Severity, VerificationStatus
from app.main import create_app
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService


@pytest.fixture
async def api_client():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    fernet_key = Fernet.generate_key().decode()
    settings = Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        dwmon_encryption_key=fernet_key,
        dwmon_jwt_secret="integration-test-jwt-secret-key-32b!",
    )
    app = create_app(settings=settings, session_factory=factory)

    async with factory() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(settings.dwmon_jwt_secret),
        )
        await auth.create_user("admin", "AdminPass123!", Role.ADMIN)
        await auth.create_user("viewer", "ViewerPass123!", Role.READ_ONLY)

        cipher = FernetPasswordCipher(fernet_key)
        acc = Account(
            username_lower="alice@monitored.example",
            display_username="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            finding_count=1,
            highest_severity=Severity.P1_CANDIDATE.value,
        )
        session.add(acc)
        await session.flush()

        finding = Finding(
            dedupe_key=build_dedupe_key("alice@monitored.example", "UltraSecret99!", "identity.monitored.example", None, "OathNet: stealer log"),
            account_id=acc.id,
            domain="identity.monitored.example",
            login_host="identity.monitored.example",
            source_url="https://identity.monitored.example/adfs/ls",
            username="alice@monitored.example",
            username_lower="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            password_status=PasswordStatus.LEAKED.value,
            password_length=14,
            password_masked=mask_password("UltraSecret99!"),
            password_encrypted=cipher.encrypt("UltraSecret99!"),
            password_sha256_prefix=password_sha256_prefix("UltraSecret99!"),
            source_label="OathNet: stealer log",
            verification_status=VerificationStatus.UNVERIFIED.value,
            severity=Severity.P1_CANDIDATE.value,
            admin_notes=None,
        )
        session.add(finding)
        await session.commit()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

    await engine.dispose()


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
    assert {"reveal_password", "update_status", "soft_delete", "restore_finding"}.issubset(actions)

    # API key auth works
    key_resp = await api_client.post(
        "/api/v1/auth/api-keys",
        json={"name": "siem", "scopes": ["findings:read"]},
        headers=admin_headers,
    )
    assert key_resp.status_code == 201
    api_key = key_resp.json()["api_key"]
    assert (await api_client.get("/api/v1/findings", headers={"Authorization": f"Bearer {api_key}"})).status_code == 200
