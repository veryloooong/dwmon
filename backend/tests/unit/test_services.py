import csv
import io
from pathlib import Path
from secrets import token_hex

import openpyxl
import pytest
from cryptography.fernet import Fernet

from app.db.models import Base
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import IdentityClass, Role, Severity, VerificationStatus
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyApiKeyRepository,
    SqlAlchemyArtifactRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemyUserRepository,
)
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService
from app.services.export_service import ExportRowLimitExceededError, ExportService
from app.services.migration_service import MigrationService
from app.services.reclassify_service import ReclassifyService
from app.services.triage_service import TriageService


@pytest.fixture
async def db_session():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as session:
        yield session
    await engine.dispose()


def _write_sample_csv(path: Path) -> None:
    rows = [
        {
            "domain": "identity.monitored.example",
            "username": "alice@monitored.example",
            "password": "StrongPassword123!",
            "date": "2026-11-20",
            "source": "OathNet: stealer log",
            "validity": "unknown",
            "notes": (
                "OathNet manual HTML extract: monitored.example; file oathnet_identity_monitored_example.html; "
                "URL https://identity.monitored.example/adfs/ls; stolen 2026-11-20; discovered 2026-11-21; "
                "victim hash abcdef123456; host identity.monitored.example; email domain monitored.example; "
                "Monitored company-domain account; plaintext in stealer log; "
                "HIBP Pwned Passwords: seen 120 times; not validated; no login test performed"
            ),
        },
        {
            "domain": "VieCoi.vn/dang-ky.html",
            "username": "alice@monitored.example",
            "password": "5f4dcc3b5aa765d61d8327deb882cf99",
            "date": "",
            "source": "Secretline: ulp dump",
            "validity": "unknown",
            "notes": (
                "Secretline ULP dump _10.000.054___Free___Url_Login_Pass_.txt; host viecoi.vn; "
                "email domain monitored.example; Monitored company-domain account; "
                "censored or hash-like value in dump; retrieved 2026-11-25; not validated; no login test performed"
            ),
        },
        {
            "domain": "monitored.example",
            "username": "bob@monitored.example",
            "password": "",
            "date": "2020-01-12",
            "source": "IntelX: Adobe 2013 breach",
            "validity": "unknown",
            "notes": "IntelX leaks.public.general; Adobe October 2013.txt; systemid 2947abbf; no password value in this record",
        },
        {
            "domain": "license.monitored.example",
            "username": "partner@vendor.test",
            "password": "PartnerSecret99",
            "date": "2026-10-01",
            "source": "OathNet: stealer log",
            "validity": "unknown",
            "notes": "URL https://license.monitored.example/login; not validated; no login test performed",
        },
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["domain", "username", "password", "date", "source", "validity", "notes"]
        )
        writer.writeheader()
        writer.writerows(rows)


async def test_auth_service_user_and_api_key(db_session) -> None:
    svc = AuthService(
        users=SqlAlchemyUserRepository(db_session),
        api_keys=SqlAlchemyApiKeyRepository(db_session),
        hasher=PasswordHasher(),
        jwt_provider=JwtTokenProvider(token_hex(32), expire_minutes=60),
    )
    user = await svc.create_user("sec_admin", "AdminPass!123", Role.ADMIN)
    await db_session.commit()

    token = await svc.authenticate("sec_admin", "AdminPass!123")
    assert token is not None
    assert await svc.authenticate("sec_admin", "wrong") is None

    raw_key, key_row = await svc.create_api_key(user.id, "siem-reader", ["findings:read"])
    await db_session.commit()
    resolved = await svc.verify_api_key(raw_key)
    assert resolved is not None and resolved.id == user.id
    assert key_row.name == "siem-reader"


async def test_auth_service_enforces_min_password_length(db_session) -> None:
    svc = AuthService(
        users=SqlAlchemyUserRepository(db_session),
        api_keys=SqlAlchemyApiKeyRepository(db_session),
        hasher=PasswordHasher(),
        jwt_provider=JwtTokenProvider(token_hex(32), expire_minutes=60),
    )
    with pytest.raises(ValueError, match="at least 8 characters"):
        await svc.create_user("short_admin", "abc", Role.ADMIN)

    valid_user = await svc.create_user("valid_admin", "ValidPass123!", Role.ADMIN)
    await db_session.commit()
    for bad_pw in ("", "short7"):
        with pytest.raises(ValueError, match="at least 8 characters"):
            await svc.update_user(valid_user, password=bad_pw)


def test_cli_create_admin_and_reset_password_enforce_min_password_length(tmp_path: Path, monkeypatch) -> None:
    import asyncio
    import re

    from typer.testing import CliRunner

    from app.cli import app as cli_app
    from app.config import get_settings
    from app.db.models import Base
    from app.db.session import create_engine_and_sessionmaker

    db_file = tmp_path / "cli-auth.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"

    async def _init_db() -> None:
        engine, _factory = create_engine_and_sessionmaker(db_url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(_init_db())

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("DWMON_JWT_SECRET", token_hex(32))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    get_settings.cache_clear()

    def _plain(output: str) -> str:
        clean = re.sub(r"\x1b\[[0-9;]*m", "", output).replace("│", " ")
        return " ".join(clean.split())

    try:
        runner = CliRunner()
        res_create = runner.invoke(cli_app, ["create-admin", "-u", "cli_admin", "-p", "abc"])
        assert res_create.exit_code != 0
        assert "at least 8 characters" in _plain(res_create.output)

        res_ok = runner.invoke(cli_app, ["create-admin", "-u", "cli_admin", "-p", "StrongAdmin1!"])
        assert res_ok.exit_code == 0, res_ok.output

        res_reset = runner.invoke(cli_app, ["reset-password", "-u", "cli_admin", "-p", "abc"], input="abc\n")
        assert res_reset.exit_code != 0
        assert "at least 8 characters" in _plain(res_reset.output)
    finally:
        get_settings.cache_clear()


async def test_migration_triage_reclassify_and_exports(db_session, tmp_path: Path) -> None:
    csv_path = tmp_path / "legacy.csv"
    _write_sample_csv(csv_path)

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    accounts = SqlAlchemyAccountRepository(db_session)
    findings = SqlAlchemyFindingRepository(db_session)
    scope_repo = SqlAlchemyScopeRepository(db_session)
    audit_repo = SqlAlchemyAuditRepository(db_session)

    migrator = MigrationService(
        session=db_session,
        accounts=accounts,
        findings=findings,
        scope_repo=scope_repo,
        cipher=cipher,
    )

    # The preview reports projected insertions. The subsequent import still inserts all four rows.
    dry = await migrator.migrate_csv(csv_path, dry_run=True)
    assert dry.rows_read == 4
    assert dry.inserted == 4
    assert dry.sheet_counts == {"leaked": 1, "partial": 1, "none": 1, "third_party": 1}

    applied = await migrator.migrate_csv(csv_path, dry_run=False)
    await db_session.commit()
    assert applied.inserted == 4

    # Idempotent re-run adds 0 rows
    rerun = await migrator.migrate_csv(csv_path, dry_run=False)
    assert rerun.inserted == 0
    assert rerun.skipped_duplicates == 4

    all_findings, total = await findings.list_findings(
        flt=type("F", (), {
            "domain": None, "username": None, "identity_class": None,
            "password_status": None, "verification_status": None, "severity": None,
            "source_label": None, "include_deleted": False, "limit": 50, "offset": 0,
        })()
    )
    assert total == 4
    # Imported provenance must leave the analyst-only notes field empty.
    assert all(f.admin_notes is None for f in all_findings)

    alice_path_row = next(f for f in all_findings if f.domain == "viecoi.vn")
    assert alice_path_row.source_url == "https://VieCoi.vn/dang-ky.html"

    # Triage: reveal + update + soft delete + restore
    triage = TriageService(session=db_session, findings=findings, audit=audit_repo, cipher=cipher)
    alice_p1 = next(f for f in all_findings if f.domain == "identity.monitored.example")
    revealed = await triage.reveal_password(alice_p1.id, actor="sec_admin")
    assert revealed == "StrongPassword123!"

    updated = await triage.update_finding(
        alice_p1.id,
        actor="sec_admin",
        verification_status=VerificationStatus.VERIFIED_INVALID,
        severity=Severity.P2,
        admin_notes="Checked ADFS logs: password rotated prior to leak",
    )
    assert updated.admin_notes == "Checked ADFS logs: password rotated prior to leak"
    assert updated.verification_status == VerificationStatus.VERIFIED_INVALID.value

    with pytest.raises(ValueError):
        await triage.soft_delete_finding(alice_p1.id, actor="sec_admin", reason="   ")

    await triage.soft_delete_finding(alice_p1.id, actor="sec_admin", reason="Test soft delete")
    await db_session.commit()
    assert (await findings.get_by_id(alice_p1.id)).deleted_at is not None

    await triage.restore_finding(alice_p1.id, actor="sec_admin")
    await db_session.commit()
    assert (await findings.get_by_id(alice_p1.id)).deleted_at is None

    # Reclassify when vendor.test is added to company_domains
    reclassify = ReclassifyService(
        session=db_session,
        scope_repo=scope_repo,
        findings=findings,
        accounts=accounts,
        audit=audit_repo,
        artifacts=SqlAlchemyArtifactRepository(db_session),
    )
    await reclassify.update_settings(
        actor="sec_admin",
        company_domains=["monitored.example", "vendor.test"],
        artifact_retention_max_mb=25,
        artifact_retention_ttl_days=14,
    )
    reclass_count = await reclassify.reclassify_all(actor="sec_admin")
    await db_session.commit()
    assert reclass_count >= 1
    partner_row = next(f for f in all_findings if f.username == "partner@vendor.test")
    assert partner_row.identity_class == IdentityClass.COMPANY_EMAIL.value

    # Inspect workbook cells so plaintext in any redacted sheet fails the test.
    exporter = ExportService(findings=findings, scope_repo=scope_repo, cipher=cipher)
    redacted_bytes = await exporter.export_xlsx_redacted()
    wb_red = openpyxl.load_workbook(io.BytesIO(redacted_bytes), read_only=True)
    assert wb_red.sheetnames == ["Leaked", "No Password or Garbage", "Third-Party"]
    for ws in wb_red.worksheets:
        for row in ws.iter_rows(min_row=2, values_only=True):
            assert "StrongPassword123!" not in str(row)
            assert "PartnerSecret99" not in str(row)

    full_bytes = await exporter.export_xlsx_full()
    wb_full = openpyxl.load_workbook(io.BytesIO(full_bytes), read_only=True)
    assert wb_full.sheetnames == ["Leaked Credentials", "Partial Credentials", "No Password or Garbage", "Third-Party"]

    # ExportService must reject exceeding max_rows instead of silently truncating.
    capped_exporter = ExportService(findings=findings, scope_repo=scope_repo, cipher=cipher, audit=audit_repo, max_rows=1)
    with pytest.raises(ExportRowLimitExceededError):
        await capped_exporter.export_csv(actor="sec_admin")

    # ExportService must record an audit event when audit + actor are provided.
    audited_exporter = ExportService(findings=findings, scope_repo=scope_repo, cipher=cipher, audit=audit_repo)
    await audited_exporter.export_csv(actor="sec_admin")
    await db_session.commit()
    events, _ = await audit_repo.list_events(limit=10, offset=0)
    export_event = next(e for e in events if e.action == "findings.export")
    assert export_event.actor == "sec_admin"
    assert export_event.target_type == "export"
    assert export_event.diff["includes_plaintext"] is True
    assert export_event.diff["row_count"] >= 2


@pytest.mark.asyncio
async def test_reclassify_preserves_company_local_and_zero_finding_accounts(db_session) -> None:
    from datetime import UTC, datetime

    from app.db.models import Account, Finding

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    accounts = SqlAlchemyAccountRepository(db_session)
    findings = SqlAlchemyFindingRepository(db_session)
    scope_repo = SqlAlchemyScopeRepository(db_session)
    audit_repo = SqlAlchemyAuditRepository(db_session)

    now = datetime.now(UTC)
    local_acc = Account(
        username_lower="jdoe",
        display_username="jdoe",
        email_domain="",
        identity_class=IdentityClass.COMPANY_LOCAL.value,
        finding_count=2,
        highest_severity=Severity.P2.value,
        first_seen_at=now,
        last_seen_at=now,
    )
    empty_acc = Account(
        username_lower="former_local",
        display_username="former_local",
        email_domain="",
        identity_class=IdentityClass.COMPANY_LOCAL.value,
        finding_count=0,
        highest_severity=Severity.INFO.value,
        first_seen_at=now,
        last_seen_at=now,
    )
    await accounts.upsert(local_acc)
    await accounts.upsert(empty_acc)

    # First finding on external site, second on company host — account must stay company_local.
    await findings.add(
        Finding(
            dedupe_key="reclass-ext-1",
            account_id=local_acc.id,
            domain="github.com",
            login_host="github.com",
            username="jdoe",
            username_lower="jdoe",
            email_domain="",
            identity_class=IdentityClass.EXTERNAL_SITE.value,
            password_status="leaked",
            password_length=12,
            password_masked="Sec*********",
            password_encrypted=cipher.encrypt("SecretPass12"),
            source_label="Telegram: channel drop",
            severity=Severity.P3.value,
        )
    )
    await findings.add(
        Finding(
            dedupe_key="reclass-comp-2",
            account_id=local_acc.id,
            domain="login.monitored.example",
            login_host="login.monitored.example",
            username="jdoe",
            username_lower="jdoe",
            email_domain="",
            identity_class=IdentityClass.COMPANY_LOCAL.value,
            password_status="leaked",
            password_length=12,
            password_masked="Sec*********",
            password_encrypted=cipher.encrypt("SecretPass12"),
            source_label="Telegram: channel drop",
            severity=Severity.P2.value,
        )
    )
    await db_session.commit()

    reclassify = ReclassifyService(
        session=db_session,
        scope_repo=scope_repo,
        findings=findings,
        accounts=accounts,
        audit=audit_repo,
        artifacts=SqlAlchemyArtifactRepository(db_session),
    )
    await reclassify.reclassify_all(actor="sec_admin")
    await db_session.commit()

    refreshed_local = await accounts.get_by_username_lower("jdoe")
    refreshed_empty = await accounts.get_by_username_lower("former_local")
    assert refreshed_local is not None
    assert refreshed_empty is not None
    assert refreshed_local.identity_class == IdentityClass.COMPANY_LOCAL.value
    assert refreshed_local.finding_count == 2
    assert refreshed_empty.identity_class == IdentityClass.COMPANY_LOCAL.value


async def test_migration_truncates_oversized_fields_and_validates_in_dry_run(db_session, tmp_path: Path) -> None:
    from sqlalchemy import select

    from app.db.models import Account, Finding

    csv_path = tmp_path / "oversized.csv"
    long_domain = f"{'a' * 300}.monitored.example"
    long_email_domain = f"{'d' * 300}.monitored.example"
    long_username = f"{'u' * 100}@{long_email_domain}"
    long_password = "P" * 600
    long_source = "Telegram: " + ("s" * 200)
    long_file = "dump_" + ("f" * 600) + ".txt"
    long_host = f"{'h' * 300}.monitored.example"

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["domain", "username", "password", "date", "source", "validity", "notes"])
        writer.writeheader()
        writer.writerow(
            {
                "domain": long_domain,
                "username": long_username,
                "password": long_password,
                "date": "2026-12-01",
                "source": long_source,
                "validity": "unknown",
                "notes": f"file {long_file}; host {long_host}",
            }
        )

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    accounts = SqlAlchemyAccountRepository(db_session)
    findings = SqlAlchemyFindingRepository(db_session)
    scope_repo = SqlAlchemyScopeRepository(db_session)

    # Track calls to cipher.encrypt to confirm dry-run runs full row preparation/validation before skipping DB write.
    encrypt_calls = 0
    orig_encrypt = cipher.encrypt

    def _spy_encrypt(pw: str) -> bytes:
        nonlocal encrypt_calls
        encrypt_calls += 1
        return orig_encrypt(pw)

    cipher.encrypt = _spy_encrypt  # type: ignore[method-assign]

    migrator = MigrationService(
        session=db_session,
        accounts=accounts,
        findings=findings,
        scope_repo=scope_repo,
        cipher=cipher,
    )

    dry = await migrator.migrate_csv(csv_path, dry_run=True)
    assert dry.rows_read == 1
    assert dry.inserted == 1
    assert encrypt_calls == 1

    applied = await migrator.migrate_csv(csv_path, dry_run=False)
    await db_session.commit()
    assert applied.inserted == 1

    stored_findings = (await db_session.scalars(select(Finding))).all()
    assert len(stored_findings) == 1
    f = stored_findings[0]
    assert len(f.domain) <= 255
    assert len(f.login_host or "") <= 255
    assert len(f.username) <= 320
    assert len(f.username_lower) <= 320
    assert len(f.email_domain) <= 255
    assert len(f.password_masked) <= 512
    assert len(f.source_label) <= 128
    assert len(f.raw_source_file or "") <= 512

    stored_acc = (await db_session.scalars(select(Account))).one()
    assert len(stored_acc.username_lower) <= 320
    assert len(stored_acc.display_username) <= 320
    assert len(stored_acc.email_domain) <= 255


@pytest.mark.asyncio
async def test_update_finding_syncs_account_highest_severity(db_session) -> None:
    from datetime import UTC, datetime

    from app.db.models import Account, Finding

    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    accounts = SqlAlchemyAccountRepository(db_session)
    findings = SqlAlchemyFindingRepository(db_session)
    audit_repo = SqlAlchemyAuditRepository(db_session)
    triage = TriageService(session=db_session, findings=findings, audit=audit_repo, cipher=cipher)

    now = datetime.now(UTC)
    acc = Account(
        username_lower="alice@monitored.example",
        display_username="alice@monitored.example",
        email_domain="monitored.example",
        identity_class=IdentityClass.COMPANY_EMAIL.value,
        finding_count=2,
        highest_severity=Severity.P2.value,
        first_seen_at=now,
        last_seen_at=now,
    )
    await accounts.upsert(acc)

    f1 = await findings.add(
        Finding(
            dedupe_key="triage-sev-1",
            account_id=acc.id,
            domain="login.monitored.example",
            login_host="login.monitored.example",
            username="alice@monitored.example",
            username_lower="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            password_status="leaked",
            password_length=12,
            password_masked="Sec*********",
            password_encrypted=cipher.encrypt("SecretPass12"),
            password_sha256_prefix="000000000000",
            retrieved_at=now,
            source_label="OathNet: stealer log",
            severity=Severity.P2.value,
        )
    )
    f2 = await findings.add(
        Finding(
            dedupe_key="triage-sev-2",
            account_id=acc.id,
            domain="portal.monitored.example",
            login_host="portal.monitored.example",
            username="alice@monitored.example",
            username_lower="alice@monitored.example",
            email_domain="monitored.example",
            identity_class=IdentityClass.COMPANY_EMAIL.value,
            password_status="leaked",
            password_length=12,
            password_masked="Sec*********",
            password_encrypted=cipher.encrypt("SecretPass34"),
            password_sha256_prefix="111111111111",
            retrieved_at=now,
            source_label="OathNet: stealer log",
            severity=Severity.P3.value,
        )
    )
    await db_session.commit()

    # Escalate f1 to P1_CONFIRMED -> account.highest_severity must reflect P1_CONFIRMED
    await triage.update_finding(f1.id, actor="sec_admin", severity=Severity.P1_CONFIRMED)
    await db_session.commit()
    refreshed = await accounts.get_by_id(acc.id)
    assert refreshed is not None
    assert refreshed.highest_severity == Severity.P1_CONFIRMED.value

    # Downgrade f1 to INFO -> account.highest_severity must drop to f2's P3
    await triage.update_finding(f1.id, actor="sec_admin", severity=Severity.INFO)
    await db_session.commit()
    refreshed = await accounts.get_by_id(acc.id)
    assert refreshed is not None
    assert refreshed.highest_severity == Severity.P3.value

    # Downgrade f2 to INFO -> account.highest_severity must drop to INFO
    await triage.update_finding(f2.id, actor="sec_admin", severity=Severity.INFO)
    await db_session.commit()
    refreshed = await accounts.get_by_id(acc.id)
    assert refreshed is not None
    assert refreshed.highest_severity == Severity.INFO.value


