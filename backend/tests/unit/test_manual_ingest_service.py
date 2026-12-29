from datetime import date

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.db.models import AuditEvent, Base, ScopeRule
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import IdentityClass, PasswordStatus, Severity, VerificationStatus
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.services.manual_ingest_service import ManualFindingInput, ManualIngestService


@pytest.fixture
async def db_session():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as session:
        session.add(
            ScopeRule(
                id=1,
                company_domains=["monitored.example"],
                exclusion_patterns=["savepoint", "navepoint"],
            )
        )
        await session.commit()
        yield session
    await engine.dispose()


class FakeHibpEnricher:
    def __init__(self, counts: dict[str, int] | None = None, fail: bool = False) -> None:
        self.counts = counts or {}
        self.fail = fail
        self.calls: list[str] = []

    async def lookup_password(self, plaintext: str) -> int | None:
        self.calls.append(plaintext)
        if self.fail:
            raise RuntimeError("hibp unavailable")
        return self.counts.get(plaintext, 0)


def _make_service(session, cipher: FernetPasswordCipher, hibp=None) -> ManualIngestService:
    return ManualIngestService(
        session=session,
        accounts=SqlAlchemyAccountRepository(session),
        findings=SqlAlchemyFindingRepository(session),
        scope_repo=SqlAlchemyScopeRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        cipher=cipher,
        hibp=hibp,
    )


async def test_manual_ingest_classifies_encrypts_and_audits_without_plaintext(db_session) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    hibp = FakeHibpEnricher({"StrongSecret99!": 42})
    svc = _make_service(db_session, cipher, hibp=hibp)

    res = await svc.ingest_batch(
        items=[
            ManualFindingInput(
                domain="https://sso.monitored.example/login",
                username="Alice@monitored.example",
                password="StrongSecret99!",
                source_label="OathNet: credential leak",
                occurred_date=date(2026, 8, 1),
                breach_name="imgur.com",
                admin_notes="Verified from offline capture",
            )
        ],
        actor="analyst1",
    )

    assert res.created_count == 1
    assert res.duplicate_count == 0
    assert res.rejected_count == 0
    assert len(res.findings) == 1

    f = res.findings[0]
    assert f.domain == "sso.monitored.example"
    assert f.source_url == "https://sso.monitored.example/login"
    assert f.username == "Alice@monitored.example"
    assert f.username_lower == "alice@monitored.example"
    assert f.identity_class == IdentityClass.COMPANY_EMAIL.value
    assert f.password_status == PasswordStatus.LEAKED.value
    assert f.severity == Severity.P1_CANDIDATE.value
    assert f.verification_status == VerificationStatus.UNVERIFIED.value
    assert f.password_masked == "Str************"
    assert f.password_encrypted is not None
    assert cipher.decrypt(f.password_encrypted) == "StrongSecret99!"
    assert f.password_sha256_prefix is not None and len(f.password_sha256_prefix) == 16
    assert f.hibp_pwned_count == 42
    assert f.breach_name == "imgur.com"
    assert f.admin_notes == "Verified from offline capture"

    events = list((await db_session.scalars(select(AuditEvent))).all())
    assert len(events) == 1
    assert events[0].actor == "analyst1"
    assert events[0].action == "finding.manual_create"
    assert "StrongSecret99!" not in str(events[0].diff)


async def test_manual_ingest_deduplicates_hibp_and_skips_non_plaintext(db_session) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    hibp = FakeHibpEnricher({"SharedPass99": 7})
    svc = _make_service(db_session, cipher, hibp=hibp)

    res = await svc.ingest_batch(
        items=[
            ManualFindingInput(domain="site1.invalid", username="a@monitored.example", password="SharedPass99"),
            ManualFindingInput(domain="site2.invalid", username="b@monitored.example", password="SharedPass99"),
            ManualFindingInput(domain="site3.invalid", username="c@monitored.example", password="abc***"),
            ManualFindingInput(domain="site4.invalid", username="d@monitored.example", password=""),
        ],
        actor="analyst1",
    )

    assert res.created_count == 4
    assert hibp.calls == ["SharedPass99"]
    by_user = {f.username_lower: f for f in res.findings}
    assert by_user["a@monitored.example"].hibp_pwned_count == 7
    assert by_user["b@monitored.example"].hibp_pwned_count == 7
    assert by_user["c@monitored.example"].hibp_pwned_count is None
    assert by_user["d@monitored.example"].hibp_pwned_count is None


async def test_manual_ingest_saves_finding_when_hibp_fails(db_session) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    hibp = FakeHibpEnricher(fail=True)
    svc = _make_service(db_session, cipher, hibp=hibp)

    res = await svc.ingest_batch(
        items=[ManualFindingInput(domain="monitored.example", username="u@monitored.example", password="ValidPass123")],
        actor="analyst1",
    )

    assert res.created_count == 1
    assert res.findings[0].hibp_pwned_count is None
    assert cipher.decrypt(res.findings[0].password_encrypted) == "ValidPass123"


async def test_manual_ingest_handles_duplicates_exclusions_and_account_updates(db_session) -> None:
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    svc = _make_service(db_session, cipher, hibp=None)

    first = await svc.ingest_batch(
        items=[
            ManualFindingInput(domain="monitored.example", username="bob@monitored.example", password=""),
            ManualFindingInput(domain="monitored.example", username="bob@monitored.example", password=""),
            ManualFindingInput(domain="savepoint.org", username="bob@savepoint.org", password="Password123"),
            ManualFindingInput(domain="", username="bob@monitored.example", password="Password123"),
        ],
        actor="analyst1",
    )
    assert first.created_count == 1
    assert first.duplicate_count == 1
    assert first.rejected_count == 2

    second = await svc.ingest_batch(
        items=[
            ManualFindingInput(domain="monitored.example", username="bob@monitored.example", password=""),
            ManualFindingInput(
                domain="sso.monitored.example",
                username="bob@monitored.example",
                password="RealPassword123",
            ),
        ],
        actor="analyst1",
    )
    assert second.created_count == 1
    assert second.duplicate_count == 1

    acc = await SqlAlchemyAccountRepository(db_session).get_by_username_lower("bob@monitored.example")
    assert acc is not None
    assert acc.finding_count == 2
    assert acc.highest_severity == Severity.P1_CANDIDATE.value
