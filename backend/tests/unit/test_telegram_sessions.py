"""Unit tests for multi-account Telegram session management."""

import fcntl
import os
import stat
from pathlib import Path

import pytest
from telethon.errors import PasswordHashInvalidError, PhoneCodeInvalidError, SessionPasswordNeededError

from app.services.telegram_sessions import (
    TelegramLoginError,
    TelegramSessionConflictError,
    TelegramSessionManager,
    TelegramSessionNotFoundError,
    validate_phone,
    validate_session_name,
)


class _FakeAuthClient:
    def __init__(
        self,
        session_path: str,
        api_id: int,
        api_hash: str,
        *,
        require_2fa: bool = False,
        expected_code: str = "12345",
        expected_password: str = "cloud-2fa-pass",
    ) -> None:
        self.session_path = session_path
        self.api_id = api_id
        self.api_hash = api_hash
        self.require_2fa = require_2fa
        self.expected_code = expected_code
        self.expected_password = expected_password
        self.connected = False
        self.disconnected = False
        self.sent_phones: list[str] = []

    async def connect(self) -> None:
        self.connected = True
        Path(f"{self.session_path}.session").write_bytes(b"sqlite-session-bytes")

    async def send_code_request(self, phone: str):
        self.sent_phones.append(phone)

        class _Sent:
            phone_code_hash = "synthetic-code-hash"

        return _Sent()

    async def sign_in(self, phone: str | None = None, code: str | None = None, *, phone_code_hash: str | None = None, password: str | None = None):
        if password is not None:
            if password != self.expected_password:
                raise PasswordHashInvalidError(request=None)
            return object()
        assert phone_code_hash == "synthetic-code-hash"
        if code != self.expected_code:
            raise PhoneCodeInvalidError(request=None)
        if self.require_2fa:
            raise SessionPasswordNeededError(request=None)
        return object()

    async def disconnect(self) -> None:
        self.disconnected = True


@pytest.mark.parametrize("good", ["tg", "tg-sim2", "sim_01", "a"])
def test_validate_session_name_accepts_safe_slugs(good: str) -> None:
    assert validate_session_name(good) == good


@pytest.mark.parametrize(
    "bad",
    ["", " ", "../evil", "a/b", ".hidden", "-dash", "UPPER", "has space", "tg.session", "a" * 49, "auto"],
)
def test_validate_session_name_rejects_unsafe_inputs(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_session_name(bad)


@pytest.mark.parametrize("raw,expected", [("+15551234567", "+15551234567"), ("+1 555-123-4567", "+15551234567")])
def test_validate_phone_normalizes_e164(raw: str, expected: str) -> None:
    assert validate_phone(raw) == expected


@pytest.mark.parametrize("bad", ["", "15551234567", "+123", "+abc1234567", "+1234567890123456"])
def test_validate_phone_rejects_invalid_numbers(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_phone(bad)


async def test_interactive_login_with_otp_and_2fa_creates_0600_session(tmp_path: Path) -> None:
    created_clients: list[_FakeAuthClient] = []

    def factory(session_path: str, api_id: int, api_hash: str) -> _FakeAuthClient:
        client = _FakeAuthClient(session_path, api_id, api_hash, require_2fa=True)
        created_clients.append(client)
        return client

    manager = TelegramSessionManager(
        sessions_dir=tmp_path,
        default_session_name="tg",
        api_id=12345,
        api_hash="synthetic-hash",
        client_factory=factory,
    )

    step1 = await manager.start_login(name="tg-sim2", phone="+1 555-000-1111")
    assert step1.status == "code_required"
    assert step1.session is None
    assert not (tmp_path / "tg-sim2.session").exists()

    # Wrong OTP keeps pending login alive so operator can retry
    with pytest.raises(TelegramLoginError, match="Invalid verification code"):
        await manager.verify_login(step1.login_id, code="99999")

    # Correct OTP transitions cleanly to 2FA step
    step2 = await manager.verify_login(step1.login_id, code="12345")
    assert step2.status == "password_required"
    assert step2.session is None

    # Wrong 2FA password keeps pending login alive
    with pytest.raises(TelegramLoginError, match="Invalid 2FA password"):
        await manager.verify_login(step1.login_id, password="wrong")

    # Correct 2FA password finalizes session atomically with 0600 permissions
    step3 = await manager.verify_login(step1.login_id, password="cloud-2fa-pass")
    assert step3.status == "completed"
    assert step3.session is not None
    assert step3.session.name == "tg-sim2"
    assert step3.session.is_default is False
    assert step3.session.in_use is False
    assert created_clients[0].disconnected is True

    final_path = tmp_path / "tg-sim2.session"
    assert final_path.exists()
    assert stat.S_IMODE(final_path.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".pending-*")) == []


async def test_interactive_login_without_2fa_completes_on_code(tmp_path: Path) -> None:
    manager = TelegramSessionManager(
        sessions_dir=tmp_path,
        default_session_name="tg",
        api_id=12345,
        api_hash="synthetic-hash",
        client_factory=lambda p, i, h: _FakeAuthClient(p, i, h, require_2fa=False),
    )

    step1 = await manager.start_login(name="tg", phone="+15550002222")
    step2 = await manager.verify_login(step1.login_id, code="12345")
    assert step2.status == "completed"
    assert step2.session is not None
    assert step2.session.name == "tg"
    assert step2.session.is_default is True

    # Duplicate name must be rejected
    with pytest.raises(TelegramSessionConflictError):
        await manager.start_login(name="tg", phone="+15550003333")


async def test_cancel_login_disconnects_and_removes_pending_files(tmp_path: Path) -> None:
    clients: list[_FakeAuthClient] = []

    def factory(p: str, i: int, h: str) -> _FakeAuthClient:
        c = _FakeAuthClient(p, i, h)
        clients.append(c)
        return c

    manager = TelegramSessionManager(
        sessions_dir=tmp_path,
        default_session_name="tg",
        api_id=12345,
        api_hash="synthetic-hash",
        client_factory=factory,
    )
    step1 = await manager.start_login(name="tg-temp", phone="+15550004444")
    assert await manager.cancel_login(step1.login_id) is True
    assert clients[0].disconnected is True
    assert list(tmp_path.glob(".pending-*")) == []
    with pytest.raises(TelegramSessionNotFoundError):
        await manager.verify_login(step1.login_id, code="12345")


async def test_list_and_delete_sessions_respects_active_flock(tmp_path: Path) -> None:
    (tmp_path / "tg.session").write_bytes(b"s1")
    (tmp_path / "tg-sim2.session").write_bytes(b"s2")
    (tmp_path / ".pending-abc.session").write_bytes(b"temp")

    manager = TelegramSessionManager(
        sessions_dir=tmp_path,
        default_session_name="tg",
        api_id=12345,
        api_hash="synthetic-hash",
    )

    lock_fd = os.open(tmp_path / "tg.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sessions = manager.list_sessions()
        assert [s.name for s in sessions] == ["tg", "tg-sim2"]
        assert sessions[0].is_default is True
        assert sessions[0].in_use is True
        assert sessions[1].is_default is False
        assert sessions[1].in_use is False

        with pytest.raises(TelegramSessionConflictError, match="in use"):
            manager.delete_session("tg")

        assert manager.delete_session("tg-sim2") is True
        assert not (tmp_path / "tg-sim2.session").exists()
        assert manager.delete_session("tg-sim2") is False
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


async def test_manager_replace_overwrites_existing_session_and_cleans_sidecars(tmp_path: Path) -> None:
    session_file = tmp_path / "tg.session"
    session_file.write_bytes(b"stale-revoked-session")
    wal_file = tmp_path / "tg.session-wal"
    wal_file.write_bytes(b"stale-wal")

    manager = TelegramSessionManager(
        tmp_path,
        api_id=12345,
        api_hash="synthetic-hash",
        client_factory=lambda path, aid, ah: _FakeAuthClient(path, aid, ah),
    )

    started = await manager.start_login(name="tg", phone="+15551234567", replace=True)
    assert started.status == "code_required"

    finished = await manager.verify_login(started.login_id, code="12345")
    assert finished.status == "completed"
    assert finished.replaced is True
    assert finished.session is not None
    assert finished.session.name == "tg"
    assert session_file.read_bytes() == b"sqlite-session-bytes"
    assert not wal_file.exists()
    assert stat.S_IMODE(session_file.stat().st_mode) == 0o600


async def test_manager_replace_rejects_locked_or_missing_session(tmp_path: Path) -> None:
    manager = TelegramSessionManager(
        tmp_path,
        api_id=12345,
        api_hash="synthetic-hash",
        client_factory=lambda path, aid, ah: _FakeAuthClient(path, aid, ah),
    )

    with pytest.raises(TelegramSessionNotFoundError):
        await manager.start_login(name="missing", phone="+15551234567", replace=True)

    (tmp_path / "tg.session").write_bytes(b"existing")
    lock_fd = os.open(tmp_path / "tg.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(TelegramSessionConflictError, match="in use"):
            await manager.start_login(name="tg", phone="+15551234567", replace=True)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
