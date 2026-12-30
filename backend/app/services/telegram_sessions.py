"""Interactive multi-account Telegram session management for Settings UI and worker pool."""

from __future__ import annotations

import asyncio
import fcntl
import os
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from telethon.errors import (
    ApiIdInvalidError,
    FloodWaitError,
    PasswordHashInvalidError,
    PhoneCodeExpiredError,
    PhoneCodeInvalidError,
    PhoneNumberBannedError,
    PhoneNumberFloodError,
    PhoneNumberInvalidError,
    SessionPasswordNeededError,
)

_SESSION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_PHONE_RE = re.compile(r"^\+[0-9]{7,15}$")
_RESERVED_SESSION_NAMES = frozenset({"auto"})
_SQLITE_SIDECAR_SUFFIXES = (".session-journal", ".session-wal", ".session-shm")


class TelegramSessionError(Exception):
    """Base error for Telegram session operations."""


class TelegramSessionConfigError(TelegramSessionError):
    """Raised when deployment TG_API_ID / TG_API_HASH are missing or invalid."""


class TelegramSessionConflictError(TelegramSessionError):
    """Raised on duplicate session names or deleting a session locked by a worker."""


class TelegramSessionNotFoundError(TelegramSessionError):
    """Raised when a pending login or session does not exist or has expired."""


class TelegramSessionRateLimitError(TelegramSessionError):
    """Raised when Telegram FloodWait or pending-login concurrency cap is hit."""


class TelegramLoginError(TelegramSessionError):
    """Raised on invalid OTP, 2FA password, or rejected phone number."""


def validate_session_name(name: str) -> str:
    """Validate a safe Telegram session slug (no path separators, dots, or reserved words)."""
    cleaned = name.strip()
    if not cleaned or cleaned in _RESERVED_SESSION_NAMES or not _SESSION_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            "Session name must be 1-48 lowercase letters, digits, hyphens, or underscores (cannot be 'auto')"
        )
    return cleaned


def validate_phone(phone: str) -> str:
    """Normalize and validate an international E.164 phone number."""
    cleaned = re.sub(r"[\s\-()]+", "", phone.strip())
    if not _PHONE_RE.fullmatch(cleaned):
        raise ValueError("Phone number must be in international E.164 format (e.g. +15551234567)")
    return cleaned


def is_session_locked(lock_path: Path) -> bool:
    """Return True if another process currently holds the exclusive flock on lock_path."""
    if not lock_path.exists():
        return False
    fd = os.open(lock_path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class TelegramSessionSummary:
    name: str
    is_default: bool
    in_use: bool
    updated_at: datetime | None


@dataclass(frozen=True, slots=True)
class TelegramLoginStepResult:
    login_id: str
    status: Literal["code_required", "password_required", "completed"]
    session: TelegramSessionSummary | None = None
    replaced: bool = False


@dataclass
class _PendingLogin:
    login_id: str
    name: str
    phone: str
    phone_code_hash: str
    temp_stem: Path
    client: Any
    expires_at: float
    replace: bool = False
    stage: Literal["code_required", "password_required"] = "code_required"
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _cleanup_temp_files(stem: Path) -> None:
    for suffix in (".session", *_SQLITE_SIDECAR_SUFFIXES):
        Path(f"{stem}{suffix}").unlink(missing_ok=True)


def _default_client_factory(session_path: str, api_id: int, api_hash: str) -> Any:
    from telethon import TelegramClient

    return TelegramClient(session_path, api_id, api_hash)


class TelegramSessionManager:
    """Manage multiple Telethon .session files in the shared sessions directory."""

    def __init__(
        self,
        sessions_dir: Path,
        default_session_name: str = "tg",
        *,
        api_id: int | None = None,
        api_hash: str = "",
        client_factory: Callable[[str, int, str], Any] | None = None,
        login_ttl_seconds: float = 300.0,
        max_pending_logins: int = 8,
    ) -> None:
        self._sessions_dir = sessions_dir
        self._default_name = default_session_name
        self._api_id = api_id
        self._api_hash = api_hash.strip()
        self._client_factory = client_factory or _default_client_factory
        self._login_ttl_seconds = login_ttl_seconds
        self._max_pending_logins = max_pending_logins
        self._pending: dict[str, _PendingLogin] = {}

    def _resolved_api_credentials(self) -> tuple[int, str]:
        api_id = self._api_id
        if not api_id:
            env_id = os.environ.get("TG_API_ID", "").strip()
            api_id = int(env_id) if env_id.isdigit() else None
        api_hash = self._api_hash or os.environ.get("TG_API_HASH", "").strip()
        if not api_id or not api_hash:
            raise TelegramSessionConfigError(
                "Deployment TG_API_ID and TG_API_HASH must be configured in .env before adding Telegram sessions"
            )
        return int(api_id), api_hash

    def _summary_for(self, name: str, session_file: Path) -> TelegramSessionSummary:
        stat_res = session_file.stat()
        updated_at = datetime.fromtimestamp(stat_res.st_mtime, tz=UTC)
        in_use = is_session_locked(self._sessions_dir / f"{name}.lock")
        return TelegramSessionSummary(
            name=name,
            is_default=(name == self._default_name),
            in_use=in_use,
            updated_at=updated_at,
        )

    def list_sessions(self) -> list[TelegramSessionSummary]:
        if not self._sessions_dir.exists():
            return []
        found: list[TelegramSessionSummary] = []
        for entry in self._sessions_dir.iterdir():
            if entry.name.startswith(".") or entry.suffix != ".session":
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            stem = entry.stem
            try:
                clean = validate_session_name(stem)
            except ValueError:
                continue
            found.append(self._summary_for(clean, entry))
        found.sort(key=lambda item: (0 if item.is_default else 1, item.name))
        return found

    async def _discard_pending(self, pending: _PendingLogin) -> None:
        self._pending.pop(pending.login_id, None)
        try:
            await pending.client.disconnect()
        except Exception:
            pass
        finally:
            _cleanup_temp_files(pending.temp_stem)

    async def _prune_expired(self) -> None:
        now = time.monotonic()
        expired = [item for item in list(self._pending.values()) if item.expires_at <= now]
        for item in expired:
            await self._discard_pending(item)

    async def start_login(self, *, name: str, phone: str, replace: bool = False) -> TelegramLoginStepResult:
        await self._prune_expired()
        clean_name = validate_session_name(name)
        clean_phone = validate_phone(phone)
        api_id, api_hash = self._resolved_api_credentials()

        session_exists = (self._sessions_dir / f"{clean_name}.session").exists()
        if replace:
            if not session_exists:
                raise TelegramSessionNotFoundError(f"Telegram session '{clean_name}' not found")
            if is_session_locked(self._sessions_dir / f"{clean_name}.lock"):
                raise TelegramSessionConflictError(f"Telegram session '{clean_name}' is currently in use")
        elif session_exists:
            raise TelegramSessionConflictError(f"Telegram session '{clean_name}' already exists")
        if any(item.name == clean_name for item in self._pending.values()):
            raise TelegramSessionConflictError(f"Login already in progress for session '{clean_name}'")
        if len(self._pending) >= self._max_pending_logins:
            raise TelegramSessionRateLimitError("Too many pending Telegram logins; cancel or wait for one to finish")

        self._sessions_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._sessions_dir, 0o700)

        login_id = secrets.token_urlsafe(18)
        temp_stem = self._sessions_dir / f".pending-{login_id}"
        client = self._client_factory(str(temp_stem), api_id, api_hash)
        try:
            await client.connect()
            sent = await client.send_code_request(clean_phone)
        except FloodWaitError as exc:
            await self._safe_abort_client(client, temp_stem)
            raise TelegramSessionRateLimitError(
                f"Telegram rate limit active. Retry in {int(getattr(exc, 'seconds', 60))}s."
            ) from None
        except (PhoneNumberInvalidError, PhoneNumberBannedError, PhoneNumberFloodError) as exc:
            await self._safe_abort_client(client, temp_stem)
            raise TelegramLoginError(f"Telegram rejected the phone number ({type(exc).__name__})") from None
        except ApiIdInvalidError:
            await self._safe_abort_client(client, temp_stem)
            raise TelegramSessionConfigError("Configured TG_API_ID / TG_API_HASH are invalid") from None
        except Exception as exc:
            await self._safe_abort_client(client, temp_stem)
            raise TelegramLoginError(f"Failed to send Telegram login code ({type(exc).__name__})") from None

        pending = _PendingLogin(
            login_id=login_id,
            name=clean_name,
            phone=clean_phone,
            phone_code_hash=str(sent.phone_code_hash),
            temp_stem=temp_stem,
            client=client,
            expires_at=time.monotonic() + self._login_ttl_seconds,
            replace=replace,
            stage="code_required",
        )
        self._pending[login_id] = pending
        return TelegramLoginStepResult(login_id=login_id, status="code_required")

    @staticmethod
    async def _safe_abort_client(client: Any, temp_stem: Path) -> None:
        try:
            await client.disconnect()
        except Exception:
            pass
        finally:
            _cleanup_temp_files(temp_stem)

    async def verify_login(
        self,
        login_id: str,
        *,
        code: str | None = None,
        password: str | None = None,
    ) -> TelegramLoginStepResult:
        await self._prune_expired()
        pending = self._pending.get(login_id)
        if pending is None:
            raise TelegramSessionNotFoundError("Pending Telegram login not found or expired")

        async with pending.lock:
            if pending.login_id not in self._pending:
                raise TelegramSessionNotFoundError("Pending Telegram login not found or expired")

            if pending.stage == "code_required":
                clean_code = (code or "").strip().replace(" ", "").replace("-", "")
                if not clean_code:
                    raise ValueError("Verification code is required")
                try:
                    await pending.client.sign_in(
                        phone=pending.phone,
                        code=clean_code,
                        phone_code_hash=pending.phone_code_hash,
                    )
                except SessionPasswordNeededError:
                    pending.stage = "password_required"
                    pending.expires_at = time.monotonic() + self._login_ttl_seconds
                    return TelegramLoginStepResult(login_id=login_id, status="password_required")
                except PhoneCodeInvalidError:
                    raise TelegramLoginError("Invalid verification code. Please try again.") from None
                except PhoneCodeExpiredError:
                    await self._discard_pending(pending)
                    raise TelegramLoginError("Verification code expired. Start login again.") from None
                except FloodWaitError as exc:
                    raise TelegramSessionRateLimitError(
                        f"Telegram rate limit active. Retry in {int(getattr(exc, 'seconds', 60))}s."
                    ) from None
                except Exception as exc:
                    await self._discard_pending(pending)
                    raise TelegramLoginError(f"Telegram sign-in failed ({type(exc).__name__})") from None
                return await self._finalize_pending(pending)

            # stage == "password_required"
            if not password:
                raise ValueError("2FA password is required")
            try:
                await pending.client.sign_in(password=password)
            except PasswordHashInvalidError:
                raise TelegramLoginError("Invalid 2FA password. Please try again.") from None
            except FloodWaitError as exc:
                raise TelegramSessionRateLimitError(
                    f"Telegram rate limit active. Retry in {int(getattr(exc, 'seconds', 60))}s."
                ) from None
            except Exception as exc:
                await self._discard_pending(pending)
                raise TelegramLoginError(f"Telegram 2FA sign-in failed ({type(exc).__name__})") from None
            return await self._finalize_pending(pending)

    async def _finalize_pending(self, pending: _PendingLogin) -> TelegramLoginStepResult:
        self._pending.pop(pending.login_id, None)
        try:
            await pending.client.disconnect()
        except Exception:
            pass

        temp_session = Path(f"{pending.temp_stem}.session")
        final_session = self._sessions_dir / f"{pending.name}.session"
        if not temp_session.exists():
            _cleanup_temp_files(pending.temp_stem)
            raise TelegramLoginError("Telegram session file was not written by Telethon")
        if pending.replace:
            if is_session_locked(self._sessions_dir / f"{pending.name}.lock"):
                _cleanup_temp_files(pending.temp_stem)
                raise TelegramSessionConflictError(f"Telegram session '{pending.name}' is currently in use")
        elif final_session.exists():
            _cleanup_temp_files(pending.temp_stem)
            raise TelegramSessionConflictError(f"Telegram session '{pending.name}' already exists")

        try:
            os.chmod(temp_session, 0o600)
            for suffix in _SQLITE_SIDECAR_SUFFIXES:
                Path(f"{pending.temp_stem}{suffix}").unlink(missing_ok=True)
            if pending.replace:
                for suffix in _SQLITE_SIDECAR_SUFFIXES:
                    Path(f"{self._sessions_dir / pending.name}{suffix}").unlink(missing_ok=True)
            os.replace(temp_session, final_session)
            os.chmod(final_session, 0o600)
        except BaseException:
            _cleanup_temp_files(pending.temp_stem)
            raise

        summary = self._summary_for(pending.name, final_session)
        return TelegramLoginStepResult(
            login_id=pending.login_id,
            status="completed",
            session=summary,
            replaced=pending.replace,
        )

    async def cancel_login(self, login_id: str) -> bool:
        pending = self._pending.get(login_id)
        if pending is None:
            return False
        await self._discard_pending(pending)
        return True

    def delete_session(self, name: str) -> bool:
        clean_name = validate_session_name(name)
        session_file = self._sessions_dir / f"{clean_name}.session"
        if not session_file.exists():
            return False
        lock_file = self._sessions_dir / f"{clean_name}.lock"
        if is_session_locked(lock_file):
            raise TelegramSessionConflictError(f"Telegram session '{clean_name}' is currently in use")
        session_file.unlink(missing_ok=True)
        for suffix in _SQLITE_SIDECAR_SUFFIXES:
            Path(f"{self._sessions_dir / clean_name}{suffix}").unlink(missing_ok=True)
        lock_file.unlink(missing_ok=True)
        return True

    async def shutdown(self) -> None:
        for pending in list(self._pending.values()):
            await self._discard_pending(pending)
