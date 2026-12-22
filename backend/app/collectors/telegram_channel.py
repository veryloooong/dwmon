import asyncio
import fcntl
import inspect
import logging
import os
import re
import subprocess
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AsyncExitStack, asynccontextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from typing import Any

from telethon.errors import (
    ChannelInvalidError,
    ChannelPrivateError,
    FloodWaitError,
    InviteHashExpiredError,
    InviteHashInvalidError,
    PeerIdInvalidError,
    TimedOutError,
    UsernameInvalidError,
    UsernameNotOccupiedError,
)
from telethon.tl.types import ChannelForbidden, ChatForbidden, PeerChannel
from telethon.utils import get_peer_id, resolve_id

from app.collectors.base import (
    CollectionScope,
    CollectorBusyError,
    CollectorResult,
    CollectorRuntimeError,
    CollectorSessionError,
    RawObservation,
    inspect_archive_limits,
    parse_ulp_line,
    read_stderr_tail,
    sanitize_stderr_tail,
    scan_scope_lines,
)
from app.config import Settings, get_settings
from app.domain.classifiers import matches_scope_target
from app.domain.run_logs import ProgressCode
from app.services.telegram_sessions import validate_session_name

_TRANSFER_PROGRESS_BYTES = 128 * 1024**2
_LOCK_YIELD_MIN_BYTES = 16 * 1024**2
_ARCHIVE_SUFFIXES = (".rar", ".zip", ".7z")
_MAX_ARCHIVE_EXTRACTED_BYTES = 20 * 1024**3
_MAX_ARCHIVE_MEMBERS = 50_000
_ARCHIVE_WATCHDOG_POLL_SECONDS = 0.5
_ARCHIVE_EXTRACT_TIMEOUT_SECONDS = 1800
_MAX_ARCHIVE_PASSWORDS = 16
_MAX_CONFIG_ARCHIVE_PASSWORDS = 32
_MAX_EXTRACT_ATTEMPTS = 2
_MAX_TRACKED_EXTRACT_FAILURES = 200
_ADJACENT_PW_MAX_ID_DELTA = 2
_ADJACENT_PW_MAX_SECONDS = 120.0
_PW_ENTITY_TYPE_NAMES = frozenset({"MessageEntityCode", "MessageEntitySpoiler", "MessageEntityPre"})
_PW_LABEL_RE = re.compile(
    r"(?:password|pass|pwd|pw|пароль|ключ)[^\n:=—\-]{0,16}(?:[:=—\-]\s*|\s*\n+\s*)[`*|\"']?([^\s`*|\"']+)",
    re.IGNORECASE,
)
_PW_EMOJI_RE = re.compile(
    r"[🔑🔐🗝]\ufe0f?\s*(?:(?:password|pass|pwd|pw|пароль)\s*[:=—\-]?\s*)?[`*|\"']?([^\s`*|\"']+)",
    re.IGNORECASE,
)
_PW_BACKTICK_RE = re.compile(r"`([^`\n]{2,128})`")
_CHANNEL_LOOKUP_TIMEOUT = 15.0
_VALIDATION_LOCK_TIMEOUT = 2.0
_RUN_LOCK_TIMEOUT = 300.0
_VALIDATION_TIMEOUT = 20.0
_MAX_PREVIEW_LOGS = 49
_CHANNEL_LOOKUP_ERRORS = (
    ValueError, ChannelInvalidError, ChannelPrivateError, InviteHashExpiredError,
    InviteHashInvalidError, PeerIdInvalidError, UsernameInvalidError, UsernameNotOccupiedError,
)
_TELETHON_DOWNLOAD_EVENTS = {
    "Got timeout while downloading file, retrying once": ProgressCode.TELEGRAM_RETRY,
    "Got two timeouts in a row while downloading file": ProgressCode.TELEGRAM_TIMEOUT,
}


class TelegramChannelUnavailable(CollectorSessionError):
    """The selected Telegram session cannot resolve or access the channel."""


class TelegramSessionBusy(CollectorBusyError):
    """The Telegram session lock could not be acquired before validation timed out."""


class TelegramArchiveExtractionError(CollectorRuntimeError):
    """Telegram archive extraction failed before the file could be scanned."""

    def __init__(self, message: str = "Telegram archive extraction failed", *, detail: str = "") -> None:
        self.detail = detail
        super().__init__(f"{message}: {detail}" if detail else message)


class TelegramFloodWaitError(CollectorRuntimeError):
    """Telegram rate-limited the session and asked us to wait before retrying."""

    def __init__(self, seconds: int) -> None:
        self.seconds = max(0, int(seconds))
        super().__init__(f"Telegram rate limit (wait {self.seconds}s)")


class _TelegramSessionUnauthorized(CollectorSessionError):
    """The Telegram session needs to sign in again."""


def channel_cutoff(
    ch_prog: dict[str, Any],
    now: datetime,
    hours: int,
    catch_up: bool,
    max_days: int,
) -> datetime:
    """Compute UTC look-back cutoff for a Telegram channel with 2h overlap buffer."""
    default_cutoff = now - timedelta(hours=hours)
    if not catch_up:
        return default_cutoff
    last_raw = ch_prog.get("last_run")
    if not last_raw:
        return default_cutoff
    try:
        last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return default_cutoff
    earliest = now - timedelta(days=max_days)
    buffered = last_dt - timedelta(hours=2)
    return max(earliest, min(default_cutoff, buffered))


def _clean_pw_token(raw: str, *, verbatim: bool = False) -> str:
    token = raw.strip() if verbatim else raw.strip().strip("`*|\"'").rstrip(".,;")
    if not token or len(token) > 128 or "\n" in token or "\r" in token:
        return ""
    low = token.lower()
    if low.endswith((*_ARCHIVE_SUFFIXES, ".txt", ".csv", ".log")):
        return ""
    return token


def _slice_utf16_entity(text: str, offset: int, length: int) -> str:
    if offset < 0 or length <= 0:
        return ""
    encoded = text.encode("utf-16-le")
    start = offset * 2
    end = (offset + length) * 2
    if start >= len(encoded):
        return ""
    return encoded[start:end].decode("utf-16-le", errors="ignore")


def extract_passwords_from_text(text: str) -> list[str]:
    """Extract ordered candidate archive passwords from Telegram caption/message text."""
    if not text:
        return []
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str, *, verbatim: bool = False) -> None:
        cleaned = _clean_pw_token(val, verbatim=verbatim)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for rx in (_PW_LABEL_RE, _PW_EMOJI_RE):
        for match in rx.finditer(text):
            _add(match.group(1))
    for match in _PW_BACKTICK_RE.finditer(text):
        _add(match.group(1), verbatim=True)
    return candidates


def caption_password(text: str) -> str:
    """Extract primary archive password from Telegram post caption."""
    found = extract_passwords_from_text(text)
    return found[0] if found else ""


def extract_message_passwords(msg: Any) -> list[str]:
    """Extract archive passwords from raw_text, markdown text, and code/spoiler Telegram entities."""
    raw = str(getattr(msg, "raw_text", "") or "")
    rendered = str(getattr(msg, "text", "") or "")
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str, *, verbatim: bool = False) -> None:
        cleaned = _clean_pw_token(val, verbatim=verbatim)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for text in (raw, rendered):
        if text:
            for token in extract_passwords_from_text(text):
                _add(token, verbatim=True)

    entities = getattr(msg, "entities", None) or []
    if raw and entities:
        for ent in entities:
            if type(ent).__name__ not in _PW_ENTITY_TYPE_NAMES:
                continue
            offset = int(getattr(ent, "offset", -1))
            length = int(getattr(ent, "length", 0))
            snippet = _slice_utf16_entity(raw, offset, length)
            for line in snippet.splitlines():
                _add(line, verbatim=True)
                for token in extract_passwords_from_text(line):
                    _add(token, verbatim=True)
    return candidates


def parse_archive_passwords(raw: Any) -> list[str]:
    """Validate optional config.archive_passwords as a list of strings."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(p, str) for p in raw):
        raise ValueError("archive_passwords must be a list of strings")
    cleaned = [p.strip() for p in raw if p.strip()]
    if len(cleaned) > _MAX_CONFIG_ARCHIVE_PASSWORDS:
        raise ValueError(f"archive_passwords exceeds {_MAX_CONFIG_ARCHIVE_PASSWORDS} entries")
    if any(len(p) > 128 for p in cleaned):
        raise ValueError("archive_passwords entry exceeds 128 characters")
    return list(dict.fromkeys(cleaned))


def _dedupe_passwords(groups: Sequence[Sequence[str]], *, limit: int = _MAX_ARCHIVE_PASSWORDS) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for pw in group:
            if pw not in seen:
                seen.add(pw)
                out.append(pw)
                if len(out) >= limit:
                    return out
    return out


def parse_exclude_keywords(raw: Any) -> list[str]:
    """Validate and normalize config.exclude_filename_keywords as a list of strings."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(k, str) for k in raw):
        raise ValueError("exclude_filename_keywords must be a list of strings")
    return [k.strip() for k in raw if k.strip()]


def should_skip_filename(fname: str, exclude_keywords: list[str]) -> str | None:
    """Return matching excluded keyword (case-insensitive) if filename should be skipped."""
    lower_name = fname.lower()
    for kw in exclude_keywords:
        token = kw.strip().lower()
        if token and token in lower_name:
            return token
    return None


@dataclass(slots=True)
class _ScannedMessage:
    msg_id: int
    msg_dt: datetime | None
    grouped_id: Any
    reply_to_msg_id: int | None
    has_document: bool
    passwords: list[str]


@dataclass(slots=True)
class _PendingDownload:
    msg_id: int
    doc_size: int
    fname: str
    passwords: list[str]
    msg_date: date | None
    msg: Any
    msg_dt: datetime | None = None
    grouped_id: Any = None
    reply_to_msg_id: int | None = None


def _should_yield_lock(fname: str, doc_size: int) -> bool:
    return fname.lower().endswith(_ARCHIVE_SUFFIXES) or doc_size >= _LOCK_YIELD_MIN_BYTES


def _resolve_session_candidates(settings: Settings, session_name: str | None) -> list[Path]:
    raw_base = str(settings.tg_session_path or os.environ.get("TG_SESSION_PATH") or "/var/lib/dwmon/sessions/tg")
    base = Path(raw_base)
    if base.suffix == ".session":
        base = base.with_suffix("")
    sessions_dir = base.parent
    default_stem = base.name

    requested = (session_name or "").strip()
    if requested and requested != "auto":
        clean_name = validate_session_name(requested)
        target = sessions_dir / clean_name
        if not Path(f"{target}.session").exists():
            raise CollectorSessionError(f"Telegram session '{clean_name}' not found")
        return [target]

    candidates: list[Path] = []
    seen_stems: set[str] = set()
    if sessions_dir.exists():
        entries: list[str] = []
        for entry in sessions_dir.iterdir():
            if entry.name.startswith(".") or entry.suffix != ".session":
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            try:
                stem = validate_session_name(entry.stem)
            except ValueError:
                continue
            entries.append(stem)
        entries.sort(key=lambda stem: (0 if stem == default_stem else 1, stem))
        for stem in entries:
            seen_stems.add(stem)
            candidates.append(sessions_dir / stem)
    if default_stem not in seen_stems and (Path(f"{base}.session").exists() or base.exists()):
        candidates.insert(0, base)
    if not candidates:
        raise CollectorSessionError("Telegram session file not found")
    return candidates


@asynccontextmanager
async def _acquire_session_lock(candidates: list[Path], *, timeout: float) -> AsyncIterator[Path]:
    """Acquire an exclusive flock on the first free Telegram session from the pool."""
    acquired_fd: int | None = None
    acquired_path: Path | None = None
    try:
        try:
            async with asyncio.timeout(timeout):
                while acquired_fd is None:
                    for cand in candidates:
                        lock_path = Path(f"{cand}.lock")
                        lock_path.parent.mkdir(parents=True, exist_ok=True)
                        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except OSError as exc:
                            os.close(fd)
                            if not isinstance(exc, BlockingIOError):
                                raise
                        else:
                            acquired_fd = fd
                            acquired_path = cand
                            break
                    if acquired_fd is None:
                        await asyncio.sleep(1.0)
        except TimeoutError as exc:
            raise TelegramSessionBusy("Telegram session is busy. Try again shortly.") from exc
        assert acquired_path is not None
        yield acquired_path
    finally:
        if acquired_fd is not None:
            try:
                fcntl.flock(acquired_fd, fcntl.LOCK_UN)
            finally:
                os.close(acquired_fd)


async def _resolve_channel(client: Any, channel: str) -> Any:
    target: str | int | PeerChannel = channel
    if channel.lstrip("-").isdigit():
        target = int(channel)
        peer_id, peer_type = resolve_id(target)
        if target > 0 or peer_type is PeerChannel:
            target = PeerChannel(peer_id)

    try:
        entity = await client.get_entity(target)
    except _CHANNEL_LOOKUP_ERRORS:
        pass
    else:
        if not isinstance(entity, (ChannelForbidden, ChatForbidden)):
            return entity

    if isinstance(target, PeerChannel):
        channel_id = get_peer_id(target)
        # With no folder filter, Telethon also enumerates archived dialogs and stores their entities.
        async for dialog in client.iter_dialogs():
            if dialog.id == channel_id and not isinstance(dialog.entity, ChannelForbidden):
                return dialog.entity

    raise TelegramChannelUnavailable("Telegram channel is unavailable to the selected session")


class _TelegramProgressLogger(logging.Logger):
    """Translate known Telethon timeout notices without forwarding records or interpolated arguments."""

    def __init__(self, scope: CollectionScope) -> None:
        super().__init__("dwmon.telegram.progress", level=logging.INFO)
        self._scope = scope
        self._reports: set[asyncio.Task[None]] = set()

    def getChild(self, suffix: str) -> logging.Logger:
        # Telethon gives each module a child logger. Keep all reports scoped to this client.
        return self

    def handle(self, record: logging.LogRecord) -> None:
        code = _TELETHON_DOWNLOAD_EVENTS.get(record.msg) if isinstance(record.msg, str) else None
        if code is not None:
            task = asyncio.create_task(self._scope.report(code))
            self._reports.add(task)
            task.add_done_callback(self._reports.discard)

    async def flush_reports(self) -> None:
        if self._reports:
            await asyncio.gather(*self._reports)


class TelegramChannelCollector:
    """Telethon channel harvester with chunked batch lookback and 7z+rg scanning."""

    kind = "telegram_channel"
    _SCAN_BATCH_SIZE = 50

    def __init__(
        self,
        client_factory: Callable[[str, int, str], Any] | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._client_factory = client_factory
        self._settings = settings

    @staticmethod
    def _default_client_factory(
        session_path: str, api_id: int, api_hash: str, progress_logger: logging.Logger | None,
    ) -> Any:
        from telethon import TelegramClient

        return TelegramClient(session_path, api_id, api_hash, base_logger=progress_logger)

    @asynccontextmanager
    async def _open_channel(
        self,
        config: dict[str, Any],
        scope: CollectionScope,
        *,
        lock_timeout: float,
    ) -> AsyncIterator[tuple[Any, Any]]:
        settings = self._settings or get_settings()
        api_id = config.get("api_id") or settings.tg_api_id or os.environ.get("TG_API_ID")
        api_hash = str(config.get("api_hash") or settings.tg_api_hash or os.environ.get("TG_API_HASH") or "").strip()
        if not api_id or not api_hash:
            raise CollectorSessionError("Telegram API credentials are required")
        session_name = config.get("session_name")
        if session_name is not None and not isinstance(session_name, str):
            raise ValueError("session_name must be a string")
        candidates = _resolve_session_candidates(settings, session_name)
        channel = str(config.get("channel") or "@example_channel_1").strip()
        failure: CollectorSessionError | None = None

        await scope.report(ProgressCode.WAIT_TELEGRAM)
        lock_deadline = time.monotonic() + lock_timeout
        while candidates:
            remaining = max(0.0, lock_deadline - time.monotonic())
            async with _acquire_session_lock(candidates, timeout=remaining) as active_stem:
                progress_logger = None
                if self._client_factory is None:
                    progress_logger = _TelegramProgressLogger(scope)
                    client = self._default_client_factory(str(active_stem), int(api_id), api_hash, progress_logger)
                else:
                    client = self._client_factory(str(active_stem), int(api_id), api_hash)
                try:
                    try:
                        async with asyncio.timeout(_CHANNEL_LOOKUP_TIMEOUT):
                            await client.connect()
                            if not await client.is_user_authorized():
                                raise _TelegramSessionUnauthorized("Telegram session is not authorized")
                            entity = await _resolve_channel(client, channel)
                    except (TelegramChannelUnavailable, _TelegramSessionUnauthorized) as exc:
                        if failure is None or isinstance(exc, TelegramChannelUnavailable):
                            failure = exc
                    else:
                        yield client, entity
                        return
                finally:
                    try:
                        await client.disconnect()
                    finally:
                        if progress_logger is not None:
                            await progress_logger.flush_reports()
            candidates.remove(active_stem)

        assert failure is not None
        raise failure

    async def verify_channel(self, config: dict[str, Any]) -> None:
        """Resolve the saved binding without scanning channel messages or creating a run."""
        async with asyncio.timeout(_VALIDATION_TIMEOUT):
            async with self._open_channel(config, CollectionScope((), ()), lock_timeout=_VALIDATION_LOCK_TIMEOUT):
                pass

    @staticmethod
    def doc_name(msg: Any) -> str:
        for attr in getattr(msg.document, "attributes", []) or []:
            if hasattr(attr, "file_name") and attr.file_name:
                return str(attr.file_name)
        return f"msg_{msg.id}.bin"

    @staticmethod
    def _scan_extracted_tree(
        ext_dir: Path,
        *,
        max_bytes: int,
        max_members: int,
        scrub: bool,
    ) -> tuple[int, int, bool]:
        file_count = 0
        total_bytes = 0
        for root, dirs, files in os.walk(ext_dir, followlinks=False):
            root_path = Path(root)
            for name in list(dirs):
                candidate = root_path / name
                if candidate.is_symlink():
                    if scrub:
                        candidate.unlink(missing_ok=True)
                    dirs.remove(name)
            for name in files:
                candidate = root_path / name
                if candidate.is_symlink():
                    if scrub:
                        candidate.unlink(missing_ok=True)
                    continue
                try:
                    resolved = candidate.resolve()
                except OSError:
                    continue
                if not resolved.is_relative_to(ext_dir):
                    if scrub:
                        candidate.unlink(missing_ok=True)
                    continue
                try:
                    st = candidate.lstat()
                except OSError:
                    continue
                file_count += 1
                total_bytes += st.st_size
                if file_count > max_members or total_bytes > max_bytes:
                    return file_count, total_bytes, True
        return file_count, total_bytes, False

    @classmethod
    def _run_7z_extract_bounded(
        cls,
        cmd: list[str],
        ext_dir: Path,
        *,
        max_bytes: int,
        max_members: int,
    ) -> bool:
        stderr_tail = ""
        if not hasattr(subprocess, "Popen"):
            completed = subprocess.run(cmd, capture_output=True, text=True, timeout=_ARCHIVE_EXTRACT_TIMEOUT_SECONDS)
            returncode = completed.returncode
            if returncode not in (0, 1):
                stderr_tail = sanitize_stderr_tail(completed.stderr)
        else:
            deadline = time.monotonic() + _ARCHIVE_EXTRACT_TIMEOUT_SECONDS
            with TemporaryFile(dir=ext_dir.parent) as stderr_file:
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)
                try:
                    while (returncode := proc.poll()) is None:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("Telegram archive extraction timed out")
                        _, _, exceeded = cls._scan_extracted_tree(
                            ext_dir, max_bytes=max_bytes, max_members=max_members, scrub=False
                        )
                        if exceeded:
                            proc.kill()
                            proc.wait()
                            return False
                        time.sleep(_ARCHIVE_WATCHDOG_POLL_SECONDS)
                except BaseException:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    raise
                if returncode not in (0, 1):
                    stderr_tail = read_stderr_tail(stderr_file)
        if returncode == 1:
            logging.getLogger(__name__).warning("7z reported non-fatal warning (rc=1); scanning extracted files")
        elif returncode:
            detail = f"7z rc={returncode}: {stderr_tail}" if stderr_tail else f"7z rc={returncode}"
            raise TelegramArchiveExtractionError("Telegram archive extraction failed", detail=detail)
        return True

    @classmethod
    def extract_and_scan(
        cls,
        archive: Path,
        password: str | Sequence[str],
        channel_label: str,
        msg_date: date | None,
        msg_id: int,
        rg_pattern: str = "",
        *,
        scope: CollectionScope,
        max_extracted_bytes: int = _MAX_ARCHIVE_EXTRACTED_BYTES,
        max_members: int = _MAX_ARCHIVE_MEMBERS,
    ) -> list[RawObservation]:
        """Extract archive if compressed (with zip-bomb guards & password fallback), stream rg hits, and clean up."""
        date_tag = msg_date.isoformat() if msg_date else "unknown"
        raw_label = f"{channel_label}_{date_tag}_{msg_id}"
        observations: list[RawObservation] = []

        def _collect_hits(target_path: Path) -> None:
            for raw_line in scan_scope_lines(target_path, scope, rg_pattern):
                parsed = parse_ulp_line(raw_line)
                if not parsed:
                    continue
                host, username, hit_pw = parsed
                if not matches_scope_target(host, username, scope.company_domains, scope.exclusion_patterns):
                    continue
                observations.append(
                    RawObservation(
                        domain=host,
                        login_host=host,
                        username=username,
                        password=hit_pw,
                        source_label="Telegram: channel drop",
                        occurred_date=msg_date,
                        raw_source_file=raw_label,
                        external_record_id=f"{channel_label}:{msg_id}",
                        metadata={"channel": channel_label, "msg_id": msg_id},
                    )
                )

        low = archive.name.lower()
        logger = logging.getLogger(__name__)
        if isinstance(password, str):
            pw_candidates = [password]
        else:
            pw_candidates = list(dict.fromkeys(str(p) for p in password)) or [""]
        try:
            if low.endswith(_ARCHIVE_SUFFIXES):
                last_error: TelegramArchiveExtractionError | None = None
                for pw in pw_candidates:
                    meta = inspect_archive_limits(archive, pw)
                    if meta is not None:
                        declared_members, declared_bytes = meta
                        if declared_members > max_members or declared_bytes > max_extracted_bytes:
                            logger.warning(
                                "Skipping Telegram archive msg=%s: declared members=%d bytes=%d exceed caps (%d / %d)",
                                msg_id,
                                declared_members,
                                declared_bytes,
                                max_members,
                                max_extracted_bytes,
                            )
                            return []
                    with TemporaryDirectory(
                        prefix="tg-extract-", dir=archive.parent, ignore_cleanup_errors=True,
                    ) as directory:
                        ext_dir = Path(directory).resolve()
                        cmd = ["7z", "x", "-y", "-snl-", f"-p{pw}", f"-o{ext_dir}", "--", str(archive)]
                        try:
                            completed = cls._run_7z_extract_bounded(
                                cmd, ext_dir, max_bytes=max_extracted_bytes, max_members=max_members
                            )
                        except TelegramArchiveExtractionError as exc:
                            last_error = exc
                            continue
                        if not completed:
                            logger.warning(
                                "Aborted Telegram archive msg=%s extraction: exceeded size or member limit",
                                msg_id,
                            )
                            return []
                        file_count, total_bytes, exceeded = cls._scan_extracted_tree(
                            ext_dir, max_bytes=max_extracted_bytes, max_members=max_members, scrub=True
                        )
                        if exceeded:
                            logger.warning(
                                "Skipping Telegram archive msg=%s scan: extracted files=%d bytes=%d exceed caps",
                                msg_id,
                                file_count,
                                total_bytes,
                            )
                            return []
                        if file_count > 0:
                            _collect_hits(ext_dir)
                        last_error = None
                        break
                if last_error is not None:
                    raise last_error
            else:
                _collect_hits(archive)
        finally:
            archive.unlink(missing_ok=True)
        return observations

    @staticmethod
    async def _fetch_channel_passwords(client: Any, entity: Any, label: str) -> list[str]:
        found: list[str] = []
        if hasattr(client, "get_messages"):
            try:
                from telethon.tl.types import InputMessagesFilterPinned

                pinned = await client.get_messages(entity, filter=InputMessagesFilterPinned(), limit=5)
                if pinned:
                    for pmsg in pinned if isinstance(pinned, list) else [pinned]:
                        found.extend(extract_message_passwords(pmsg))
            except Exception:
                pass
        if callable(client):
            try:
                from telethon.tl.functions.channels import GetFullChannelRequest

                full = await client(GetFullChannelRequest(entity))
                about = str(getattr(getattr(full, "full_chat", None), "about", "") or "")
                if about:
                    found.extend(extract_passwords_from_text(about))
            except Exception:
                pass
        if label and not label.lstrip("-").isdigit():
            found.extend([label, f"@{label}", f"t.me/{label}"])
        return _dedupe_passwords([found], limit=8)

    @staticmethod
    def _neighbor_passwords(item: _PendingDownload, scanned: Sequence[_ScannedMessage]) -> list[str]:
        related: list[str] = []
        for other in scanned:
            if other.msg_id == item.msg_id or not other.passwords:
                continue
            same_group = item.grouped_id is not None and other.grouped_id == item.grouped_id
            is_reply = other.reply_to_msg_id == item.msg_id or (
                item.reply_to_msg_id is not None and other.msg_id == item.reply_to_msg_id
            )
            near_text = (
                not other.has_document
                and abs(other.msg_id - item.msg_id) <= _ADJACENT_PW_MAX_ID_DELTA
                and (
                    item.msg_dt is None
                    or other.msg_dt is None
                    or abs((other.msg_dt - item.msg_dt).total_seconds()) <= _ADJACENT_PW_MAX_SECONDS
                )
            )
            if same_group or is_reply or near_text:
                related.extend(other.passwords)
        return related

    @staticmethod
    def _supports_paged_iter(client: Any) -> bool:
        iter_fn = getattr(client, "iter_messages", None)
        if iter_fn is None:
            return False
        try:
            params = inspect.signature(iter_fn).parameters
        except (TypeError, ValueError):
            return False
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        return has_varkw or ("offset_id" in params and "limit" in params)

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
        *,
        scope: CollectionScope,
    ) -> CollectorResult:
        settings = self._settings or get_settings()
        raw_lookback = config.get("lookback_days")
        has_legacy_lookback = any(
            config.get(key) is not None for key in ("hours", "catch_up", "max_catchup_days")
        )
        max_bytes = int(float(config.get("max_gb", 4.0)) * (1024**3))
        raw_budget = config.get("max_run_minutes")
        max_run_minutes = float(raw_budget) if raw_budget is not None else 0.0
        raw_conns = config.get("download_connections", 4)
        download_connections = max(1, min(4, int(raw_conns))) if raw_conns is not None else 4
        exclude_keywords = parse_exclude_keywords(config.get("exclude_filename_keywords"))
        config_passwords = parse_archive_passwords(config.get("archive_passwords"))
        rg_pattern = str(config.get("rg_pattern") or "")
        scratch_dir = Path(settings.scratch_dir)

        now = datetime.now(UTC)
        if raw_lookback is not None:
            cutoff = now - timedelta(days=float(raw_lookback))
        elif has_legacy_lookback:
            hours = int(config.get("hours", 24))
            catch_up = bool(config.get("catch_up", True))
            max_days = int(config.get("max_catchup_days", 14))
            cutoff = channel_cutoff(checkpoint, now=now, hours=hours, catch_up=catch_up, max_days=max_days)
        else:
            cutoff = now - timedelta(days=14)
        seen_list: list[int] = [int(x) for x in (checkpoint.get("seen") or [])]
        persisted_seen: list[int] = list(seen_list)
        done_ids = set(seen_list)
        raw_failures = checkpoint.get("extract_failures")
        extract_failures: dict[str, int] = (
            {str(k): int(v) for k, v in raw_failures.items() if str(k).isdigit() and int(v) > 0}
            if isinstance(raw_failures, dict)
            else {}
        )

        def _checkpoint_payload(seen_values: Sequence[int], *, last_run: str | None = None) -> dict[str, Any]:
            payload: dict[str, Any] = {
                **checkpoint,
                "seen": sorted(set(seen_values))[-5_000:],
            }
            if extract_failures:
                recent_keys = list(extract_failures.keys())[-_MAX_TRACKED_EXTRACT_FAILURES:]
                payload["extract_failures"] = {k: extract_failures[k] for k in recent_keys}
            else:
                payload.pop("extract_failures", None)
            if last_run is not None:
                payload["last_run"] = last_run
            return payload

        async def _persist_seen(msg_id: int) -> None:
            done_ids.add(msg_id)
            seen_list.append(msg_id)
            persisted_seen.append(msg_id)
            extract_failures.pop(str(msg_id), None)
            await scope.save_checkpoint(_checkpoint_payload(persisted_seen))

        async def _persist_extract_failure(msg_id: int) -> None:
            key = str(msg_id)
            attempts = extract_failures.get(key, 0) + 1
            if attempts >= _MAX_EXTRACT_ATTEMPTS:
                await _persist_seen(msg_id)
            else:
                extract_failures[key] = attempts
                await scope.save_checkpoint(_checkpoint_payload(persisted_seen))

        observations: list[RawObservation] = []
        preview_logs: list[str] = []
        candidates = 0
        filtered = 0
        oversized = 0
        downloaded = 0
        failed_extractions = 0
        budget_reached = False
        channel_passwords: list[str] = []
        ch_id = ""
        label = ""
        scan_started = 0.0

        session_stack: AsyncExitStack | None = None
        active_client: Any = None
        active_entity: Any = None

        async def _release_session() -> None:
            nonlocal session_stack, active_client, active_entity
            if session_stack is not None:
                stack = session_stack
                session_stack = None
                active_client = None
                active_entity = None
                await stack.aclose()

        async def _ensure_session() -> tuple[Any, Any]:
            nonlocal session_stack, active_client, active_entity
            if active_client is None or active_entity is None:
                session_stack = AsyncExitStack()
                try:
                    active_client, active_entity = await session_stack.enter_async_context(
                        self._open_channel(
                            config, scope, lock_timeout=_VALIDATION_LOCK_TIMEOUT if dry_run else _RUN_LOCK_TIMEOUT,
                        ),
                    )
                except BaseException:
                    await _release_session()
                    raise
            return active_client, active_entity

        try:
            client, entity = await _ensure_session()
            ch_id = str(entity.id)
            label = str(getattr(entity, "username", None) or ch_id)
            await scope.report(ProgressCode.SCAN_TELEGRAM)
            scan_started = time.monotonic()
            if not dry_run:
                channel_passwords = await self._fetch_channel_passwords(client, entity, label)

            dl_dir = scratch_dir / "tg_dl"
            if not dry_run:
                dl_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(dl_dir, 0o700)

            batch_size = max(1, int(self._SCAN_BATCH_SIZE))
            overlap = _ADJACENT_PW_MAX_ID_DELTA
            paged = self._supports_paged_iter(client)
            next_offset_id = 0
            prev_tail_scanned: list[_ScannedMessage] = []
            legacy_stream: list[Any] | None = None
            legacy_pos = 0

            if not paged:
                legacy_stream = []
                async for msg in client.iter_messages(entity, offset_date=now):
                    msg_dt = getattr(msg, "date", None)
                    aware_dt = (
                        (msg_dt.replace(tzinfo=UTC) if msg_dt.tzinfo is None else msg_dt)
                        if msg_dt is not None
                        else None
                    )
                    if aware_dt is not None and aware_dt < cutoff:
                        break
                    legacy_stream.append(msg)

            def _to_scanned(m: Any) -> tuple[_ScannedMessage, datetime | None, Any, list[str], Any, int | None]:
                m_dt = getattr(m, "date", None)
                m_aware = (
                    (m_dt.replace(tzinfo=UTC) if m_dt.tzinfo is None else m_dt)
                    if m_dt is not None
                    else None
                )
                m_doc = getattr(m, "document", None)
                m_pws = extract_message_passwords(m)
                m_grp = getattr(m, "grouped_id", None)
                m_reply = getattr(m, "reply_to", None)
                m_reply_id = getattr(m, "reply_to_msg_id", None) or getattr(m_reply, "reply_to_msg_id", None)
                rec = _ScannedMessage(
                    msg_id=int(m.id),
                    msg_dt=m_aware,
                    grouped_id=m_grp,
                    reply_to_msg_id=int(m_reply_id) if m_reply_id is not None else None,
                    has_document=(m_doc is not None),
                    passwords=m_pws,
                )
                return rec, m_aware, m_doc, m_pws, m_grp, (int(m_reply_id) if m_reply_id is not None else None)

            while True:
                if not dry_run and max_run_minutes > 0 and (time.monotonic() - scan_started) >= max_run_minutes * 60:
                    budget_reached = True
                    await scope.report(ProgressCode.TIME_BUDGET_REACHED, count=int(round(max_run_minutes)))
                    break

                raw_batch: list[Any] = []
                reached_cutoff = False
                if paged:
                    client, entity = await _ensure_session()
                    iter_kwargs: dict[str, Any] = {"limit": batch_size + overlap}
                    if next_offset_id > 0:
                        iter_kwargs["offset_id"] = next_offset_id
                    else:
                        iter_kwargs["offset_date"] = now
                    async for msg in client.iter_messages(entity, **iter_kwargs):
                        msg_dt = getattr(msg, "date", None)
                        aware_dt = (
                            (msg_dt.replace(tzinfo=UTC) if msg_dt.tzinfo is None else msg_dt)
                            if msg_dt is not None
                            else None
                        )
                        if aware_dt is not None and aware_dt < cutoff:
                            reached_cutoff = True
                            break
                        raw_batch.append(msg)
                else:
                    assert legacy_stream is not None
                    raw_batch = legacy_stream[legacy_pos : legacy_pos + batch_size + overlap]
                    if legacy_pos + len(raw_batch) >= len(legacy_stream):
                        reached_cutoff = True

                if not raw_batch:
                    break

                has_more = (not reached_cutoff) and len(raw_batch) > batch_size
                process_slice = raw_batch[:batch_size] if has_more else raw_batch

                batch_scanned_all = [_to_scanned(m) for m in raw_batch]
                neighbor_context = [*prev_tail_scanned, *(entry[0] for entry in batch_scanned_all)]
                batch_pending: list[_PendingDownload] = []

                for m, (_rec, aware_dt, doc, msg_passwords, grouped_id, reply_to_msg_id) in zip(
                    process_slice, batch_scanned_all[: len(process_slice)], strict=True
                ):
                    if m.id in done_ids or doc is None:
                        continue
                    fname = self.doc_name(m)
                    if should_skip_filename(fname, exclude_keywords) is not None:
                        filtered += 1
                        await scope.report(ProgressCode.SKIP_FILTERED, item=m.id)
                        if not dry_run:
                            await _persist_seen(int(m.id))
                        continue
                    doc_size = int(getattr(doc, "size", 0) or 0)
                    if doc_size > max_bytes:
                        oversized += 1
                        await scope.report(ProgressCode.SKIP_OVERSIZED, item=m.id, size=doc_size)
                        if not dry_run:
                            await _persist_seen(int(m.id))
                        continue
                    if dry_run:
                        candidates += 1
                        await scope.report(ProgressCode.PREVIEW_FILE, item=m.id, size=doc_size)
                        if len(preview_logs) < _MAX_PREVIEW_LOGS:
                            preview_logs.append(ProgressCode.PREVIEW_FILE.format(item=int(m.id), size=doc_size)[1])
                        continue
                    msg_dt = getattr(m, "date", None)
                    batch_pending.append(
                        _PendingDownload(
                            msg_id=int(m.id),
                            doc_size=doc_size,
                            fname=fname,
                            passwords=msg_passwords,
                            msg_date=msg_dt.date() if msg_dt is not None else None,
                            msg=m,
                            msg_dt=aware_dt,
                            grouped_id=grouped_id,
                            reply_to_msg_id=reply_to_msg_id,
                        )
                    )

                for item in batch_pending:
                    neighbor_pws = self._neighbor_passwords(item, neighbor_context)
                    explicit = _dedupe_passwords([item.passwords, neighbor_pws, config_passwords, channel_passwords])
                    item.passwords = _dedupe_passwords([explicit, [""]] if explicit else [[""]])

                if not dry_run and batch_pending:
                    for idx, item in enumerate(batch_pending):
                        if max_run_minutes > 0 and (time.monotonic() - scan_started) >= max_run_minutes * 60:
                            budget_reached = True
                            await scope.report(ProgressCode.TIME_BUDGET_REACHED, count=int(round(max_run_minutes)))
                            break

                        was_released = active_client is None
                        client, entity = await _ensure_session()
                        dl_msg = item.msg
                        if was_released and hasattr(client, "get_messages"):
                            refreshed = await client.get_messages(entity, ids=item.msg_id)
                            if refreshed is not None and getattr(refreshed, "document", None) is not None:
                                dl_msg = refreshed

                        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", item.fname)
                        dest = dl_dir / f"{ch_id}_{item.msg_id}_{safe}"
                        await scope.report(ProgressCode.DOWNLOAD_MESSAGE, item=item.msg_id, size=item.doc_size)
                        await self._download(client, dl_msg, dest, scope, connections=download_connections)
                        downloaded += 1

                        # Release session flock before slow archive extraction so other workers can use this account.
                        if _should_yield_lock(item.fname, item.doc_size) or idx == len(batch_pending) - 1:
                            await _release_session()

                        await scope.report(ProgressCode.SCAN_MESSAGE, item=item.msg_id)
                        pw_arg: str | tuple[str, ...] = (
                            tuple(item.passwords)
                            if len(item.passwords) > 1
                            else (item.passwords[0] if item.passwords else "")
                        )
                        # Keep a read handle across unlink so scratch cleanup stays unconditional.
                        retain = scope.on_failed_archive if dest.suffix.lower() in _ARCHIVE_SUFFIXES else None
                        with dest.open("rb") if retain else nullcontext() as original:
                            try:
                                msg_obs = await asyncio.to_thread(
                                    self.extract_and_scan,
                                    dest,
                                    pw_arg,
                                    label,
                                    item.msg_date,
                                    item.msg_id,
                                    rg_pattern,
                                    scope=scope,
                                )
                            except (TelegramArchiveExtractionError, TimeoutError, subprocess.TimeoutExpired, RuntimeError) as exc:
                                failed_extractions += 1
                                detail = exc.detail if isinstance(exc, TelegramArchiveExtractionError) else str(exc)
                                await scope.report(ProgressCode.SKIP_EXTRACT_FAILED, item=item.msg_id, detail=detail)
                                if retain and original is not None:
                                    try:
                                        saved = await retain(original, item.msg_id, dest.suffix.lower())
                                        code = (
                                            ProgressCode.ARCHIVE_RETAINED
                                            if saved
                                            else ProgressCode.SKIP_ARCHIVE_RETENTION
                                        )
                                    except OSError:
                                        code = ProgressCode.SKIP_ARCHIVE_STORAGE
                                    await scope.report(code, item=item.msg_id)
                                await _persist_extract_failure(item.msg_id)
                                continue
                        observations.extend(msg_obs)
                        extract_failures.pop(str(item.msg_id), None)
                        if msg_obs:
                            done_ids.add(item.msg_id)
                            seen_list.append(item.msg_id)
                        else:
                            await _persist_seen(item.msg_id)
                        await scope.report(ProgressCode.SCANNED_MESSAGE, item=item.msg_id, count=len(msg_obs))

                if budget_reached or not has_more:
                    break

                prev_tail_scanned = [
                    entry[0] for entry in batch_scanned_all[max(0, len(process_slice) - overlap) : len(process_slice)]
                ]
                next_offset_id = int(process_slice[-1].id)
                if not paged:
                    legacy_pos += len(process_slice)
        except TimedOutError:
            raise TimeoutError("Telegram request timed out") from None
        except FloodWaitError as exc:
            raise TelegramFloodWaitError(int(getattr(exc, "seconds", 0) or 0)) from None
        finally:
            await _release_session()

        now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
        if dry_run:
            updated_cp = None
        elif budget_reached:
            # Preserve last_run so the next run resumes remaining older messages, while keeping all scanned seen IDs.
            updated_cp = _checkpoint_payload(seen_list)
        else:
            updated_cp = _checkpoint_payload(seen_list, last_run=now_str)
        summary_line = f"Telegram downloaded={downloaded} filtered={filtered} oversized={oversized}"
        if failed_extractions:
            summary_line += f" failed_extractions={failed_extractions}"
        if budget_reached:
            summary_line += f" stopped=time_budget({int(round(max_run_minutes))}m)"
        return CollectorResult(
            observations=observations,
            updated_checkpoint=updated_cp,
            logs=[summary_line, *preview_logs],
            metrics={
                "candidates": candidates if dry_run else downloaded,
                "downloaded": downloaded,
                "filtered": filtered,
                "oversized": oversized,
                "failed_extractions": failed_extractions,
                "observations": len(observations),
                "budget_reached": budget_reached,
            },
        )

    @staticmethod
    async def _open_parallel_sender(client: Any, dc_id: int, *, auth_key: Any | None = None) -> Any:
        if dc_id != client.session.dc_id and auth_key is None:
            return await client._create_exported_sender(dc_id)
        from telethon.network import MTProtoSender
        from telethon.tl.alltlobjects import LAYER
        from telethon.tl.functions import InvokeWithLayerRequest
        from telethon.tl.functions.help import GetConfigRequest

        dc = await client._get_dc(dc_id)
        sender = MTProtoSender(auth_key or client.session.auth_key, loggers=client._log)
        await sender.connect(
            client._connection(
                dc.ip_address,
                dc.port,
                dc.id,
                loggers=client._log,
                proxy=client._proxy,
                local_addr=client._local_addr,
            )
        )
        init_req = client._init_request
        init_req.query = GetConfigRequest()
        await sender.send(InvokeWithLayerRequest(LAYER, init_req))
        return sender

    @classmethod
    async def _download_parallel(
        cls,
        client: Any,
        msg: Any,
        dest: Path,
        scope: CollectionScope,
        *,
        connections: int = 4,
        chunk_size: int = 512 * 1024,
    ) -> bool:
        doc = getattr(msg, "document", None)
        doc_size = int(getattr(doc, "size", 0) or 0)
        dc_id = getattr(doc, "dc_id", None)
        access_hash = getattr(doc, "access_hash", None)
        file_ref = getattr(doc, "file_reference", None)
        doc_id = getattr(doc, "id", None)
        if (
            connections <= 1
            or doc_size < 2 * 1024 * 1024
            or dc_id is None
            or doc_id is None
            or access_hash is None
            or file_ref is None
            or not hasattr(client, "_create_exported_sender")
        ):
            return False

        from telethon.tl.functions.upload import GetFileRequest
        from telethon.tl.types import InputDocumentFileLocation

        location = InputDocumentFileLocation(
            id=doc_id,
            access_hash=access_hash,
            file_reference=file_ref,
            thumb_size="",
        )
        offsets = list(range(0, doc_size, chunk_size))
        worker_count = min(connections, len(offsets))
        queue: asyncio.Queue[int] = asyncio.Queue()
        for off in offsets:
            queue.put_nowait(off)

        senders: list[Any] = []
        tasks: list[asyncio.Task[None]] = []
        fd: int | None = None
        received = 0
        last_reported = 0
        flood_threshold = int(getattr(client, "flood_sleep_threshold", 60) or 60)
        try:
            first_sender = await cls._open_parallel_sender(client, int(dc_id))
            senders.append(first_sender)
            shared_auth_key = getattr(first_sender, "auth_key", None)
            for _ in range(worker_count - 1):
                senders.append(await cls._open_parallel_sender(client, int(dc_id), auth_key=shared_auth_key))
            fd = os.open(str(dest), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)

            async def _worker(sender: Any) -> None:
                nonlocal received, last_reported
                while True:
                    try:
                        offset = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        while True:
                            try:
                                result = await sender.send(
                                    GetFileRequest(location=location, offset=offset, limit=chunk_size)
                                )
                                break
                            except FloodWaitError as exc:
                                wait_s = int(getattr(exc, "seconds", 0) or 0)
                                if wait_s > flood_threshold:
                                    raise TelegramFloodWaitError(wait_s) from None
                                await asyncio.sleep(wait_s + 1)
                        chunk = getattr(result, "bytes", b"")
                        if not chunk:
                            raise RuntimeError("Empty chunk returned from Telegram")
                        view = memoryview(chunk)
                        pos = 0
                        while pos < len(view):
                            written = os.pwrite(fd, view[pos:], offset + pos)
                            if written <= 0:
                                raise RuntimeError("Short positional write during parallel download")
                            pos += written
                        received += pos
                        if scope.on_progress is not None and received - last_reported >= _TRANSFER_PROGRESS_BYTES:
                            last_reported = received
                            await scope.report(
                                ProgressCode.TRANSFER_MESSAGE, item=msg.id, size=received, count=doc_size
                            )
                    finally:
                        queue.task_done()

            tasks = [asyncio.create_task(_worker(s)) for s in senders]
            await asyncio.gather(*tasks)
            actual_size = os.fstat(fd).st_size
            if received < doc_size or actual_size != doc_size:
                raise RuntimeError(f"Short parallel download: wrote={received} size={actual_size} expected={doc_size}")
            return True
        except Exception as exc:
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            tasks = []
            if fd is not None:
                os.close(fd)
                fd = None
            dest.unlink(missing_ok=True)
            if isinstance(exc, TelegramFloodWaitError):
                raise
            if isinstance(exc, FloodWaitError):
                wait_s = int(getattr(exc, "seconds", 0) or 0)
                if wait_s > flood_threshold:
                    raise TelegramFloodWaitError(wait_s) from None
            detail = (
                f"{type(exc).__name__} {int(getattr(exc, 'seconds', 0) or 0)}s"
                if isinstance(exc, FloodWaitError)
                else type(exc).__name__
            )
            logging.getLogger(__name__).warning(
                "Parallel Telegram download failed for msg=%s (%s); falling back to sequential",
                msg.id,
                detail,
            )
            return False
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if fd is not None:
                os.close(fd)
            if senders:
                await asyncio.gather(*(s.disconnect() for s in senders), return_exceptions=True)

    @classmethod
    async def _download(
        cls, client: Any, msg: Any, dest: Path, scope: CollectionScope, *, connections: int = 4
    ) -> None:
        if await cls._download_parallel(client, msg, dest, scope, connections=connections):
            return

        if scope.on_progress is None:
            await client.download_media(msg, file=str(dest))
            return

        last_reported = 0

        async def progress(received: int, total: int) -> None:
            nonlocal last_reported
            if received - last_reported >= _TRANSFER_PROGRESS_BYTES:
                last_reported = received
                await scope.report(ProgressCode.TRANSFER_MESSAGE, item=msg.id, size=received, count=total)

        await client.download_media(msg, file=str(dest), progress_callback=progress)
