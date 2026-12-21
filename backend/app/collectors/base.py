import re
import subprocess
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from app.domain.classifiers import normalize_domain_and_url
from app.domain.run_logs import ProgressCode

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SEVENZIP_PW_FLAG_RE = re.compile(r"-p\S+")
_STDERR_TAIL_MAX_CHARS = 800
_STDERR_READ_TAIL_BYTES = 16 * 1024


def sanitize_stderr_tail(raw: bytes | str | None, *, max_chars: int = _STDERR_TAIL_MAX_CHARS) -> str:
    """Return a clean, bounded tail of subprocess stderr safe for run logs."""
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    text = _SEVENZIP_PW_FLAG_RE.sub("-p***", text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    joined = " | ".join(lines)
    if len(joined) > max_chars:
        return "..." + joined[-(max_chars - 3) :]
    return joined


def read_stderr_tail(handle: BinaryIO, *, max_chars: int = _STDERR_TAIL_MAX_CHARS) -> str:
    """Read the last bytes of a seekable stderr file handle and return a sanitized tail."""
    try:
        handle.seek(0, 2)
        size = handle.tell()
        handle.seek(max(0, size - _STDERR_READ_TAIL_BYTES))
        return sanitize_stderr_tail(handle.read(), max_chars=max_chars)
    except OSError:
        return ""


class CollectorSessionError(RuntimeError):
    """A collector could not use its configured session."""


class CollectorBusyError(CollectorSessionError):
    """A shared collector resource is busy; retry later without pausing scheduling."""


class CollectorRuntimeError(RuntimeError):
    """The collector runtime could not complete the operation."""


@dataclass(frozen=True, slots=True)
class CollectionScope:
    company_domains: tuple[str, ...]
    exclusion_patterns: tuple[str, ...]
    on_progress: Callable[[str, str], Awaitable[None]] | None = field(default=None, repr=False, compare=False)
    on_checkpoint: Callable[[dict[str, Any]], Awaitable[None]] | None = field(default=None, repr=False, compare=False)
    on_failed_archive: Callable[[BinaryIO, int, str], Awaitable[bool]] | None = field(
        default=None, repr=False, compare=False
    )

    async def report(
        self,
        code: ProgressCode,
        *,
        item: int = 0,
        size: int = 0,
        count: int = 0,
        detail: str | None = None,
    ) -> None:
        if self.on_progress is not None:
            level, message = ProgressCode(code).format(item=item, size=size, count=count)
            clean_detail = sanitize_stderr_tail(detail) if detail else ""
            if clean_detail:
                message = f"{message} ({clean_detail})"
            await self.on_progress(level, message)

    async def save_checkpoint(self, checkpoint: dict[str, Any]) -> None:
        if self.on_checkpoint is not None:
            await self.on_checkpoint(checkpoint)


@dataclass(slots=True)
class RawObservation:
    """Normalized candidate finding produced by a collector before ingest."""

    domain: str
    username: str
    password: str
    source_label: str
    login_host: str | None = None
    source_url: str | None = None
    occurred_date: date | None = None
    discovered_at: datetime | None = None
    raw_source_file: str | None = None
    breach_name: str | None = None
    victim_hash: str | None = None
    external_record_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class FetchArtifact:
    """Raw file fetched during Stage 1 (`fetch`) subject to retention policy."""

    filename: str
    content: bytes
    content_type: str = "application/octet-stream"


@dataclass(slots=True)
class CollectorResult:
    """Result returned by a collector plugin run."""

    observations: list[RawObservation] = field(default_factory=list)
    artifacts: list[FetchArtifact] = field(default_factory=list)
    updated_checkpoint: dict[str, Any] | None = None
    logs: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


class CollectorPlugin(Protocol):
    kind: str

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
        *,
        scope: CollectionScope,
    ) -> CollectorResult: ...


class CollectorRegistry:
    """Explicit registry of `CollectorPlugin` implementations."""

    def __init__(self) -> None:
        self._plugins: dict[str, CollectorPlugin] = {}

    def register(self, plugin: CollectorPlugin) -> None:
        self._plugins[plugin.kind] = plugin

    def get(self, kind: str) -> CollectorPlugin:
        if kind not in self._plugins:
            raise KeyError(f"Unsupported collector kind: {kind!r}")
        return self._plugins[kind]

    def list_kinds(self) -> list[str]:
        return sorted(self._plugins.keys())


_MAX_RG_PATTERN_LENGTH = 256


def validate_rg_pattern(pattern: object) -> str:
    """Validate an optional ripgrep pattern against flag injection, control chars, and invalid regex."""
    if not isinstance(pattern, str):
        raise ValueError("config.rg_pattern must be a string")
    stripped = pattern.strip()
    if not stripped:
        return ""
    if len(stripped) > _MAX_RG_PATTERN_LENGTH:
        raise ValueError(f"config.rg_pattern exceeds {_MAX_RG_PATTERN_LENGTH} characters")
    if stripped.startswith("-"):
        raise ValueError("config.rg_pattern cannot start with '-'")
    if "\0" in stripped or "\n" in stripped or "\r" in stripped:
        raise ValueError("config.rg_pattern cannot contain control characters")
    try:
        re.compile(stripped)
    except re.error as exc:
        raise ValueError(f"Invalid config.rg_pattern regex: {exc}") from exc
    return stripped


def inspect_archive_limits(archive: Path, password: str = "") -> tuple[int, int] | None:
    """Inspect archive member count and total uncompressed bytes via `7z l -slt` without extracting."""
    cmd = ["7z", "l", "-slt", f"-p{password}", "--", str(archive)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None

    in_entries = False
    member_count = 0
    total_bytes = 0
    has_path = False
    is_folder = False
    entry_size = 0

    def _flush() -> None:
        nonlocal member_count, total_bytes, has_path, is_folder, entry_size
        if has_path and not is_folder:
            member_count += 1
            total_bytes += entry_size
        has_path = False
        is_folder = False
        entry_size = 0

    for line in proc.stdout.splitlines():
        if not in_entries:
            if line.strip() == "----------":
                in_entries = True
            continue
        if not line.strip():
            _flush()
            continue
        if line.startswith("Path = "):
            if has_path:
                _flush()
            has_path = True
        elif line.startswith("Folder = "):
            is_folder = line.split("=", 1)[1].strip() == "+"
        elif line.startswith("Size = "):
            raw_size = line.split("=", 1)[1].strip()
            if raw_size.isdigit():
                entry_size = int(raw_size)
    _flush()
    return member_count, total_bytes


def scan_scope_lines(
    target: Path, scope: CollectionScope, extra_pattern: str = "", *, timeout: float = 300.0
) -> Iterator[str]:
    """Stream non-empty ripgrep scope hits from `target` without buffering stdout."""
    if not scope.company_domains:
        return iter(())
    patterns = [re.escape(domain) for domain in scope.company_domains]
    validated_extra = validate_rg_pattern(extra_pattern) if extra_pattern else ""
    if validated_extra:
        patterns.append(validated_extra)
    command = ["rg", "-i", "-N", "--no-heading", "--no-filename", "--no-ignore", "--hidden"]
    for pattern in patterns:
        command.extend(("-e", pattern))
    full_cmd = [*command, "--", str(target)]

    def _stream() -> Iterator[str]:
        stderr_file = tempfile.SpooledTemporaryFile(max_size=65_536, mode="w+b")
        proc = subprocess.Popen(full_cmd, stdout=subprocess.PIPE, stderr=stderr_file, text=True)
        timed_out = False
        finished = False
        deadline = time.monotonic() + timeout

        def _on_timeout() -> None:
            nonlocal timed_out
            timed_out = True
            proc.kill()

        timer = threading.Timer(timeout, _on_timeout)
        timer.start()
        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                stripped = raw_line.rstrip("\r\n")
                if stripped.strip():
                    yield stripped
            remaining = max(0.0, deadline - time.monotonic())
            rc = proc.wait(timeout=remaining)
            finished = True
            stderr_tail = read_stderr_tail(stderr_file) if rc not in (0, 1) else ""
        finally:
            timer.cancel()
            if proc.stdout is not None:
                proc.stdout.close()
            if not finished:
                proc.kill()
            stderr_file.close()
        if timed_out:
            raise subprocess.TimeoutExpired(full_cmd, timeout)
        if rc not in (0, 1):
            msg = f"ripgrep scope scan failed (rc={rc}): {stderr_tail}" if stderr_tail else f"ripgrep scope scan failed (rc={rc})"
            raise RuntimeError(msg)

    return _stream()


def parse_ulp_line(line: str) -> tuple[str, str, str] | None:
    """Parse `url_or_host:username:password` preserving colons in passwords."""
    s = line.rstrip("\r\n")
    if not s or ":" not in s:
        return None
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)(.+)$", s)
    rest = m.group(2) if m else s
    m_ulp = re.match(r"^([^:/]+(?::\d+/[^:]*|/[^:]*)?):([^:]+):(.*)$", rest)
    if not m_ulp:
        return None
    url_part, user, pw = m_ulp.groups()
    host, _ = normalize_domain_and_url(url_part, None)
    user = user.strip()
    if not host or not user or len(user) > 254:
        return None
    return host, user, pw
