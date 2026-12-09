import re
import subprocess
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Protocol

from app.domain.classifiers import normalize_domain_and_url
from app.domain.run_logs import ProgressCode


class CollectorSessionError(RuntimeError):
    """A collector could not use its configured session."""


class CollectorRuntimeError(RuntimeError):
    """The collector runtime could not complete the operation."""


@dataclass(frozen=True, slots=True)
class CollectionScope:
    company_domains: tuple[str, ...]
    exclusion_patterns: tuple[str, ...]
    on_progress: Callable[[str, str], Awaitable[None]] | None = field(default=None, repr=False, compare=False)
    on_checkpoint: Callable[[dict[str, Any]], Awaitable[None]] | None = field(default=None, repr=False, compare=False)

    async def report(self, code: ProgressCode, *, item: int = 0, size: int = 0, count: int = 0) -> None:
        if self.on_progress is not None:
            await self.on_progress(*ProgressCode(code).format(item=item, size=size, count=count))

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


def scan_scope_lines(target: Path, scope: CollectionScope, extra_pattern: str = "") -> list[str]:
    if not scope.company_domains:
        return []
    patterns = [re.escape(domain) for domain in scope.company_domains]
    validated_extra = validate_rg_pattern(extra_pattern) if extra_pattern else ""
    if validated_extra:
        patterns.append(validated_extra)
    command = ["rg", "-i", "-N", "--no-heading"]
    for pattern in patterns:
        command.extend(("-e", pattern))
    result = subprocess.run([*command, "--", str(target)], capture_output=True, text=True, timeout=300)
    if result.returncode not in (0, 1):
        raise RuntimeError("ripgrep scope scan failed")
    return [line for line in result.stdout.splitlines() if line.strip()]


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
