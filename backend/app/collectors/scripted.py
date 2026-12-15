import asyncio
import tempfile
import time
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.base import (
    CollectionScope,
    CollectorBusyError,
    CollectorResult,
    CollectorRuntimeError,
    CollectorSessionError,
    RawObservation,
    parse_ulp_line,
)
from app.config import Settings
from app.domain.classifiers import matches_scope_target
from app.domain.enums import SourceKind
from app.domain.run_logs import ProgressCode
from app.script_runtime.protocol import CHUNK_SIZE, CONTROL_LIMIT, ITEM_ID, MAX_ITEMS, FetchPolicy
from app.script_runtime.runner import read_frame, write_frame
from app.services.collector_scripts import ScriptBinding, approved_script

_MAX_LINE_BYTES = 8 * 1024
_MAX_FINDINGS = 250_000


def _bounded_lines(content: BinaryIO):
    while line := content.readline(_MAX_LINE_BYTES + 1):
        if len(line) > _MAX_LINE_BYTES:
            while line and not line.endswith(b"\n"):
                line = content.readline(_MAX_LINE_BYTES + 1)
            continue
        yield line.decode("utf-8", errors="replace")


def _scan(content: BinaryIO, file_id: str, scope: CollectionScope, max_matches: int) -> list[RawObservation]:
    observations: list[RawObservation] = []
    for line in _bounded_lines(content):
        parsed = parse_ulp_line(line)
        if parsed is None:
            continue
        host, username, password = parsed
        if not matches_scope_target(host, username, scope.company_domains, scope.exclusion_patterns):
            continue
        observations.append(RawObservation(
            domain=host,
            login_host=host,
            username=username,
            password=password,
            source_label="Secretline: ulp dump",
            raw_source_file=file_id,
            external_record_id=file_id,
            metadata={"file_id": file_id, "dump_title": file_id},
        ))
        if len(observations) > max_matches:
            raise ValueError("Scripted collection exceeded the observation limit")
    return observations


class ScriptedCollector:
    kind = SourceKind.SCRIPTED.value
    busy_wait_seconds: float = 120.0
    busy_poll_seconds: float = 2.0

    def __init__(self, settings: Settings, factory: async_sessionmaker[AsyncSession]) -> None:
        self.settings = settings
        self.factory = factory

    async def collect(
        self, config: dict[str, Any], checkpoint: dict[str, Any], dry_run: bool = False, *, scope: CollectionScope,
    ) -> CollectorResult:
        binding = ScriptBinding.model_validate({"version_id": config.get("version_id")})
        seen = [str(item) for item in (checkpoint.get("seen_ids") or [])][-2_000:]
        async with self.factory() as session:
            version = await approved_script(session, binding)
            policy = FetchPolicy.model_validate(version.policy)

        observations: list[RawObservation] = []
        fetched: list[str] = []
        ignored: list[str] = []
        received = 0
        await scope.report(ProgressCode.SCRIPT_DISCOVER)
        busy_deadline = time.monotonic() + (0.0 if dry_run else self.busy_wait_seconds)
        try:
            while True:
                retry_busy = False
                async with asyncio.timeout(policy.timeout_seconds + 15):
                    reader, writer = await asyncio.open_unix_connection(
                        self.settings.script_runner_socket, limit=CONTROL_LIMIT
                    )
                    try:
                        await write_frame(writer, {
                            "code": version.code, "sha256": version.sha256, "policy": policy.model_dump(),
                            "seen_ids": seen, "dry_run": dry_run,
                        })
                        while True:
                            frame = await read_frame(reader)
                            if frame.get("status") == "busy" and not fetched:
                                retry_busy = True
                                break
                            if frame.get("status") == "timeout":
                                raise TimeoutError("Scripted collector timed out")
                            if frame.get("status") == "session_expired":
                                raise CollectorSessionError("Scripted collector session expired")
                            if frame.get("status") == "done":
                                skipped, planned = frame.get("skipped"), frame.get("items")
                                ignored = frame.get("ignored", [])
                                if type(skipped) is not int or type(planned) is not int or not (
                                    0 <= skipped <= 100_000 and 0 <= planned <= MAX_ITEMS
                                    and (dry_run or planned == len(fetched))
                                    and isinstance(ignored, list) and len(ignored) + planned <= MAX_ITEMS
                                    and all(
                                        isinstance(item, str) and ITEM_ID.fullmatch(item) and item not in fetched
                                        for item in ignored
                                    )
                                ):
                                    raise ValueError("Invalid runner completion")
                                if skipped:
                                    await scope.report(ProgressCode.SCRIPT_SKIPPED, count=skipped)
                                break
                            item_id, size = frame.get("id"), frame.get("size")
                            if frame.get("status") != "file" or dry_run or len(fetched) >= MAX_ITEMS or not (
                                isinstance(item_id, str) and ITEM_ID.fullmatch(item_id) and item_id not in fetched
                                and item_id not in seen and type(size) is int
                                and 0 <= size <= policy.max_download_bytes - received
                            ):
                                raise ValueError("Runner declined or returned invalid output")
                            await scope.report(ProgressCode.SCRIPT_TRANSFER, item=len(fetched) + 1, size=size)
                            with tempfile.TemporaryFile(dir=Path(self.settings.scratch_dir)) as content:
                                remaining = size
                                while remaining:
                                    chunk = await reader.readexactly(min(remaining, CHUNK_SIZE))
                                    content.write(chunk)
                                    remaining -= len(chunk)
                                content.seek(0)
                                matches = await asyncio.to_thread(
                                    _scan, content, item_id, scope, _MAX_FINDINGS - len(observations)
                                )
                            observations.extend(matches)
                            received += size
                            fetched.append(item_id)
                    finally:
                        writer.close()
                        with suppress(OSError):
                            await writer.wait_closed()
                if not retry_busy:
                    break
                wait_left = busy_deadline - time.monotonic()
                if wait_left <= 0:
                    raise CollectorBusyError("Scripted collector runner is busy")
                await asyncio.sleep(min(self.busy_poll_seconds, wait_left))
        except (TimeoutError, CollectorSessionError):
            raise
        except (OSError, ValueError, EOFError, RecursionError):
            raise CollectorRuntimeError("Scripted collector failed or exceeded its limits") from None

        if not config.get("preserve_secretline_label"):
            for observation in observations:
                observation.source_label = "Scripted collector"
        return CollectorResult(
            observations=observations,
            updated_checkpoint=None if dry_run else {
                **checkpoint,
                "seen_ids": list(dict.fromkeys([*seen, *fetched, *ignored]))[-2_000:],
                "last_run": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
            },
            logs=[f"scripted items={planned} downloaded={len(fetched)} skipped={skipped} matches={len(observations)}"],
        )
