"""Bounded 7z archive extraction and symlink-safe tree scanning."""

from __future__ import annotations

import logging
import os
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from typing import Any

from app.collectors.base import (
    CollectionScope,
    CollectorRuntimeError,
    RawObservation,
    inspect_archive_limits,
    parse_ulp_line,
    read_stderr_tail,
    sanitize_stderr_tail,
    scan_scope_lines,
)
from app.collectors.telegram_passwords import ARCHIVE_SUFFIXES
from app.domain.classifiers import matches_scope_target

MAX_ARCHIVE_EXTRACTED_BYTES = 20 * 1024**3
MAX_ARCHIVE_MEMBERS = 50_000
ARCHIVE_WATCHDOG_POLL_SECONDS = 0.5
ARCHIVE_EXTRACT_TIMEOUT_SECONDS = 1800


class TelegramArchiveExtractionError(CollectorRuntimeError):
    """Telegram archive extraction failed before the file could be scanned."""

    def __init__(self, message: str = "Telegram archive extraction failed", *, detail: str = "") -> None:
        self.detail = detail
        super().__init__(f"{message}: {detail}" if detail else message)


def scan_extracted_tree(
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


def run_7z_extract_bounded(
    cmd: list[str],
    ext_dir: Path,
    *,
    max_bytes: int,
    max_members: int,
    subprocess_mod: Any = subprocess,
    poll_seconds: float = ARCHIVE_WATCHDOG_POLL_SECONDS,
    timeout_seconds: float = ARCHIVE_EXTRACT_TIMEOUT_SECONDS,
) -> bool:
    stderr_tail = ""
    if not hasattr(subprocess_mod, "Popen"):
        completed = subprocess_mod.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
        returncode = completed.returncode
        if returncode not in (0, 1):
            stderr_tail = sanitize_stderr_tail(completed.stderr)
    else:
        deadline = time.monotonic() + timeout_seconds
        with TemporaryFile(dir=ext_dir.parent) as stderr_file:
            proc = subprocess_mod.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)
            try:
                while (returncode := proc.poll()) is None:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Telegram archive extraction timed out")
                    _, _, exceeded = scan_extracted_tree(
                        ext_dir, max_bytes=max_bytes, max_members=max_members, scrub=False
                    )
                    if exceeded:
                        proc.kill()
                        proc.wait()
                        return False
                    time.sleep(poll_seconds)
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


def extract_and_scan_archive(
    archive: Path,
    password: str | Sequence[str],
    channel_label: str,
    msg_date: date | None,
    msg_id: int,
    rg_pattern: str = "",
    *,
    scope: CollectionScope,
    max_extracted_bytes: int = MAX_ARCHIVE_EXTRACTED_BYTES,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    subprocess_mod: Any = subprocess,
    inspect_limits: Callable[[Path, str], tuple[int, int] | None] = inspect_archive_limits,
    scan_lines: Callable[[Path, CollectionScope, str], Iterator[str]] = scan_scope_lines,
    run_extract: Callable[..., bool] | None = None,
) -> list[RawObservation]:
    """Extract archive if compressed (with zip-bomb guards & password fallback), stream rg hits, and clean up."""
    date_tag = msg_date.isoformat() if msg_date else "unknown"
    raw_label = f"{channel_label}_{date_tag}_{msg_id}"
    observations: list[RawObservation] = []

    def _collect_hits(target_path: Path) -> None:
        for raw_line in scan_lines(target_path, scope, rg_pattern):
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
        if low.endswith(ARCHIVE_SUFFIXES):
            last_error: TelegramArchiveExtractionError | None = None
            for pw in pw_candidates:
                meta = inspect_limits(archive, pw)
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
                        if run_extract is not None:
                            completed = run_extract(
                                cmd, ext_dir, max_bytes=max_extracted_bytes, max_members=max_members
                            )
                        else:
                            completed = run_7z_extract_bounded(
                                cmd,
                                ext_dir,
                                max_bytes=max_extracted_bytes,
                                max_members=max_members,
                                subprocess_mod=subprocess_mod,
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
                    file_count, total_bytes, exceeded = scan_extracted_tree(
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
