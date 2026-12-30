"""Streaming artifact preview and bounded 7z archive browsing."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Literal

from app.collectors.telegram_passwords import ARCHIVE_SUFFIXES
from app.db.models import Artifact
from app.services.retention_service import ArtifactRetentionService

DEFAULT_PREVIEW_MAX_BYTES = 512 * 1024
MAX_ARCHIVE_LIST_ENTRIES = 10_000
MAX_ENTRY_DOWNLOAD_BYTES = 50 * 1024 * 1024
ARCHIVE_LIST_TIMEOUT_SECONDS = 60
ARCHIVE_ENTRY_TIMEOUT_SECONDS = 60

_EXTRA_ARCHIVE_SUFFIXES = frozenset({".tar", ".tgz", ".gz", ".bz2", ".xz"})
_ALL_ARCHIVE_SUFFIXES = frozenset(ARCHIVE_SUFFIXES) | _EXTRA_ARCHIVE_SUFFIXES


def is_archive_filename(filename: str) -> bool:
    lower = (filename or "").strip().lower()
    return any(lower.endswith(sfx) for sfx in _ALL_ARCHIVE_SUFFIXES)


def _validate_member_path(member_path: str) -> str:
    cleaned = (member_path or "").replace("\\", "/").strip()
    if not cleaned or "\x00" in cleaned or cleaned.startswith("/"):
        raise ValueError("Invalid archive member path")
    parts = PurePosixPath(cleaned).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise ValueError("Invalid archive member path")
    return cleaned


def _classify_7z_password_error(stderr: str, password: str) -> Literal["password_required", "wrong_password"] | None:
    low = (stderr or "").lower()
    if any(
        needle in low
        for needle in (
            "wrong password",
            "can not open encrypted archive",
            "cannot open encrypted archive",
            "data error in encrypted file",
            "crc failed in encrypted file",
            "headers error",
            "enter password",
        )
    ):
        return "wrong_password" if password else "password_required"
    return None


def _is_binary_bytes(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample[:8192]:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        # Allow partial multibyte sequence at truncation boundary
        try:
            sample[:-4].decode("utf-8")
            return False
        except UnicodeDecodeError:
            non_text = sum(1 for b in sample[:4096] if b < 9 or (13 < b < 32))
            return non_text > len(sample[:4096]) * 0.15


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    path: str
    size: int
    is_dir: bool
    encrypted: bool
    modified: str | None = None


@dataclass(slots=True)
class ArchiveListResult:
    status: Literal["ok", "password_required", "wrong_password", "error"]
    entries: list[ArchiveEntry] = field(default_factory=list)
    truncated: bool = False
    detail: str | None = None


@dataclass(slots=True)
class FilePreviewResult:
    status: Literal["ok", "password_required", "wrong_password", "error"]
    text: str = ""
    truncated: bool = False
    is_binary: bool = False
    byte_length: int = 0
    total_size_bytes: int | None = None
    detail: str | None = None


def _parse_7z_slt_output(stdout: str, *, max_entries: int = MAX_ARCHIVE_LIST_ENTRIES) -> tuple[list[ArchiveEntry], bool]:
    entries: list[ArchiveEntry] = []
    truncated = False
    current: dict[str, str] = {}

    def _flush() -> bool:
        nonlocal truncated
        path = current.get("Path", "").replace("\\", "/").strip()
        if not path:
            return True
        if len(entries) >= max_entries:
            truncated = True
            return False
        folder_flag = current.get("Folder", "").strip()
        attrs = current.get("Attributes", "").strip()
        is_dir = folder_flag == "+" or attrs.startswith("D")
        raw_size = current.get("Size", "0").strip()
        size = int(raw_size) if raw_size.isdigit() else 0
        encrypted = current.get("Encrypted", "").strip() == "+"
        modified = current.get("Modified", "").strip() or None
        entries.append(
            ArchiveEntry(path=path, size=size, is_dir=is_dir, encrypted=encrypted, modified=modified)
        )
        return True

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                keep_going = _flush()
                current = {}
                if not keep_going:
                    break
            continue
        if " = " in line:
            key, val = line.split(" = ", 1)
            current[key.strip()] = val.strip()
        elif line.endswith(" ="):
            current[line[:-2].strip()] = ""
    if current and not truncated:
        _flush()
    return entries, truncated


class ArtifactBrowserService:
    """Safely preview retained files and browse/extract entries inside retained archives."""

    def __init__(self, retention: ArtifactRetentionService, *, scratch_dir: Path) -> None:
        self._retention = retention
        self._scratch_dir = scratch_dir

    @staticmethod
    def _seven_zip_bin() -> str:
        binary = shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
        if not binary:
            raise RuntimeError("7z binary is not installed")
        return binary

    def preview_file(self, artifact: Artifact, *, max_bytes: int = DEFAULT_PREVIEW_MAX_BYTES) -> FilePreviewResult:
        buf = bytearray()
        truncated = False
        for chunk in self._retention.iter_decrypted_chunks(artifact):
            remaining = (max_bytes + 1) - len(buf)
            if remaining <= 0:
                truncated = True
                break
            buf.extend(chunk[:remaining])
            if len(buf) > max_bytes:
                del buf[max_bytes:]
                truncated = True
                break
        raw = bytes(buf)
        is_bin = _is_binary_bytes(raw)
        text = "" if is_bin else raw.decode("utf-8", errors="replace")
        return FilePreviewResult(
            status="ok",
            text=text,
            truncated=truncated,
            is_binary=is_bin,
            byte_length=len(raw),
            total_size_bytes=artifact.size_bytes,
        )

    def _decrypt_to_scratch(self, artifact: Artifact, tmp_dir: Path) -> Path:
        suffix = Path(artifact.filename).suffix or ".bin"
        dest = tmp_dir / f"artifact{suffix}"
        self._retention.decrypt_to_path(artifact, dest)
        return dest

    def list_archive(self, artifact: Artifact, *, password: str = "") -> ArchiveListResult:
        self._scratch_dir.mkdir(parents=True, exist_ok=True)
        seven_zip = self._seven_zip_bin()
        with TemporaryDirectory(prefix="dwmon-browse-", dir=self._scratch_dir) as tmp:
            archive_path = self._decrypt_to_scratch(artifact, Path(tmp))
            cmd = [seven_zip, "l", "-slt", "-ba", "-sccUTF-8", f"-p{password}", str(archive_path)]
            try:
                completed = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=ARCHIVE_LIST_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                return ArchiveListResult(status="error", detail="Archive listing timed out")

            if completed.returncode != 0:
                pw_state = _classify_7z_password_error(completed.stderr + "\n" + completed.stdout, password)
                if pw_state is not None:
                    return ArchiveListResult(status=pw_state)
                return ArchiveListResult(status="error", detail="Could not read archive contents")

            entries, truncated = _parse_7z_slt_output(completed.stdout)
            return ArchiveListResult(status="ok", entries=entries, truncated=truncated)

    def read_archive_entry(
        self,
        artifact: Artifact,
        *,
        member_path: str,
        password: str = "",
        max_bytes: int = DEFAULT_PREVIEW_MAX_BYTES,
    ) -> FilePreviewResult:
        clean_member = _validate_member_path(member_path)
        self._scratch_dir.mkdir(parents=True, exist_ok=True)
        seven_zip = self._seven_zip_bin()
        with TemporaryDirectory(prefix="dwmon-entry-", dir=self._scratch_dir) as tmp:
            archive_path = self._decrypt_to_scratch(artifact, Path(tmp))
            cmd = [seven_zip, "e", "-so", "-bd", "-y", f"-p{password}", str(archive_path), "--", clean_member]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            buf = bytearray()
            truncated = False
            stderr_bytes = b""
            try:
                assert proc.stdout is not None
                while len(buf) <= max_bytes:
                    chunk = proc.stdout.read(min(65_536, (max_bytes + 1) - len(buf)))
                    if not chunk:
                        break
                    buf.extend(chunk)
                if len(buf) > max_bytes:
                    del buf[max_bytes:]
                    truncated = True
                    proc.kill()
                    proc.wait(timeout=5)
                else:
                    _, stderr_bytes = proc.communicate(timeout=ARCHIVE_ENTRY_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                return FilePreviewResult(status="error", detail="Archive entry extraction timed out")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            if not truncated and proc.returncode not in (0, None):
                stderr_text = stderr_bytes.decode("utf-8", errors="replace")
                pw_state = _classify_7z_password_error(stderr_text, password)
                if pw_state is not None:
                    return FilePreviewResult(status=pw_state)
                return FilePreviewResult(status="error", detail="Could not extract archive entry")

            raw = bytes(buf)
            is_bin = _is_binary_bytes(raw)
            text = "" if is_bin else raw.decode("utf-8", errors="replace")
            return FilePreviewResult(
                status="ok",
                text=text,
                truncated=truncated,
                is_binary=is_bin,
                byte_length=len(raw),
            )

    def iter_archive_entry_chunks(
        self,
        artifact: Artifact,
        *,
        member_path: str,
        password: str = "",
        max_bytes: int = MAX_ENTRY_DOWNLOAD_BYTES,
    ) -> Iterator[bytes]:
        clean_member = _validate_member_path(member_path)
        self._scratch_dir.mkdir(parents=True, exist_ok=True)
        seven_zip = self._seven_zip_bin()
        with TemporaryDirectory(prefix="dwmon-dl-", dir=self._scratch_dir) as tmp:
            archive_path = self._decrypt_to_scratch(artifact, Path(tmp))
            cmd = [seven_zip, "e", "-so", "-bd", "-y", f"-p{password}", str(archive_path), "--", clean_member]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            sent = 0
            try:
                assert proc.stdout is not None
                while True:
                    chunk = proc.stdout.read(65_536)
                    if not chunk:
                        break
                    sent += len(chunk)
                    if sent > max_bytes:
                        proc.kill()
                        raise ValueError("Archive entry exceeds maximum download size")
                    yield chunk
                _, stderr_bytes = proc.communicate(timeout=ARCHIVE_ENTRY_TIMEOUT_SECONDS)
                if proc.returncode != 0:
                    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
                    pw_state = _classify_7z_password_error(stderr_text, password)
                    if pw_state is not None:
                        raise PermissionError(pw_state)
                    raise RuntimeError("Could not extract archive entry")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
