import asyncio
import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import Artifact
from app.repositories.sqlalchemy import SqlAlchemyArtifactRepository
from app.security.crypto import FernetPasswordCipher

_ARCHIVE_HEADER = b"dwmon-fernet-chunks-v1\n"
_CHUNK_BYTES = 1024 * 1024


class ArtifactRetentionService:
    """Manage raw artifact retention (encrypt small files <= max_mb for ttl_days, delete larger immediately)."""

    def __init__(
        self,
        session: AsyncSession,
        artifacts: SqlAlchemyArtifactRepository,
        artifact_dir: Path,
        cipher: FernetPasswordCipher | None = None,
    ) -> None:
        self._session = session
        self._artifacts = artifacts
        self._dir = artifact_dir
        self._cipher = cipher or FernetPasswordCipher(get_settings().resolved_encryption_key())

    async def retain_if_small(
        self,
        run_id: UUID | None,
        filename: str,
        content: bytes,
        max_mb: int,
        ttl_days: int,
    ) -> Artifact:
        now = datetime.now(UTC)
        size_bytes = len(content)
        digest = hashlib.sha256(content).hexdigest()
        max_bytes = max_mb * 1024 * 1024
        raw_safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in Path(filename).name)
        safe_name = raw_safe.encode("utf-8")[:200].decode("utf-8", errors="ignore")

        artifact_id = uuid4()
        storage_path: str | None = None
        expires_at: datetime | None = None
        purged_at: datetime | None = None

        written_target: Path | None = None
        if size_bytes <= max_bytes:
            self._dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self._dir, 0o700)
            written_target = self._dir / f"{artifact_id.hex[:12]}_{digest[:16]}_{safe_name}.enc"
            written_target.write_bytes(self._cipher.encrypt_bytes(content))
            os.chmod(written_target, 0o600)
            storage_path = str(written_target)
            expires_at = now + timedelta(days=ttl_days)
        else:
            # Large files scan-and-delete immediately without persisting raw bytes
            purged_at = now

        artifact = Artifact(
            id=artifact_id,
            run_id=run_id,
            filename=filename,
            sha256=digest,
            size_bytes=size_bytes,
            storage_path=storage_path,
            expires_at=expires_at,
            purged_at=purged_at,
        )
        try:
            return await self._artifacts.add(artifact)
        except BaseException:
            if written_target is not None:
                written_target.unlink(missing_ok=True)
            raise

    async def retain_failed_archive(
        self, run_id: UUID, message_id: int, suffix: str, stream: BinaryIO, *, max_mb: int, ttl_days: int
    ) -> bool:
        size = os.fstat(stream.fileno()).st_size
        if size > max_mb * 1024 * 1024:
            return False

        artifact_id = uuid4()
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self._dir, 0o700)
        target = self._dir / f"{artifact_id.hex}.enc"

        def encrypt(output: BinaryIO) -> str:
            # Fernet tokens contain no newlines. Check the whole-file digest on read
            # to detect missing, reordered or substituted chunks.
            digest = hashlib.sha256()
            output.write(_ARCHIVE_HEADER)
            remaining = size
            while remaining:
                block = stream.read(min(remaining, _CHUNK_BYTES))
                if not block:
                    raise OSError("Incomplete archive")
                digest.update(block)
                output.write(self._cipher.encrypt_bytes(block) + b"\n")
                remaining -= len(block)
            return digest.hexdigest()

        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                digest = await asyncio.to_thread(encrypt, output)
            await self._artifacts.add(Artifact(
                id=artifact_id,
                run_id=run_id,
                filename=f"failed-telegram-{message_id}{suffix}",
                size_bytes=size,
                sha256=digest,
                storage_path=str(target),
                expires_at=datetime.now(UTC) + timedelta(days=ttl_days),
            ))
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return True

    def read_retained(self, artifact: Artifact) -> bytes:
        if not artifact.storage_path:
            raise FileNotFoundError("Artifact has no retained storage path")
        with Path(artifact.storage_path).open("rb") as stored:
            if stored.read(len(_ARCHIVE_HEADER)) != _ARCHIVE_HEADER:
                stored.seek(0)
                return self._cipher.decrypt_bytes(stored.read())
            content = bytearray()
            for token in stored:
                content.extend(self._cipher.decrypt_bytes(token.rstrip(b"\n")))
            if len(content) != artifact.size_bytes or hashlib.sha256(content).hexdigest() != artifact.sha256:
                raise ValueError("Retained archive integrity check failed")
            return bytes(content)

    async def purge_expired(
        self, now: datetime | None = None, *, orphan_grace: timedelta = timedelta(hours=24)
    ) -> int:
        ts = now or datetime.now(UTC)
        expired = await self._artifacts.list_expired(ts)
        purged_count = 0
        for art in expired:
            art.purged_at = ts
            purged_count += 1
        if purged_count:
            await self._session.flush()
            for art in expired:
                if not art.storage_path:
                    continue
                remaining_refs = await self._session.scalar(
                    select(func.count(Artifact.id)).where(
                        Artifact.storage_path == art.storage_path,
                        Artifact.purged_at.is_(None),
                    )
                )
                if not remaining_refs:
                    Path(art.storage_path).unlink(missing_ok=True)

        if self._dir.is_dir():
            active_rows = await self._session.scalars(
                select(Artifact.storage_path).where(
                    Artifact.purged_at.is_(None),
                    Artifact.storage_path.is_not(None),
                )
            )
            active_paths = {Path(p).resolve() for p in active_rows if p}
            orphan_cutoff = (ts - orphan_grace).timestamp()
            for candidate in self._dir.glob("*.enc"):
                if not candidate.is_file():
                    continue
                if candidate.resolve() in active_paths:
                    continue
                try:
                    mtime = candidate.stat().st_mtime
                except FileNotFoundError:
                    continue
                if mtime <= orphan_cutoff:
                    candidate.unlink(missing_ok=True)
                    purged_count += 1
        return purged_count
