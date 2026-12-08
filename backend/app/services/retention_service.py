import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import Artifact
from app.repositories.protocols import ArtifactRepository
from app.security.crypto import FernetPasswordCipher


class ArtifactRetentionService:
    """Manage raw artifact retention (encrypt small files <= max_mb for ttl_days, delete larger immediately)."""

    def __init__(
        self,
        session: AsyncSession,
        artifacts: ArtifactRepository,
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

        if size_bytes <= max_bytes:
            self._dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self._dir, 0o700)
            target = self._dir / f"{artifact_id.hex[:12]}_{digest[:16]}_{safe_name}.enc"
            target.write_bytes(self._cipher.encrypt_bytes(content))
            os.chmod(target, 0o600)
            storage_path = str(target)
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
        return await self._artifacts.add(artifact)

    def read_retained(self, artifact: Artifact) -> bytes:
        if not artifact.storage_path:
            raise FileNotFoundError("Artifact has no retained storage path")
        return self._cipher.decrypt_bytes(Path(artifact.storage_path).read_bytes())

    async def purge_expired(self, now: datetime | None = None) -> int:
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
        return purged_count
