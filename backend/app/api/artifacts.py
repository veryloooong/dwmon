"""Routes for browsing, previewing, and (admin-only) downloading retained artifacts."""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_app_settings, get_cipher, get_session, require_roles
from app.config import Settings
from app.db.models import Artifact, AuditEvent, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyArtifactRepository, SqlAlchemyAuditRepository
from app.security.crypto import FernetPasswordCipher
from app.services.artifact_browser_service import (
    DEFAULT_PREVIEW_MAX_BYTES,
    ArtifactBrowserService,
    is_archive_filename,
)
from app.services.retention_service import ArtifactRetentionService

artifacts_router = APIRouter(tags=["artifacts"])


class ArtifactOut(BaseModel):
    id: UUID
    run_id: UUID | None
    source_name: str | None = None
    source_channel: str | None = None
    filename: str
    sha256: str
    size_bytes: int
    is_archive: bool
    retained: bool
    expires_at: datetime | None
    purged_at: datetime | None
    created_at: datetime


class PaginatedArtifactsOut(BaseModel):
    items: list[ArtifactOut]
    total: int
    limit: int
    offset: int


class ArchiveListRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(default="", max_length=512)


class ArchiveEntryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    member_path: str = Field(min_length=1, max_length=1024)
    password: str = Field(default="", max_length=512)


class ArchiveEntryOut(BaseModel):
    path: str
    size: int
    is_dir: bool
    encrypted: bool
    modified: str | None = None


class ArchiveListOut(BaseModel):
    status: Literal["ok", "password_required", "wrong_password", "error"]
    entries: list[ArchiveEntryOut]
    truncated: bool = False
    detail: str | None = None


class ArtifactPreviewOut(BaseModel):
    status: Literal["ok", "password_required", "wrong_password", "error"]
    text: str = ""
    truncated: bool = False
    is_binary: bool = False
    byte_length: int = 0
    total_size_bytes: int | None = None
    detail: str | None = None


def _to_artifact_out(
    art: Artifact, source_name: str | None = None, source_channel: str | None = None
) -> ArtifactOut:
    retained = art.purged_at is None and bool(art.storage_path) and Path(art.storage_path).is_file()
    return ArtifactOut(
        id=art.id,
        run_id=art.run_id,
        source_name=source_name,
        source_channel=source_channel,
        filename=art.filename,
        sha256=art.sha256,
        size_bytes=art.size_bytes,
        is_archive=is_archive_filename(art.filename),
        retained=retained,
        expires_at=art.expires_at,
        purged_at=art.purged_at,
        created_at=art.created_at,
    )


def _safe_attachment_name(raw_name: str) -> str:
    base = Path(raw_name.replace("\\", "/")).name
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base).strip("._")
    return cleaned[:200] or "artifact.bin"


async def _load_retained_artifact(session: AsyncSession, artifact_id: UUID) -> Artifact:
    art = await SqlAlchemyArtifactRepository(session).get_by_id(artifact_id)
    if art is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
    if art.purged_at is not None or not art.storage_path or not Path(art.storage_path).is_file():
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Artifact has been purged or is unavailable")
    return art


def _build_browser(
    session: AsyncSession, settings: Settings, cipher: FernetPasswordCipher
) -> tuple[ArtifactRetentionService, ArtifactBrowserService]:
    retention = ArtifactRetentionService(
        session, SqlAlchemyArtifactRepository(session), Path(settings.artifact_dir), cipher=cipher
    )
    return retention, ArtifactBrowserService(retention, scratch_dir=Path(settings.scratch_dir))


@artifacts_router.get("/artifacts", response_model=PaginatedArtifactsOut)
async def list_artifacts(
    q: str | None = None,
    run_id: UUID | None = None,
    include_purged: bool = True,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(
        require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "findings:reveal", "admin"))
    ),
    session: AsyncSession = Depends(get_session),
) -> PaginatedArtifactsOut:
    rows, total = await SqlAlchemyArtifactRepository(session).list_paginated(
        q=q, include_purged=include_purged, run_id=run_id, limit=limit, offset=offset
    )
    return PaginatedArtifactsOut(
        items=[_to_artifact_out(art, src_name, src_channel) for art, src_name, src_channel in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@artifacts_router.post("/artifacts/{artifact_id}/preview", response_model=ArtifactPreviewOut)
async def preview_artifact(
    artifact_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:reveal", "admin"))),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> ArtifactPreviewOut:
    art = await _load_retained_artifact(session, artifact_id)
    _, browser = _build_browser(session, settings, cipher)
    try:
        res = await asyncio.to_thread(browser.preview_file, art, max_bytes=DEFAULT_PREVIEW_MAX_BYTES)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Artifact unavailable") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="artifact.preview",
            target_type="artifact",
            target_id=art.id,
            diff={"filename": art.filename, "byte_length": res.byte_length, "truncated": res.truncated},
        )
    )
    await session.commit()
    return ArtifactPreviewOut(
        status=res.status,
        text=res.text,
        truncated=res.truncated,
        is_binary=res.is_binary,
        byte_length=res.byte_length,
        total_size_bytes=res.total_size_bytes,
        detail=res.detail,
    )


@artifacts_router.post("/artifacts/{artifact_id}/archive/list", response_model=ArchiveListOut)
async def list_artifact_archive(
    artifact_id: UUID,
    body: ArchiveListRequest,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:reveal", "admin"))),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> ArchiveListOut:
    art = await _load_retained_artifact(session, artifact_id)
    if not is_archive_filename(art.filename):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Artifact is not an archive")
    _, browser = _build_browser(session, settings, cipher)
    res = await asyncio.to_thread(browser.list_archive, art, password=body.password)

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="artifact.browse",
            target_type="artifact",
            target_id=art.id,
            diff={"filename": art.filename, "status": res.status, "entries": len(res.entries)},
        )
    )
    await session.commit()
    return ArchiveListOut(
        status=res.status,
        entries=[
            ArchiveEntryOut(
                path=e.path,
                size=e.size,
                is_dir=e.is_dir,
                encrypted=e.encrypted,
                modified=e.modified,
            )
            for e in res.entries
        ],
        truncated=res.truncated,
        detail=res.detail,
    )


@artifacts_router.post("/artifacts/{artifact_id}/archive/entry", response_model=ArtifactPreviewOut)
async def preview_artifact_archive_entry(
    artifact_id: UUID,
    body: ArchiveEntryRequest,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:reveal", "admin"))),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> ArtifactPreviewOut:
    art = await _load_retained_artifact(session, artifact_id)
    if not is_archive_filename(art.filename):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Artifact is not an archive")
    _, browser = _build_browser(session, settings, cipher)
    try:
        res = await asyncio.to_thread(
            browser.read_archive_entry,
            art,
            member_path=body.member_path,
            password=body.password,
            max_bytes=DEFAULT_PREVIEW_MAX_BYTES,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="artifact.preview",
            target_type="artifact",
            target_id=art.id,
            diff={"filename": art.filename, "member_path": body.member_path, "status": res.status},
        )
    )
    await session.commit()
    return ArtifactPreviewOut(
        status=res.status,
        text=res.text,
        truncated=res.truncated,
        is_binary=res.is_binary,
        byte_length=res.byte_length,
        total_size_bytes=res.total_size_bytes,
        detail=res.detail,
    )


@artifacts_router.get("/artifacts/{artifact_id}/download")
async def download_artifact(
    artifact_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> StreamingResponse:
    art = await _load_retained_artifact(session, artifact_id)
    retention, _ = _build_browser(session, settings, cipher)
    safe_name = _safe_attachment_name(art.filename)

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="artifact.download",
            target_type="artifact",
            target_id=art.id,
            diff={"filename": art.filename, "size_bytes": art.size_bytes},
        )
    )
    await session.commit()
    return StreamingResponse(
        retention.iter_decrypted_chunks(art),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@artifacts_router.post("/artifacts/{artifact_id}/archive/download-entry")
async def download_artifact_archive_entry(
    artifact_id: UUID,
    body: ArchiveEntryRequest,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> StreamingResponse:
    art = await _load_retained_artifact(session, artifact_id)
    if not is_archive_filename(art.filename):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Artifact is not an archive")
    _, browser = _build_browser(session, settings, cipher)
    safe_name = _safe_attachment_name(body.member_path)

    # Validate member_path before streaming starts
    try:
        chunks_iter = browser.iter_archive_entry_chunks(
            art, member_path=body.member_path, password=body.password
        )
        first_chunk = await asyncio.to_thread(lambda: next(chunks_iter, b""))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="artifact.download",
            target_type="artifact",
            target_id=art.id,
            diff={"filename": art.filename, "member_path": body.member_path},
        )
    )
    await session.commit()

    def _stream():
        if first_chunk:
            yield first_chunk
        yield from chunks_iter

    return StreamingResponse(
        _stream(),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
