"""CSV and XLSX credential export routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_cipher, get_session, require_roles
from app.db.models import User
from app.domain.enums import Role
from app.repositories.sqlalchemy import (
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.services.export_service import ExportRowLimitExceededError, ExportService

exports_router = APIRouter(tags=["exports"])


def _enforce_export_rate_limit(request: Request, user: User) -> None:
    limiter = getattr(request.app.state, "export_rate_limiter", None)
    if limiter is None:
        return
    allowed, retry_after = limiter.check(str(user.id))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Export rate limit exceeded; retry later",
            headers={"Retry-After": str(retry_after)},
        )


def _build_export_service(request: Request, session: AsyncSession, cipher: FernetPasswordCipher) -> ExportService:
    max_rows = getattr(getattr(request.app.state, "settings", None), "export_max_rows", 50_000)
    return ExportService(
        findings=SqlAlchemyFindingRepository(session),
        scope_repo=SqlAlchemyScopeRepository(session),
        cipher=cipher,
        audit=SqlAlchemyAuditRepository(session),
        max_rows=max_rows,
    )


def _require_plaintext_export_scope(request: Request) -> None:
    api_key_scopes = getattr(request.state, "api_key_scopes", None)
    if api_key_scopes is not None and "admin" not in api_key_scopes:
        if not {"exports:read", "findings:reveal"}.issubset(api_key_scopes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Plaintext exports require both exports:read and findings:reveal scopes",
            )


@exports_router.get("/exports/csv")
async def export_csv(
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("exports:read", "admin"))),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _require_plaintext_export_scope(request)
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_csv(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials.csv"',
            "Cache-Control": "no-store",
        },
    )


@exports_router.get("/exports/xlsx")
async def export_xlsx_full(
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("exports:read", "admin"))),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _require_plaintext_export_scope(request)
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_xlsx_full(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials.xlsx"',
            "Cache-Control": "no-store",
        },
    )


@exports_router.get("/exports/xlsx-redacted")
async def export_xlsx_redacted(
    request: Request,
    user: User = Depends(
        require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("exports:read", "findings:read", "admin"))
    ),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_xlsx_redacted(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials-redacted.xlsx"',
            "Cache-Control": "no-store",
        },
    )
