"""Admin routes for managing host cookies used by the script broker."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_app_settings, get_session, require_roles
from app.config import Settings
from app.db.models import AuditEvent, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyAuditRepository
from app.services.script_cookies import ScriptCookieStore

script_cookies_router = APIRouter(tags=["script-cookies"])


class ScriptCookieUpdateRequest(BaseModel):
    cookie: str = Field(min_length=1, max_length=16_384)


class ScriptCookieOut(BaseModel):
    host: str
    cookie_length: int
    updated_at: datetime | None = None


def _cookie_store(settings: Settings) -> ScriptCookieStore:
    return ScriptCookieStore(
        Path(settings.dwmon_cookies_file),
        owner_uid=settings.script_broker_uid,
        owner_gid=settings.script_broker_gid,
    )


@script_cookies_router.get("/script-cookies", response_model=list[ScriptCookieOut])
async def list_script_cookies(
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    settings: Settings = Depends(get_app_settings),
) -> list[ScriptCookieOut]:
    try:
        items = _cookie_store(settings).list_hosts()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    return [
        ScriptCookieOut(host=item.host, cookie_length=item.cookie_length, updated_at=item.updated_at)
        for item in items
    ]


@script_cookies_router.put("/script-cookies/{host}", response_model=ScriptCookieOut)
async def upsert_script_cookie(
    host: str,
    body: ScriptCookieUpdateRequest,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
) -> ScriptCookieOut:
    try:
        saved = _cookie_store(settings).set_cookie(host, body.cookie)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="script_cookie.update",
            target_type="script_cookie",
            diff={"host": saved.host, "cookie_length": saved.cookie_length},
        )
    )
    await session.commit()
    return ScriptCookieOut(host=saved.host, cookie_length=saved.cookie_length, updated_at=saved.updated_at)


@script_cookies_router.delete("/script-cookies/{host}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_script_cookie(
    host: str,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    try:
        removed = _cookie_store(settings).delete_cookie(host)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cookie host not found")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="script_cookie.delete",
            target_type="script_cookie",
            diff={"host": host.strip().lower()},
        )
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
