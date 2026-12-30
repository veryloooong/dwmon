"""Admin routes for managing Telethon Telegram sessions and interactive logins."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session, require_roles
from app.db.models import AuditEvent, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyAuditRepository
from app.services.telegram_sessions import (
    TelegramLoginError,
    TelegramSessionConfigError,
    TelegramSessionConflictError,
    TelegramSessionManager,
    TelegramSessionNotFoundError,
    TelegramSessionRateLimitError,
    validate_session_name,
)

telegram_sessions_router = APIRouter(tags=["telegram-sessions"])


class TelegramSessionOut(BaseModel):
    name: str
    is_default: bool
    in_use: bool
    updated_at: datetime | None = None


class TelegramLoginStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=48)
    phone: str = Field(min_length=8, max_length=32)
    replace: bool = False


class TelegramLoginVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str | None = Field(default=None, max_length=32)
    password: str | None = Field(default=None, max_length=256)


class TelegramLoginStepOut(BaseModel):
    login_id: str
    status: Literal["code_required", "password_required", "completed"]
    session: TelegramSessionOut | None = None


def _tg_session_manager(request: Request) -> TelegramSessionManager:
    return request.app.state.telegram_session_manager


@telegram_sessions_router.get("/telegram-sessions", response_model=list[TelegramSessionOut])
async def list_telegram_sessions(
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> list[TelegramSessionOut]:
    items = _tg_session_manager(request).list_sessions()
    return [
        TelegramSessionOut(
            name=item.name,
            is_default=item.is_default,
            in_use=item.in_use,
            updated_at=item.updated_at,
        )
        for item in items
    ]


@telegram_sessions_router.post("/telegram-sessions/login/start", response_model=TelegramLoginStepOut)
async def start_telegram_session_login(
    body: TelegramLoginStartRequest,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> TelegramLoginStepOut:
    try:
        res = await _tg_session_manager(request).start_login(
            name=body.name, phone=body.phone, replace=body.replace
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TelegramSessionRateLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except (TelegramSessionConfigError, TelegramLoginError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return TelegramLoginStepOut(login_id=res.login_id, status=res.status)


@telegram_sessions_router.post("/telegram-sessions/login/{login_id}/verify", response_model=TelegramLoginStepOut)
async def verify_telegram_session_login(
    login_id: str,
    body: TelegramLoginVerifyRequest,
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> TelegramLoginStepOut:
    try:
        res = await _tg_session_manager(request).verify_login(
            login_id,
            code=body.code,
            password=body.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TelegramSessionRateLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except TelegramLoginError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    session_out = None
    if res.session is not None:
        session_out = TelegramSessionOut(
            name=res.session.name,
            is_default=res.session.is_default,
            in_use=res.session.in_use,
            updated_at=res.session.updated_at,
        )
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=user.username,
                action="telegram_session.refresh" if res.replaced else "telegram_session.create",
                target_type="telegram_session",
                diff={"name": res.session.name},
            )
        )
        await session.commit()
    return TelegramLoginStepOut(login_id=res.login_id, status=res.status, session=session_out)


@telegram_sessions_router.delete("/telegram-sessions/login/{login_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_telegram_session_login(
    login_id: str,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> Response:
    await _tg_session_manager(request).cancel_login(login_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@telegram_sessions_router.delete("/telegram-sessions/{name}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_telegram_session(
    name: str,
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    try:
        clean_name = validate_session_name(name)
        removed = _tg_session_manager(request).delete_session(clean_name)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Telegram session not found")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="telegram_session.delete",
            target_type="telegram_session",
            diff={"name": clean_name},
        )
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
