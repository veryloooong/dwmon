"""Notification list and read-state routes."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session, require_roles
from app.db.models import AuditEvent, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyAuditRepository, SqlAlchemyNotificationRepository

notifications_router = APIRouter(tags=["notifications"])
_NOTIFICATION_READ_BATCH_SIZE = 500


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    level: str
    title: str
    body: str
    run_id: UUID | None
    finding_id: UUID | None
    read: bool
    created_at: datetime


class PaginatedNotificationsOut(BaseModel):
    items: list[NotificationOut]
    total: int
    limit: int
    offset: int


class NotificationsMarkedOut(BaseModel):
    marked: int
    has_more: bool


@notifications_router.get("/notifications", response_model=PaginatedNotificationsOut)
async def list_notifications(
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_roles(
        Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "notifications:write", "admin"),
    )),
    session: AsyncSession = Depends(get_session),
) -> PaginatedNotificationsOut:
    items, total = await SqlAlchemyNotificationRepository(session).list_notifications(
        user.id, unread_only=unread_only, limit=limit, offset=offset
    )
    return PaginatedNotificationsOut(
        items=[NotificationOut.model_validate(n).model_copy(update={"read": read}) for n, read in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@notifications_router.patch("/notifications/read-all", response_model=NotificationsMarkedOut)
async def mark_all_notifications_read(
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")),
    session: AsyncSession = Depends(get_session),
) -> NotificationsMarkedOut:
    marked, has_more = await SqlAlchemyNotificationRepository(session).mark_all_read(
        user.id, limit=_NOTIFICATION_READ_BATCH_SIZE,
    )
    if marked:
        await SqlAlchemyAuditRepository(session).add(AuditEvent(
            actor=user.username, action="notification.read_all", target_type="notification", diff={"marked": marked},
        ))
    await session.commit()
    return NotificationsMarkedOut(marked=marked, has_more=has_more)


@notifications_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
async def mark_notification_read(
    notification_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")),
    session: AsyncSession = Depends(get_session),
) -> NotificationOut:
    result = await SqlAlchemyNotificationRepository(session).mark_read(notification_id, user.id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    notification, recorded = result
    if recorded:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(actor=user.username, action="notification.read", target_type="notification", target_id=notification_id)
        )
    await session.commit()
    return NotificationOut.model_validate(notification).model_copy(update={"read": True})
