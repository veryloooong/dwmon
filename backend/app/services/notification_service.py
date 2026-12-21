from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Notification
from app.repositories.protocols import NotificationRepository


class NotificationService:
    """Create and manage in-app UI notifications for new company accounts and pipeline failures."""

    def __init__(self, session: AsyncSession, repo: NotificationRepository) -> None:
        self._session = session
        self._repo = repo

    async def notify(
        self,
        level: str,
        title: str,
        body: str,
        run_id: UUID | None = None,
        finding_id: UUID | None = None,
    ) -> Notification:
        row = Notification(
            level=level,
            title=title,
            body=body,
            run_id=run_id,
            finding_id=finding_id,
            read=False,
        )
        return await self._repo.add(row)
