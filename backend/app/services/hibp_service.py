from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from uuid import UUID

import httpx

from app.enrichers.hibp import EnricherPlugin
from app.enrichers.quota import QuotaGuard
from app.repositories.quota import SqlAlchemySourceQuotaRepository


def _retry_after(value: str | None, now: datetime) -> datetime | None:
    if not value:
        return None
    try:
        if value.isascii() and value.isdecimal():
            return now + timedelta(seconds=int(value))
        deadline = parsedate_to_datetime(value)
    except (ValueError, OverflowError):
        return None
    return deadline if deadline.tzinfo is not None else deadline.replace(tzinfo=UTC)


class HibpEnrichmentService:
    def __init__(self, enricher: EnricherPlugin, quotas: SqlAlchemySourceQuotaRepository | None) -> None:
        self._enricher = enricher
        self._quotas = quotas

    async def lookup_password(self, source_id: UUID, plaintext: str) -> int | None:
        if self._quotas is not None:
            async with self._quotas.edit(source_id) as state:
                QuotaGuard(state).consume()

        try:
            return await self._enricher.lookup_password(plaintext)
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if self._quotas is not None and status in {429, 403}:
                now = datetime.now(UTC)
                retry_at = _retry_after(exc.response.headers.get("Retry-After"), now)
                async with self._quotas.edit(source_id) as state:
                    QuotaGuard(state).trip_circuit(status, now=now, retry_at=retry_at)
            raise
