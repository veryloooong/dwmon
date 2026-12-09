from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

FETCH_RETRY_KEY = "fetch_retry"
_BACKOFF_MINUTES = (5, 10, 20, 40)


@dataclass(frozen=True, slots=True)
class FetchRetry:
    failure_count: int
    failed_run_id: UUID
    retry_at: datetime | None

    @property
    def paused(self) -> bool:
        return self.retry_at is None

    def is_blocked(self, now: datetime) -> bool:
        return self.retry_at is None or now < self.retry_at

    @classmethod
    def read(cls, state: dict) -> "FetchRetry | None":
        value = state.get(FETCH_RETRY_KEY)
        if not isinstance(value, dict):
            return None
        try:
            count = value["failure_count"]
            run_id = UUID(value["failed_run_id"])
            raw_retry_at = value["retry_at"]
            retry_at = datetime.fromisoformat(raw_retry_at) if raw_retry_at is not None else None
        except (KeyError, AttributeError, TypeError, ValueError):
            return None
        if type(count) is not int or not 1 <= count <= len(_BACKOFF_MINUTES) + 1:
            return None
        if retry_at is not None and retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=UTC)
        return cls(count, run_id, retry_at)

    @classmethod
    def after_failure(cls, previous: "FetchRetry | None", run_id: UUID, now: datetime) -> "FetchRetry":
        previous_count = previous.failure_count if previous is not None else 0
        if previous_count >= len(_BACKOFF_MINUTES):
            return cls(len(_BACKOFF_MINUTES) + 1, run_id, None)
        return cls(previous_count + 1, run_id, now + timedelta(minutes=_BACKOFF_MINUTES[previous_count]))

    def as_state(self) -> dict:
        return {
            "failure_count": self.failure_count,
            "failed_run_id": str(self.failed_run_id),
            "retry_at": self.retry_at.isoformat() if self.retry_at is not None else None,
        }
