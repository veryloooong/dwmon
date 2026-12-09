from datetime import UTC, datetime, timedelta
from typing import Any


class QuotaCircuitOpenError(RuntimeError):
    """Raised when a source's daily quota is exhausted or its 429/403 circuit is open."""


class QuotaGuard:
    """Track configured daily usage and cooldowns in a source's quota state."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def _deadline(self, key: str) -> datetime | None:
        raw = self._state.get(key)
        if not isinstance(raw, str):
            return None
        try:
            deadline = datetime.fromisoformat(raw)
        except ValueError:
            return None
        return deadline if deadline.tzinfo is not None else deadline.replace(tzinfo=UTC)

    def is_blocked(self, now: datetime) -> bool:
        cooldown = self._deadline("circuit_open_until")
        if cooldown is not None and now < cooldown:
            return True
        reset = self._deadline("reset_at")
        limit = self._state.get("limit")
        return limit is not None and reset is not None and now < reset and self._state.get("used", 0) >= limit

    def consume(self, count: int = 1, now: datetime | None = None) -> None:
        ts = now or datetime.now(UTC)
        cooldown = self._deadline("circuit_open_until")
        if cooldown is not None and ts < cooldown:
            raise QuotaCircuitOpenError(f"Circuit breaker open until {cooldown.isoformat()}")
        if self._state.get("circuit_open_until") is not None:
            self._state["circuit_open_until"] = None

        limit = self._state.get("limit")
        if limit is None:
            return
        reset = self._deadline("reset_at")
        if reset is None or reset <= ts:
            reset = ts.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            self._state.update(used=0, reset_at=reset.isoformat())
        used = self._state.get("used", 0)
        if used + count > limit:
            raise QuotaCircuitOpenError(f"Quota exhausted ({used}/{limit})")
        self._state["used"] = used + count

    def trip_circuit(
        self, status_code: int, now: datetime | None = None, cooldown_minutes: int = 60,
        *, retry_at: datetime | None = None,
    ) -> None:
        ts = now or datetime.now(UTC)
        deadline = retry_at if retry_at is not None and retry_at > ts else ts + timedelta(minutes=cooldown_minutes)
        existing = self._deadline("circuit_open_until")
        if existing is None or deadline > existing:
            self._state.update(last_error_status=status_code, circuit_open_until=deadline.isoformat())
