from datetime import UTC, datetime, timedelta
from typing import Any


class QuotaCircuitOpenError(RuntimeError):
    """Raised when a source's daily quota is exhausted or its 429/403 circuit is open."""


class QuotaGuard:
    """DB-backed quota tracker and HTTP 429/403 circuit breaker mutating `source.quota_state`."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def consume(self, count: int = 1, now: datetime | None = None) -> None:
        ts = now or datetime.now(UTC)

        open_until_raw = self._state.get("circuit_open_until")
        if open_until_raw:
            open_until = datetime.fromisoformat(open_until_raw)
            if ts < open_until:
                raise QuotaCircuitOpenError(f"Circuit breaker open until {open_until.isoformat()}")
            self._state["circuit_open_until"] = None

        reset_raw = self._state.get("reset_at")
        if reset_raw:
            reset_at = datetime.fromisoformat(reset_raw)
            if ts >= reset_at:
                self._state["used"] = 0
                self._state["reset_at"] = (ts + timedelta(hours=24)).isoformat()

        limit = self._state.get("limit")
        used = int(self._state.get("used", 0))
        if limit is not None and used + count > int(limit):
            raise QuotaCircuitOpenError(f"Quota exhausted ({used}/{limit})")

        self._state["used"] = used + count

    def trip_circuit(self, status_code: int, now: datetime | None = None, cooldown_minutes: int = 60) -> None:
        ts = now or datetime.now(UTC)
        self._state["last_error_status"] = status_code
        self._state["circuit_open_until"] = (ts + timedelta(minutes=cooldown_minutes)).isoformat()
