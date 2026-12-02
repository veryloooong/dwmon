import hashlib
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.enrichers.hibp import HibpRangeEnricher
from app.enrichers.quota import QuotaCircuitOpenError, QuotaGuard


def test_quota_guard_enforces_cap_and_circuit_breaker() -> None:
    now = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)
    state: dict = {"limit": 2, "used": 0, "reset_at": (now + timedelta(hours=24)).isoformat()}
    guard = QuotaGuard(state)

    guard.consume(now=now)
    guard.consume(now=now)
    assert state["used"] == 2

    with pytest.raises(QuotaCircuitOpenError):
        guard.consume(now=now)

    # Reset window elapsed -> resets automatically
    later = now + timedelta(hours=25)
    guard.consume(now=later)
    assert state["used"] == 1

    # 429/403 opens circuit breaker
    guard.trip_circuit(status_code=429, now=later, cooldown_minutes=60)
    with pytest.raises(QuotaCircuitOpenError):
        guard.consume(now=later + timedelta(minutes=10))


async def test_hibp_range_enricher_k_anonymity() -> None:
    secret = "Password123!"
    sha1 = hashlib.sha1(secret.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/range/{prefix}":
            body = f"00000000000000000000000000000000000:1\r\n{suffix}:4219\r\n"
            return httpx.Response(200, text=body)
        return httpx.Response(200, text="00000000000000000000000000000000000:1\r\n")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    enricher = HibpRangeEnricher(client=client)

    assert await enricher.lookup_password(secret) == 4219
    assert await enricher.lookup_password("NotInHibp999!") == 0
    assert await enricher.lookup_password("") is None
    await client.aclose()
