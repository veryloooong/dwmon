from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.collectors.base import CollectorResult, RawObservation
from app.enrichers.hibp import HibpRangeEnricher


@pytest.fixture
async def quota_source(api_app, api_client, login_as, monkeypatch):
    class FixtureCollector:
        kind = "telegram_channel"
        calls = 0

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            self.calls += 1
            return CollectorResult(observations=[
                RawObservation(
                    domain="example.monitored.example", username=f"quota-fixture-{self.calls}-{index}@monitored.example",
                    password="SyntheticFixture42!", source_label="Quota fixture",
                )
                for index in range(3)
            ])

    requests = []
    response_status = 200

    def set_status(status: int):
        nonlocal response_status
        response_status = status

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request.method)
        return httpx.Response(response_status, text="", headers={"Retry-After": "120"})

    api_app.state.collector_registry.register(FixtureCollector())
    api_app.state.redis_client = None
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as hibp_client:
        monkeypatch.setattr("app.api.pipeline_routers.HibpRangeEnricher", lambda: HibpRangeEnricher(hibp_client))
        admin = await login_as("admin")
        created = await api_client.post("/api/v1/sources", headers=admin, json={
            "name": "quota-fixture", "kind": "telegram_channel",
        })
        assert created.status_code == 201
        yield created.json()["id"], admin, requests, set_status


async def test_hibp_daily_budget_is_saved_and_shared_across_runs(api_client, quota_source):
    source_id, admin, requests, _ = quota_source
    source_url = f"/api/v1/sources/{source_id}"
    invalid = await api_client.patch(source_url, headers=admin, json={"hibp_daily_limit": 0})
    assert invalid.status_code == 422
    configured = await api_client.patch(source_url, headers=admin, json={"hibp_daily_limit": 1})
    assert configured.json()["hibp_daily_limit"] == 1

    for expected_skips in (2, 3):
        run = await api_client.post(f"{source_url}/run", headers=admin)
        assert run.json()["status"] == "succeeded"
        assert run.json()["metrics"]["new_rows"] == 3
        assert run.json()["metrics"]["hibp_skipped"] == expected_skips
    assert requests == ["GET"]

    findings = await api_client.get("/api/v1/findings?username=quota-fixture", headers=admin)
    assert [item["hibp_pwned_count"] for item in findings.json()["items"]].count(0) == 1
    assert [item["hibp_pwned_count"] for item in findings.json()["items"]].count(None) == 5
    assert (await api_client.get("/api/v1/overview/stats", headers=admin)).json()["quota_alerts"] == 1

    cleared = await api_client.patch(source_url, headers=admin, json={"hibp_daily_limit": None})
    assert cleared.json()["hibp_daily_limit"] is None
    assert (await api_client.get("/api/v1/overview/stats", headers=admin)).json()["quota_alerts"] == 0


@pytest.mark.parametrize("status", [429, 403])
async def test_hibp_cooldown_remains_active_across_runs(api_client, quota_source, status):
    source_id, admin, requests, set_status = quota_source
    set_status(status)
    started = datetime.now(UTC)
    path = f"/api/v1/sources/{source_id}/run"
    for expected_failures, expected_skips in ((1, 2), (0, 3)):
        response = await api_client.post(path, headers=admin)
        run = response.json()
        assert run["status"] == "succeeded"
        assert run["metrics"]["new_rows"] == 3
        stages = (await api_client.get(f"/api/v1/runs/{run['id']}/stages", headers=admin)).json()
        ingest = next(stage for stage in stages if stage["stage"] == "ingest")
        assert ingest["metrics"]["hibp_failed"] == expected_failures
        assert ingest["metrics"]["hibp_skipped"] == expected_skips
    assert requests == ["GET"]
    assert (await api_client.get("/api/v1/overview/stats", headers=admin)).json()["quota_alerts"] == 1
    sources = (await api_client.get("/api/v1/sources", headers=admin)).json()
    state = next(source["quota_state"] for source in sources if source["id"] == source_id)
    resume_at = datetime.fromisoformat(state["circuit_open_until"])
    delay = timedelta(seconds=120)
    assert state["last_error_status"] == status
    assert started + delay <= resume_at <= datetime.now(UTC) + delay
