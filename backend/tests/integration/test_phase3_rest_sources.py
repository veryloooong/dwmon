from datetime import datetime

import httpx
import pytest

TARGET_URL = "https://collection.example.invalid/v1/records"
REST_CONFIG = {
    "url": TARGET_URL,
    "records_path": "data.entries",
    "fields": {
        "domain": "site.host",
        "username": "account.name",
        "breach_name": "event.name",
        "source_url": "event.reference",
    },
}


async def test_rest_source_maps_a_json_response_into_saved_findings(api_app, api_client, login_as, monkeypatch):
    calls = []

    async def synthetic_response(_transport, request):
        calls.append((request.method, str(request.url)))
        assert request.method == "GET"
        assert str(request.url) == TARGET_URL
        return httpx.Response(200, json={
            "data": {"entries": [{
                "site": {"host": "identity.monitored.example"},
                "account": {"name": "synthetic-rest@monitored.example"},
                "event": {"name": "Synthetic disclosure", "reference": "https://example.invalid/finding"},
            }]},
        })

    # Exercise the registered collector and real ingestion with a synthetic upstream response.
    monkeypatch.setattr("app.security.ssrf._resolve_ips", lambda _host, _port: ["93.184.216.34"])
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", synthetic_response)
    api_app.state.redis_client = None
    headers = await login_as("admin")
    created = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "synthetic-rest-source", "kind": "rest_api", "config": REST_CONFIG,
    })
    assert created.status_code == 201
    source = created.json()
    assert source["kind"] == "rest_api"
    assert source["config"] == REST_CONFIG

    executed = await api_client.post(f"/api/v1/sources/{source['id']}/run", headers=headers)
    assert executed.status_code == 200
    assert executed.json()["status"] == "succeeded"
    assert calls == [("GET", TARGET_URL)]
    listed = await api_client.get("/api/v1/sources", headers=headers)
    saved_source = next(item for item in listed.json() if item["id"] == source["id"])
    assert datetime.strptime(saved_source["checkpoint"]["last_run"], "%Y-%m-%d %H:%M:%S")

    findings = await api_client.get("/api/v1/findings", headers=headers, params={"username": "synthetic-rest"})
    assert findings.status_code == 200
    (finding,) = findings.json()["items"]
    assert finding["domain"] == "identity.monitored.example"
    assert finding["username"] == "synthetic-rest@monitored.example"
    assert finding["breach_name"] == "Synthetic disclosure"
    assert finding["source_url"] == "https://example.invalid/finding"


@pytest.mark.parametrize("fields", [
    {"domain": "site.host"},
    {"domain": "site.host", "username": "account.name", "admin_notes": "event.name"},
    {"domain": "site.host", "username": "account.name", "unsupported_field": "event.name"},
], ids=["missing-username", "analyst-owned-field", "unknown-field"])
async def test_rest_source_rejects_invalid_field_mapping(api_client, login_as, fields):
    headers = await login_as("admin")
    response = await api_client.post("/api/v1/sources", headers=headers, json={
        "name": "synthetic-invalid-rest-source", "kind": "rest_api",
        "config": {**REST_CONFIG, "fields": fields},
    })

    assert response.status_code == 422
