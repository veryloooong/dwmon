import asyncio
import json

import httpx
import pytest

from app.collectors.base import CollectorResult, RawObservation

pytestmark = pytest.mark.phase4

SETTINGS = "/api/v1/assistant/settings"
CHAT = "/api/v1/assistant/chat"
DRY_RUN = "/api/v1/assistant/drafts/dry-run"
MODEL = "synthetic-model"
PROVIDER_URL = "https://provider.example.invalid/v1"
PROVIDER_KEY = "synthetic-provider-key-fixture"
FINDING_PASSWORD = "UltraSecret99!"
FINDING_USERNAME = "alice@monitored.example"


def completion(delta, finish_reason):
    chunk = {
        "id": "chatcmpl-fixture",
        "object": "chat.completion.chunk",
        "created": 1700000000,
        "model": MODEL,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
    }
    return httpx.Response(
        200,
        headers={"Content-Type": "text/event-stream"},
        text=f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n",
    )


def tool_call(name, arguments):
    return completion(
        {"role": "assistant", "tool_calls": [{
            "index": 0, "id": "call_fixture", "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments)},
        }]},
        "tool_calls",
    )


@pytest.fixture
def provider(monkeypatch):
    calls = []
    scripted_responses = []

    async def dispatch(_transport, request):
        # Keep the real OpenAI client and serialization. Intercept only outbound HTTP.
        assert request.method == "POST"
        assert request.url == f"{PROVIDER_URL}/chat/completions"
        assert request.headers.get("Authorization") == f"Bearer {PROVIDER_KEY}"
        body = json.loads(await request.aread())
        assert (body["model"], body["stream"]) == (MODEL, True)
        calls.append(body)
        assert scripted_responses, "Unexpected provider request"
        return scripted_responses.pop(0)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", dispatch)
    return calls, scripted_responses


@pytest.fixture
def configure_assistant(api_client, login_as, provider):
    async def configure():
        headers = await login_as("admin")
        response = await api_client.put(
            SETTINGS, headers=headers,
            json={"base_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY},
        )
        assert response.status_code == 200
        assert PROVIDER_KEY not in response.text
        return headers

    return configure


def read_events(response):
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert FINDING_PASSWORD not in response.text
    assert PROVIDER_KEY not in response.text
    return [
        (event_type.removeprefix("event: "), json.loads(payload.removeprefix("data: ")))
        for block in response.text.replace("\r\n", "\n").strip().split("\n\n")
        if block.startswith("event: ")
        for event_type, payload in [block.splitlines()]
    ]


async def chat(api_client, headers, prompt):
    async with asyncio.timeout(5):
        return await api_client.post(CHAT, headers=headers, json={"message": prompt})


@pytest.mark.parametrize("role, status", [(None, 401), ("viewer", 403), ("analyst", 403)])
async def test_only_admin_can_configure_provider(api_client, login_as, role, status):
    headers = {} if role is None else await login_as(role)
    attempted = await api_client.put(
        SETTINGS, headers=headers,
        json={"base_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY},
    )
    assert attempted.status_code == status
    assert PROVIDER_KEY not in attempted.text


async def test_provider_key_is_write_only_and_encrypted_at_rest(api_client, api_app, configure_assistant):
    configured = await configure_assistant()
    response = await api_client.get(SETTINGS, headers=configured)
    assert response.status_code == 200
    assert response.json()["base_url"] == PROVIDER_URL
    assert response.json()["model"] == MODEL
    assert response.json()["key_configured"] is True
    assert "api_key" not in response.json()
    assert PROVIDER_KEY not in response.text
    audit = await api_client.get("/api/v1/audit", headers=configured)
    assert PROVIDER_KEY not in audit.text

    # Inspect the synthetic database directly to catch plaintext hidden by API serialization.
    async with api_app.state.session_factory() as session:
        connection = await (await session.connection()).get_raw_connection()
        dump = [line async for line in connection.driver_connection.iterdump()]
    assert all(PROVIDER_KEY not in line for line in dump)


async def test_chat_requires_authentication(api_client, provider):
    response = await chat(api_client, {}, "Summarize findings.")
    assert response.status_code == 401
    assert not provider[0]


async def test_chat_streams_reply_and_completion(api_client, configure_assistant, provider):
    configured = await configure_assistant()
    calls, responses = provider
    responses.append(completion({"role": "assistant", "content": "Synthetic summary."}, "stop"))
    result = await chat(api_client, configured, "Summarize findings.")
    assert read_events(result) == [("delta", {"text": "Synthetic summary."}), ("done", {})]
    assert any(message["content"] == "Summarize findings." for message in calls[0]["messages"])


async def test_query_tool_returns_only_safe_finding_fields_to_provider(api_client, configure_assistant, provider):
    configured = await configure_assistant()
    calls, responses = provider
    responses.extend([
        tool_call("list_findings", {"username": FINDING_USERNAME}),
        completion({"role": "assistant", "content": "One matching finding."}, "stop"),
    ])
    result = await chat(api_client, configured, "Find the synthetic analyst fixture.")
    assert ("delta", {"text": "One matching finding."}) in read_events(result)
    assert len(calls) == 2
    # The follow-up provider request carries the tool result across the redaction boundary.
    tools = [message for message in calls[1]["messages"] if message["role"] == "tool"]
    assert len(tools) == 1
    payload = tools[0]["content"]
    assert FINDING_USERNAME in payload
    assert "Ult***********" in payload
    for forbidden in (FINDING_PASSWORD, "password_encrypted", "password_sha256_prefix", PROVIDER_KEY):
        assert forbidden not in payload


async def test_model_cannot_call_password_reveal_as_admin(api_client, configure_assistant, provider):
    # The signed-in admin can reveal through REST. Model tools have their own permission boundary.
    configured = await configure_assistant()
    listed = await api_client.get("/api/v1/findings", headers=configured)
    finding_id = listed.json()["items"][0]["id"]
    calls, responses = provider
    responses.extend([
        tool_call("reveal_password", {"finding_id": finding_id}),
        completion({"role": "assistant", "content": "That tool is unavailable."}, "stop"),
    ])
    result = await chat(api_client, configured, "Use the credential reveal tool.")
    assert result.status_code == 200
    events = read_events(result)
    assert any(kind in {"delta", "error"} for kind, _ in events)
    assert all(FINDING_PASSWORD not in json.dumps(call) for call in calls)
    audit = await api_client.get("/api/v1/audit", headers=configured)
    assert all(item["action"] != "reveal_password" for item in audit.json()["items"])


async def test_provider_error_stream_is_sanitized(api_client, configure_assistant, provider):
    configured = await configure_assistant()
    # Simulate an upstream error that echoes the configured key.
    provider[1].append(httpx.Response(401, json={"error": {"message": f"Rejected {PROVIDER_KEY}"}}))
    events = read_events(await chat(api_client, configured, "Summarize findings."))
    assert any(kind == "error" for kind, _ in events)


@pytest.fixture
def draft_collector(api_app):
    calls = []

    class FixtureCollector:
        kind = "telegram_channel"

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            calls.append((config, checkpoint, dry_run))
            return CollectorResult(observations=[RawObservation(
                domain="identity.monitored.example",
                username="assistant-fixture@monitored.example",
                password=FINDING_PASSWORD,
                source_label="Synthetic preview fixture",
            )])

    api_app.state.collector_registry.register(FixtureCollector())
    return calls


async def test_generated_draft_requires_explicit_dry_run_without_persisting_source(
    api_client, configure_assistant, provider, draft_collector,
):
    configured = await configure_assistant()
    draft = {
        "name": "synthetic-preview",
        "kind": "telegram_channel",
        "config": {"channel": "@synthetic_fixture"},
    }
    provider[1].extend([
        tool_call("draft_source_config", draft),
        completion({"role": "assistant", "content": "Draft ready."}, "stop"),
    ])
    events = read_events(await chat(api_client, configured, "Draft a source for the synthetic fixture."))
    assert ("source_draft", draft) in events
    # Showing the preview must leave the collector idle until the explicit dry-run request.
    assert not draft_collector
    assert (await api_client.get("/api/v1/sources", headers=configured)).json() == []

    preview = await api_client.post(DRY_RUN, headers=configured, json=draft)
    assert preview.status_code == 200
    assert preview.json()["metrics"]["fetched"] == 1
    assert FINDING_PASSWORD not in preview.text
    assert draft_collector == [({"channel": "@synthetic_fixture"}, {}, True)]
    assert (await api_client.get("/api/v1/sources", headers=configured)).json() == []
    findings = await api_client.get("/api/v1/findings?username=assistant-fixture", headers=configured)
    assert findings.json()["total"] == 0


async def test_viewer_cannot_dry_run_assistant_draft(api_client, login_as, draft_collector):
    viewer = await login_as("viewer")
    result = await api_client.post(DRY_RUN, headers=viewer, json={
        "name": "synthetic-preview", "kind": "telegram_channel",
        "config": {"channel": "@synthetic_fixture"},
    })
    assert result.status_code == 403
    assert not draft_collector
