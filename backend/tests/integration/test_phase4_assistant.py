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
PROVIDER_URL = "https://provider.example.invalid/tenant/gateway/conversation/"
TEST_PROVIDER = "/api/v1/assistant/settings/test"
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
        assert request.url == PROVIDER_URL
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
            json={"endpoint_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY},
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
        json={"endpoint_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY},
    )
    assert attempted.status_code == status
    assert PROVIDER_KEY not in attempted.text


async def test_provider_key_is_write_only_and_encrypted_at_rest(api_client, api_app, configure_assistant):
    configured = await configure_assistant()
    response = await api_client.get(SETTINGS, headers=configured)
    assert response.status_code == 200
    assert response.json()["endpoint_url"] == PROVIDER_URL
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
    assert all(item["action"] != "password.reveal" for item in audit.json()["items"])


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


@pytest.mark.parametrize("url", [
    "http://example.org/v1/chat/completions",
    "https://127.0.0.1/chat/completions",
    f"{PROVIDER_URL}?example=query",
    f"{PROVIDER_URL}#fragment",
])
async def test_provider_requires_public_https(api_client, login_as, url):
    result = await api_client.put(SETTINGS, headers=await login_as("admin"), json={
        "endpoint_url": url, "model": MODEL, "api_key": PROVIDER_KEY,
    })
    assert result.status_code == 422
    assert PROVIDER_KEY not in result.text


async def test_history_is_private_encrypted_and_clearable(api_client, api_app, configure_assistant, login_as, provider):
    admin = await configure_assistant()
    analyst = await login_as("analyst")
    viewer = await login_as("viewer")
    path = "/api/v1/assistant/history"
    assert (await chat(api_client, viewer, "Hello")).status_code == 403
    assert (await api_client.get(path, headers=viewer)).status_code == 403
    provider[1].append(completion({"content": "Synthetic answer"}, "stop"))
    assert read_events(await chat(api_client, analyst, "Synthetic question"))[-1][0] == "done"
    assert (await api_client.get(path, headers=admin)).json() == []
    assert (await api_client.get(path, headers=analyst)).json() == [
        {"message": "Synthetic question", "reply": "Synthetic answer"}
    ]
    async with api_app.state.session_factory() as session:
        connection = await (await session.connection()).get_raw_connection()
        assert not any("Synthetic question" in line or "Synthetic answer" in line
                       for line in [entry async for entry in connection.driver_connection.iterdump()])
    assert (await api_client.delete(path, headers=analyst)).status_code == 204
    assert (await api_client.get(path, headers=analyst)).json() == []


@pytest.mark.parametrize("tool,field", [
    ("get_system_summary", "findings_total"), ("query_findings", FINDING_USERNAME),
    ("get_quota_status", "quotas"), ("get_source_runs", "runs"),
])
async def test_read_tools_are_audited(api_client, configure_assistant, provider, tool, field):
    headers = await configure_assistant()
    provider[1].extend([tool_call(tool, {}), completion({"content": "OK"}, "stop")])
    assert read_events(await chat(api_client, headers, "Inspect data"))[-1][0] == "done"
    result = provider[0][1]["messages"][-1]["content"]
    assert field in result
    assert not any(k in result for k in ("log_excerpt", "source_url", "legacy_metadata", FINDING_PASSWORD))
    audit = (await api_client.get("/api/v1/audit", headers=headers)).json()["items"]
    assert any(row["action"] == "assistant.tool" and row["diff"]["tool"] == tool for row in audit)


async def test_draft_rejects_privileged_config(api_client, configure_assistant, draft_collector):
    result = await api_client.post(DRY_RUN, headers=await configure_assistant(), json={
        "name": "unsafe", "kind": "telegram_channel", "config": {"channel": "@fixture", "api_hash": "x"},
    })
    assert result.status_code == 422
    assert not draft_collector


async def test_provider_cannot_echo_key_in_split_chunks(api_client, configure_assistant, provider):
    headers = await configure_assistant()
    first = completion({"content": PROVIDER_KEY[:5]}, None)
    second = completion({"content": PROVIDER_KEY[5:]}, "stop")
    provider[1].append(httpx.Response(200, headers=first.headers,
                                      text=first.text.split("data: [DONE]")[0] + second.text))
    events = read_events(await chat(api_client, headers, "Hello"))
    assert PROVIDER_KEY not in "".join(data["text"] for event, data in events if event == "delta")


async def test_context_has_system_prompt_and_five_previous_messages(api_client, configure_assistant, provider):
    headers = await configure_assistant()
    for i in range(4):
        provider[1].append(completion({"content": f"Answer {i}"}, "stop"))
        assert read_events(await chat(api_client, headers, f"Ask {i}"))[-1][0] == "done"
    sent = provider[0][-1]["messages"]
    assert sent[0]["role"] == "system"
    assert [m["content"] for m in sent[1:]] == [
        "Answer 0", "Ask 1", "Answer 1", "Ask 2", "Answer 2", "Ask 3",
    ]
    await configure_assistant()
    provider[1].append(completion({"content": "New context"}, "stop"))
    await chat(api_client, headers, "New question")
    assert len(provider[0][-1]["messages"]) == 2


async def test_chat_rejects_pasted_credentials(api_client, configure_assistant, provider):
    headers = await configure_assistant()
    for message in (f"password={FINDING_PASSWORD}", f"check {PROVIDER_KEY}"):
        response = await chat(api_client, headers, message)
        assert response.status_code == 422
        assert FINDING_PASSWORD not in response.text and PROVIDER_KEY not in response.text
    assert not provider[0]


async def test_analyst_cannot_use_admin_drafts(api_client, login_as, configure_assistant, provider):
    await configure_assistant()
    headers = await login_as("analyst")
    draft = {"name": "test", "kind": "telegram_channel", "config": {"channel": "@fixture"}}
    provider[1].append(tool_call("draft_source_config", draft))
    events = read_events(await chat(api_client, headers, "Draft a source"))
    assert [kind for kind, _ in events] == ["error"]
    assert "draft_source_config" not in json.dumps(provider[0][0]["tools"])
    assert (await api_client.post(DRY_RUN, headers=headers, json=draft)).status_code == 403


async def test_history_keeps_last_fifty_and_rate_limit_survives_requests(
    api_client, api_app, configure_assistant, provider,
):
    from uuid import UUID, uuid4

    from app.repositories.assistant import Conversations

    headers = await configure_assistant()
    uid = UUID((await api_client.get("/api/v1/auth/me", headers=headers)).json()["id"])
    async with api_app.state.session_factory() as session:
        store = Conversations(session, api_app.state.cipher, uid)
        for i in range(51):
            await store.append(uuid4(), str(i), "reply")
        await session.commit()
    rows = (await api_client.get("/api/v1/assistant/history", headers=headers)).json()
    assert [row["message"] for row in rows] == [str(i) for i in range(1, 51)]
    for _ in range(10):
        provider[1].append(completion({"content": "Ok"}, "stop"))
        assert read_events(await chat(api_client, headers, "Read"))[-1][0] == "done"
    assert (await chat(api_client, headers, "One more")).status_code == 429
    assert len(provider[0]) == 10


async def test_provider_test_uses_unsaved_endpoint_and_does_not_change_history(
    api_client, login_as, provider,
):
    headers = await login_as("admin")
    provider[1].append(completion({"content": "OK"}, "stop"))
    response = await api_client.post(TEST_PROVIDER, headers=headers, json={
        "endpoint_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY,
    })
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert provider[0][0]["messages"] == [{"role": "user", "content": "Reply with OK."}]
    assert (await api_client.get(SETTINGS, headers=headers)).json()["key_configured"] is False
    assert (await api_client.get("/api/v1/assistant/history", headers=headers)).json() == []


async def test_provider_test_reports_sanitized_failure(api_client, login_as, provider):
    headers = await login_as("admin")
    provider[1].append(httpx.Response(401, json={"error": {"message": PROVIDER_KEY}}))
    response = await api_client.post(TEST_PROVIDER, headers=headers, json={
        "endpoint_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY,
    })
    assert response.status_code == 502
    assert PROVIDER_KEY not in response.text


async def test_analyst_cannot_test_provider(api_client, login_as, provider):
    response = await api_client.post(TEST_PROVIDER, headers=await login_as("analyst"), json={
        "endpoint_url": PROVIDER_URL, "model": MODEL, "api_key": PROVIDER_KEY,
    })
    assert response.status_code == 403
    assert not provider[0]
