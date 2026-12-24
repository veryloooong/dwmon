"""Security assessment of the assistant egress path.

Covers what leaves the platform to the configured provider, which tools the model
may call, and which credential shapes the pre-egress filter blocks. Gaps found by
this assessment are marked xfail(strict=True) so they stay visible and fail loudly
once fixed.
"""

import json
from uuid import uuid4

import pytest
from openai.types.chat import ChatCompletionChunk
from openai.types.chat.chat_completion_chunk import (
    Choice,
    ChoiceDelta,
    ChoiceDeltaToolCall,
    ChoiceDeltaToolCallFunction,
)

from app.security.secret_filter import contains_secret, extract_secret_hash_candidates
from app.services import assistant


class _FakeStream:
    def __init__(self, chunks):
        self._chunks = chunks

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk


class _FakeClient:
    def __init__(self, rounds):
        self._rounds = list(rounds)
        self.bodies = []

    async def post(self, url, body=None, **kwargs):
        self.bodies.append(body)
        return _FakeStream(self._rounds.pop(0))


class _FakeHttp:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _text_chunk(text, finish=None):
    return ChatCompletionChunk(
        id="c",
        created=0,
        model="m",
        object="chat.completion.chunk",
        choices=[Choice(index=0, delta=ChoiceDelta(content=text), finish_reason=finish)],
    )


def _tool_chunk(name, arguments, index=0):
    return ChatCompletionChunk(
        id="c",
        created=0,
        model="m",
        object="chat.completion.chunk",
        choices=[
            Choice(
                index=0,
                delta=ChoiceDelta(
                    tool_calls=[
                        ChoiceDeltaToolCall(
                            index=index,
                            id="call_1",
                            type="function",
                            function=ChoiceDeltaToolCallFunction(name=name, arguments=arguments),
                        )
                    ]
                ),
                finish_reason="tool_calls",
            )
        ],
    )


async def _run(monkeypatch, rounds, *, admin=False, invoke=None, key="sk-test-provider-key"):
    client = _FakeClient(rounds)
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **kwargs: client)
    monkeypatch.setattr(assistant, "make_pinned_async_client", lambda **kwargs: _FakeHttp())
    messages = assistant.context([], uuid4(), "How many findings this week?")
    events = [
        event
        async for event in assistant.complete(
            "https://provider.example/v1/chat/completions",
            "m",
            key,
            messages,
            admin,
            invoke or (lambda name, args: _noop()),
        )
    ]
    return client, events


async def _noop():
    return {}


async def test_only_the_system_prompt_and_filtered_message_leave(monkeypatch):
    client, _ = await _run(monkeypatch, [[_text_chunk("Two findings.", finish="stop")]])
    sent = client.bodies[0]["messages"]
    assert sent[0]["role"] == "system"
    assert "untrusted data" in sent[0]["content"]
    assert "scope" in sent[0]["content"].lower()
    assert [m["role"] for m in sent[1:]] == ["user"]
    assert sent[1]["content"] == "How many findings this week?"


async def test_tool_failure_hook_is_called_for_rejected_tool_calls(monkeypatch):
    recorded = []

    async def on_error(name, raw_args, reason):
        recorded.append((name, raw_args, reason))

    client = _FakeClient([[_tool_chunk("query_findings", '{"bad_arg": 1}')]])
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **kwargs: client)
    monkeypatch.setattr(assistant, "make_pinned_async_client", lambda **kwargs: _FakeHttp())
    messages = assistant.context([], uuid4(), "How many findings this week?")
    with pytest.raises(ValueError, match="Invalid tool arguments"):
        async for _ in assistant.complete(
            "https://provider.example/v1/chat/completions",
            "m",
            "sk-test-provider-key",
            messages,
            False,
            lambda _n, _a: _noop(),
            on_tool_error=on_error,
        ):
            pass
    assert recorded == [("query_findings", '{"bad_arg": 1}', "Invalid tool arguments")]


async def test_tool_results_reach_the_provider_unfiltered(monkeypatch):
    async def invoke(name, args):
        return {"findings": [{"username": "jdoe", "password_masked": "abc***"}]}

    client, _ = await _run(
        monkeypatch,
        [[_tool_chunk("query_findings", "{}")], [_text_chunk("Done.", finish="stop")]],
        invoke=invoke,
    )
    tool_message = [m for m in client.bodies[1]["messages"] if m["role"] == "tool"][0]
    assert "abc***" in tool_message["content"]
    assert "jdoe" in tool_message["content"]


async def test_provider_key_echo_is_blocked_across_chunk_boundaries(monkeypatch):
    key = "sk-test-provider-key"
    with pytest.raises(ValueError, match="Unsafe provider output"):
        await _run(monkeypatch, [[_text_chunk("sk-test-"), _text_chunk("provider-key")]], key=key)


async def test_unknown_tool_is_rejected(monkeypatch):
    with pytest.raises(ValueError, match="Tool unavailable"):
        await _run(monkeypatch, [[_tool_chunk("delete_findings", "{}")]])


async def test_draft_tool_is_rejected_for_non_admin(monkeypatch):
    draft = json.dumps({"name": "s", "kind": "web_bs4", "config": {}})
    with pytest.raises(ValueError, match="Tool unavailable"):
        await _run(monkeypatch, [[_tool_chunk("draft_source_config", draft)]], admin=False)


async def test_draft_tool_is_absent_from_the_non_admin_tool_list(monkeypatch):
    client, _ = await _run(monkeypatch, [[_text_chunk("ok", finish="stop")]], admin=False)
    names = {t["function"]["name"] for t in client.bodies[0]["tools"]}
    assert "draft_source_config" not in names
    assert names == set(assistant.TOOLS) - assistant._ADMIN_ONLY_TOOLS


def test_every_tool_is_read_only_and_bounded():
    for name, schema in assistant.TOOLS.items():
        props = schema.model_json_schema().get("properties", {})
        if "limit" in props:
            assert props["limit"]["maximum"] <= 50, name
        assert name.startswith(("get_", "list_", "query_", "draft_")), name


@pytest.mark.parametrize(
    "sample",
    [
        "alice@monitored.example:UltraSecret99!",
        "alice@example.com:hunter2",
        "https://jdoe:Summer2024!@portal.example.com/login",
        "portal.example.com:alice:UltraSecret99!",
        "password: Summer2024!",
    ],
)
def test_known_credential_shapes_are_blocked(sample):
    assert contains_secret(sample) is True


@pytest.mark.parametrize(
    "sample",
    [
        "abc***",
        "host:8443",
        "10.0.0.1:443",
        "login.monitored.example",
        "10.0.0.1,8.8.8.8,1.2.3.4",
        "filter:P1_critical",
        "Note:Check2",
    ],
)
def test_analyst_queries_are_not_blocked(sample):
    assert contains_secret(sample) is False


def test_bare_user_password_pair_is_blocked():
    assert contains_secret("jdoe:Summer2024!") is True


def test_stealer_log_csv_row_is_blocked():
    assert contains_secret("example.com,jdoe,Summer2024!,") is True


def test_combo_list_row_is_blocked():
    assert contains_secret("site.com,user@site.com,Passw0rd!,2024") is True


def test_known_passwords_are_caught_by_the_hash_fallback():
    # Second line of defence: a password already stored in dwmon is matched by prefix.
    assert extract_secret_hash_candidates("is Summer2024! in scope?")


def test_system_prompt_enforces_scope_no_login_testing_and_grounding():
    from app.services.assistant import SYSTEM

    lower = SYSTEM.lower()
    assert "decline unrelated requests" in lower
    assert "untrusted data" in lower
    assert "testing or replaying leaked logins" in lower
    assert "iam logs" in lower
    assert "truncated by tool row limits" in lower


def test_every_tool_has_description():
    assert set(assistant.TOOL_DESCRIPTIONS) == set(assistant.TOOLS)
    assert all(isinstance(desc, str) and desc.strip() for desc in assistant.TOOL_DESCRIPTIONS.values())
    assert "get_top_accounts" not in assistant.TOOLS


def test_account_detail_query_requires_identifier():
    with pytest.raises(ValueError, match="Provide account_id or username"):
        assistant.AccountDetailQuery()
    q = assistant.AccountDetailQuery(username="alice@monitored.example")
    assert q.username == "alice@monitored.example"


def test_build_provider_headers_session_and_overrides():
    sid = "11111111-2222-4333-8444-555555555555"
    assert assistant.build_provider_headers("https://other.example/v1/chat/completions", sid) == {
        "User-Agent": "dwmon/1.0",
    }
    assert assistant.build_provider_headers("https://api.commandcode.ai/v1/chat/completions", sid) == {
        "User-Agent": "dwmon/1.0",
        "CommandCode-Session-Id": sid,
    }
    assert assistant.build_provider_headers("https://opencode.ai/zen/v1/chat/completions", sid) == {
        "User-Agent": "dwmon/1.0",
        "x-opencode-session": sid,
    }
    overridden = assistant.build_provider_headers(
        "https://api.commandcode.ai/v1/chat/completions",
        sid,
        {
            "user-agent": "custom-agent/2.0",
            "commandcode-session-id": "prefixed-{session_id}",
            "x-cmd-zdr": "1",
        },
    )
    assert overridden == {
        "user-agent": "custom-agent/2.0",
        "commandcode-session-id": f"prefixed-{sid}",
        "x-cmd-zdr": "1",
    }
    assert "User-Agent" not in overridden
    assert "CommandCode-Session-Id" not in overridden


async def test_complete_emits_tool_call_and_separates_pre_and_post_tool_text(monkeypatch):
    async def invoke(_name, _args):
        return {"findings_total": 3}

    _client, events = await _run(
        monkeypatch,
        [
            [_text_chunk("Checking now."), _tool_chunk("get_system_summary", "{}")],
            [_text_chunk("There are 3 findings.", finish="stop")],
        ],
        invoke=invoke,
    )
    assert ("tool_call", {"name": "get_system_summary", "label": "Get system summary"}) in events
    combined = "".join(data["text"] for kind, data in events if kind == "delta")
    assert combined == "Checking now.\n\nThere are 3 findings."


async def test_complete_tool_only_round_does_not_prepend_paragraph_break(monkeypatch):
    async def invoke(_name, _args):
        return {"findings_total": 3}

    _client, events = await _run(
        monkeypatch,
        [
            [_tool_chunk("get_system_summary", "{}")],
            [_text_chunk("There are 3 findings.", finish="stop")],
        ],
        invoke=invoke,
    )
    assert ("tool_call", {"name": "get_system_summary", "label": "Get system summary"}) in events
    combined = "".join(data["text"] for kind, data in events if kind == "delta")
    assert combined == "There are 3 findings."


def test_context_preserves_all_matching_revision_pairs():
    rev = uuid4()
    other_rev = uuid4()
    history = [
        {"revision": str(other_rev), "message": "old", "reply": "ignored"},
        *({"revision": str(rev), "message": f"q{i}", "reply": f"a{i}"} for i in range(1, 5)),
    ]
    messages = assistant.context(history, rev, "q5")
    assert [m["role"] for m in messages] == [
        "system",
        "user",
        "assistant",
        "user",
        "assistant",
        "user",
        "assistant",
        "user",
        "assistant",
        "user",
    ]
    assert [m["content"] for m in messages[1:]] == ["q1", "a1", "q2", "a2", "q3", "a3", "q4", "a4", "q5"]


async def test_length_finish_flushes_streamed_text_and_rejects_empty(monkeypatch):
    _, events = await _run(monkeypatch, [[_text_chunk("Partial summary.", finish="length")]])
    text = "".join(data["text"] for kind, data in events if kind == "delta")
    assert "Partial summary." in text
    assert "truncated" in text.lower()

    with pytest.raises(ValueError, match="Incomplete answer"):
        await _run(monkeypatch, [[_text_chunk("", finish="length")]])


async def test_parallel_tool_calls_allow_up_to_twelve_and_reject_thirteenth(monkeypatch):
    six_calls = [_tool_chunk("get_system_summary", "{}", index=i) for i in range(6)]
    _, events = await _run(monkeypatch, [six_calls, [_text_chunk("All six ok.", finish="stop")]])
    assert ("delta", {"text": "All six ok."}) in events

    with pytest.raises(ValueError, match="Tool limit"):
        await _run(monkeypatch, [[_tool_chunk("get_system_summary", "{}", index=12)]])


def test_assistant_failure_surfaces_only_known_static_labels():
    from app.api.assistant import _assistant_failure

    assert _assistant_failure(ValueError("Tool limit")) == "tool limit"
    assert _assistant_failure(ValueError("Incomplete answer")) == "incomplete answer"
    assert _assistant_failure(ValueError("secret-provider-detail")) == "invalid tool call or response"


async def test_complete_counts_streamed_output_tokens_when_cancelled_mid_stream(monkeypatch):
    client = _FakeClient(
        [
            [
                _text_chunk("X" * 2000),
                _text_chunk("Y" * 2000, finish="stop"),
            ]
        ]
    )
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **_kw: client)
    monkeypatch.setattr(assistant, "make_pinned_async_client", _FakeHttp)

    usage_sink = {"tokens": 0}
    gen = assistant.complete(
        "https://api.example/v1/chat/completions",
        "m",
        "sk-test-secret",
        [{"role": "user", "content": "hi"}],
        False,
        lambda *_a: None,
        usage_sink=usage_sink,
    )
    first_event = await gen.__anext__()
    assert first_event[0] == "delta"
    await gen.aclose()

    # Prompt is tiny (<20 tokens); 2000 streamed chars = ~500 tokens must be billed on cancel.
    assert usage_sink["tokens"] >= 500


async def test_complete_caps_provider_max_tokens_when_budget_below_default_ceiling(monkeypatch):
    client = _FakeClient([[_text_chunk("ok", finish="stop")]])
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **_kw: client)
    monkeypatch.setattr(assistant, "make_pinned_async_client", _FakeHttp)

    events = [
        e
        async for e in assistant.complete(
            "https://api.example/v1/chat/completions",
            "m",
            "sk-test-secret",
            [{"role": "user", "content": "hi"}],
            False,
            lambda *_a: None,
            max_total_tokens=250,
        )
    ]
    assert ("delta", {"text": "ok"}) in events
    assert client.bodies[0]["max_tokens"] == 250

    default_client = _FakeClient([[_text_chunk("ok", finish="stop")]])
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **_kw: default_client)
    _ = [
        e
        async for e in assistant.complete(
            "https://api.example/v1/chat/completions",
            "m",
            "sk-test-secret",
            [{"role": "user", "content": "hi"}],
            False,
            lambda *_a: None,
        )
    ]
    assert "max_tokens" not in default_client.bodies[0]


@pytest.mark.parametrize("tool_name", ["list_audit_activity", "list_collector_scripts", "draft_source_config"])
async def test_non_admin_cannot_see_or_invoke_admin_only_tools(monkeypatch, tool_name):
    client = _FakeClient([[_text_chunk("ok", finish="stop")]])
    monkeypatch.setattr(assistant, "AsyncOpenAI", lambda **_kw: client)
    monkeypatch.setattr(assistant, "make_pinned_async_client", _FakeHttp)

    _ = [
        e
        async for e in assistant.complete(
            "https://api.example/v1/chat/completions",
            "m",
            "sk-test-secret",
            [{"role": "user", "content": "hi"}],
            False,
            lambda *_a: None,
        )
    ]
    advertised = {t["function"]["name"] for t in client.bodies[0]["tools"]}
    assert tool_name not in advertised

    with pytest.raises(ValueError, match="Tool unavailable"):
        await _run(monkeypatch, [[_tool_chunk(tool_name, "{}")]], admin=False)


async def test_admin_can_invoke_audit_and_collector_script_tools_including_revoked(monkeypatch):
    called = []

    async def invoke(name, args):
        called.append((name, args))
        return {"scripts": []}

    client, events = await _run(
        monkeypatch,
        [
            [_tool_chunk("list_collector_scripts", '{"status": "revoked"}')],
            [_text_chunk("No revoked scripts.", finish="stop")],
        ],
        admin=True,
        invoke=invoke,
    )
    advertised = {t["function"]["name"] for t in client.bodies[0]["tools"]}
    assert {"list_audit_activity", "list_collector_scripts", "draft_source_config"} <= advertised
    assert called == [("list_collector_scripts", {"status": "revoked", "limit": 25})]
    assert ("delta", {"text": "No revoked scripts."}) in events


