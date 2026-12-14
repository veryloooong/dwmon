import asyncio
import json
from itertools import count

import pytest
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.phase5

MCP = "/mcp"
USERNAME = "alice@monitored.example"
PASSWORD = "UltraSecret99!"
INIT = {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "dwmon-contract-tests", "version": "1"},
}


def rpc_body(method, params, request_id=None):
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        body["id"] = request_id
    return body


def rpc_response(response, request_id):
    """Read a reply by request ID from either Streamable HTTP response format."""
    assert response.status_code == 200
    media_type = response.headers["content-type"].split(";")[0]
    if media_type == "application/json":
        result = response.json()
    else:
        assert media_type == "text/event-stream"
        result = next(
            json.loads(line.removeprefix("data: "))
            for line in response.text.splitlines()
            if line.startswith("data: {") and json.loads(line.removeprefix("data: ")).get("id") == request_id
        )
    assert result["jsonrpc"] == "2.0"
    assert result["id"] == request_id
    assert PASSWORD not in json.dumps(result)
    return result


def tool_result(envelope):
    assert "error" not in envelope
    result = envelope["result"]
    assert not result.get("isError", False)
    if "structuredContent" in result:
        return result["structuredContent"]
    content, = result["content"]
    assert content["type"] == "text"
    return json.loads(content["text"])


@pytest.fixture
async def mcp_client(api_app):
    # ASGITransport leaves lifecycle management to the test.
    async with (
        api_app.router.lifespan_context(api_app),
        AsyncClient(transport=ASGITransport(app=api_app), base_url="http://localhost") as client,
    ):
        yield client


@pytest.fixture
async def reader_key(api_client, login_as):
    headers = await login_as("admin")
    response = await api_client.post(
        "/api/v1/auth/api-keys", headers=headers, json={"name": "mcp-fixture", "scopes": ["findings:read", "accounts:read"]},
    )
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['api_key']}"}


async def post(client, headers, body):
    async with asyncio.timeout(5):
        return await client.post(MCP, headers={"Accept": "application/json, text/event-stream", **headers}, json=body)


@pytest.fixture
def open_mcp_session(mcp_client, reader_key):
    async def connect():
        headers = reader_key.copy()
        reply = await post(mcp_client, headers, rpc_body("initialize", INIT, 1))
        initialization = rpc_response(reply, 1)["result"]
        assert "tools" in initialization["capabilities"]
        headers["MCP-Protocol-Version"] = initialization["protocolVersion"]
        # Preserve a session ID when the transport assigns one.
        if session := reply.headers.get("Mcp-Session-Id"):
            headers["Mcp-Session-Id"] = session
        notification = await post(mcp_client, headers, rpc_body("notifications/initialized", {}))
        assert notification.status_code == 202
        ids = count(2)

        async def request(method, params):
            request_id = next(ids)
            result = await post(mcp_client, headers, rpc_body(method, params, request_id))
            return rpc_response(result, request_id)

        return request, headers

    return connect


@pytest.mark.parametrize("auth", [{}, {"Authorization": "Bearer invalid-synthetic-token"}])
async def test_mcp_rejects_unauthenticated_initialize(mcp_client, auth):
    response = await post(mcp_client, auth, rpc_body("initialize", INIT, 1))
    assert response.status_code in {401, 403}


async def test_mcp_rejects_untrusted_browser_origin(mcp_client, reader_key):
    headers = {**reader_key, "Origin": "https://untrusted.example.invalid"}
    response = await post(mcp_client, headers, rpc_body("initialize", INIT, 1))
    assert response.status_code == 403


EXPECTED_TOOLS = {
    "list_findings",
    "list_accounts",
    "get_system_summary",
    "list_sources",
    "get_findings_breakdown",
    "get_source_runs",
    "get_run_stages",
    "get_quota_status",
    "list_notifications",
}


async def test_mcp_discovery_exposes_a_read_only_tool_catalog(open_mcp_session):
    request, _ = await open_mcp_session()
    tools = (await request("tools/list", {}))["result"]["tools"]
    assert {tool["name"] for tool in tools} == EXPECTED_TOOLS
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"].get("additionalProperties") is False
        assert tool["annotations"]["readOnlyHint"] is True


async def test_mcp_findings_query_matches_rest_filter_and_is_redacted(open_mcp_session, api_client, login_as):
    request, _ = await open_mcp_session()
    args = {"username": USERNAME, "limit": 1}
    rest = await api_client.get("/api/v1/findings", params=args, headers=await login_as("viewer"))
    assert rest.status_code == 200

    reply = tool_result(await request("tools/call", {"name": "list_findings", "arguments": args}))
    assert reply["total"] == rest.json()["total"] == 1
    finding, = reply["items"]
    assert finding["id"] == rest.json()["items"][0]["id"]
    assert finding["username"] == USERNAME
    assert finding["password_masked"] == "Ult***********"
    assert not {"password", "password_encrypted", "password_sha256_prefix"} & finding.keys()

    args["username"] = "absent-fixture@monitored.example"
    empty = tool_result(await request("tools/call", {"name": "list_findings", "arguments": args}))
    assert empty["items"] == []
    assert empty["total"] == 0


async def test_mcp_account_query_matches_rest_identity(open_mcp_session, api_client, login_as):
    request, _ = await open_mcp_session()
    rest = await api_client.get("/api/v1/accounts", headers=await login_as("viewer"))
    assert rest.status_code == 200
    reply = tool_result(await request("tools/call", {
        "name": "list_accounts", "arguments": {"search": USERNAME},
    }))
    assert reply["total"] == 1
    account, = reply["items"]
    assert account["id"] == rest.json()["items"][0]["id"]
    assert account["display_username"] == USERNAME
    assert account["finding_count"] == 1


@pytest.mark.parametrize(
    "name, arguments",
    [("reveal_password", {}), ("list_findings", {"limit": 0}), ("list_findings", {"include_deleted": True})],
)
async def test_mcp_refuses_unsupported_or_invalid_tool_calls(open_mcp_session, name, arguments):
    request, _ = await open_mcp_session()
    reply = await request("tools/call", {"name": name, "arguments": arguments})
    assert "error" in reply or reply["result"].get("isError") is True


async def test_mcp_followup_requires_authentication_even_with_session_id(mcp_client, open_mcp_session):
    _, headers = await open_mcp_session()
    # Preserve the negotiated transport headers to test the authorization check on its own.
    headers = {key: value for key, value in headers.items() if key != "Authorization"}
    response = await post(mcp_client, headers, rpc_body("tools/list", {}, 2))
    assert response.status_code in {401, 403}


async def test_mcp_rejects_browser_jwt_and_non_read_api_keys(mcp_client, api_client, login_as):
    admin_jwt = await login_as("admin")
    jwt_reply = await post(mcp_client, admin_jwt, rpc_body("initialize", INIT, 1))
    assert jwt_reply.status_code in {401, 403}

    exports_key = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_jwt,
        json={"name": "exports-only", "scopes": ["exports:read"]},
    )
    assert exports_key.status_code == 201
    denied = await post(
        mcp_client,
        {"Authorization": f"Bearer {exports_key.json()['api_key']}"},
        rpc_body("initialize", INIT, 1),
    )
    assert denied.status_code == 403


async def test_mcp_allows_same_host_origin_and_enforces_accounts_only_scope(
    mcp_client, api_client, login_as,
):
    admin_jwt = await login_as("admin")
    acc_key = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_jwt,
        json={"name": "accounts-only-mcp", "scopes": ["accounts:read"]},
    )
    assert acc_key.status_code == 201
    headers = {
        "Authorization": f"Bearer {acc_key.json()['api_key']}",
        "Origin": "http://localhost",
    }

    init_resp = await post(mcp_client, headers, rpc_body("initialize", INIT, 1))
    init = rpc_response(init_resp, 1)["result"]
    headers["MCP-Protocol-Version"] = init["protocolVersion"]
    assert (await post(mcp_client, headers, rpc_body("notifications/initialized", {}))).status_code == 202

    # accounts:read allows list_accounts
    ok = tool_result(
        rpc_response(
            await post(mcp_client, headers, rpc_body("tools/call", {"name": "list_accounts", "arguments": {}}, 2)),
            2,
        )
    )
    assert ok["total"] >= 1

    # accounts:read alone cannot call findings/ops tools
    denied = rpc_response(
        await post(mcp_client, headers, rpc_body("tools/call", {"name": "list_findings", "arguments": {}}, 3)),
        3,
    )
    assert "error" in denied or denied["result"].get("isError") is True


async def test_mcp_ops_tools_redaction_and_audit(
    open_mcp_session, api_client, api_app, login_as,
):
    from app.db.models import Notification, PipelineRun, RunStage, Source

    admin_jwt = await login_as("admin")
    async with api_app.state.session_factory() as session:
        src = Source(
            name="mcp-tg-fixture",
            kind="telegram_channel",
            enabled=True,
            config={"channel": "@example_channel_1", "api_hash": "TopSecretHash999"},
            checkpoint={"seen": [10, 11], "last_run": "2026-12-14 02:00:00"},
        )
        session.add(src)
        await session.flush()
        run = PipelineRun(
            source_id=src.id,
            trigger="manual",
            status="failed",
            metrics={"fetched": 2, "sample": [{"password": PASSWORD}]},
            error_summary="Raw secret error summary",
        )
        session.add(run)
        await session.flush()
        session.add(
            RunStage(
                run_id=run.id,
                stage="fetch",
                status="failed",
                metrics={"artifacts": 1, "raw": "UNTRUSTED_RAW"},
                log_excerpt="RAW_LOG_EXCERPT_LEAK",
            )
        )
        session.add(
            Notification(
                level="critical",
                title="New P1 candidate: alice@monitored.example",
                body="RAW_BODY_SENTINEL",
            )
        )
        await session.commit()
        run_id = str(run.id)

    request, _ = await open_mcp_session()

    summary = tool_result(await request("tools/call", {"name": "get_system_summary", "arguments": {}}))
    assert summary["findings_total"] >= 1

    sources = tool_result(await request("tools/call", {"name": "list_sources", "arguments": {}}))
    assert any(s["name"] == "mcp-tg-fixture" and s["seen_count"] == 2 for s in sources["sources"])
    assert "TopSecretHash999" not in json.dumps(sources)

    breakdown = tool_result(await request("tools/call", {"name": "get_findings_breakdown", "arguments": {}}))
    assert breakdown["total"] >= 1

    runs = tool_result(await request("tools/call", {"name": "get_source_runs", "arguments": {"status": "failed"}}))
    assert runs["runs"][0]["source_name"] == "mcp-tg-fixture"
    assert runs["runs"][0]["metrics"] == {"fetched": 2}
    assert "Raw secret error summary" not in json.dumps(runs)

    stages = tool_result(await request("tools/call", {"name": "get_run_stages", "arguments": {"run_id": run_id}}))
    assert stages["stages"][0]["metrics"] == {"artifacts": 1}
    assert "RAW_LOG_EXCERPT_LEAK" not in json.dumps(stages)

    quotas = tool_result(await request("tools/call", {"name": "get_quota_status", "arguments": {}}))
    assert any(q["source_name"] == "mcp-tg-fixture" for q in quotas["quotas"])

    notifs = tool_result(await request("tools/call", {"name": "list_notifications", "arguments": {}}))
    assert any("New P1 candidate" in n["title"] for n in notifs["notifications"])
    assert "RAW_BODY_SENTINEL" not in json.dumps(notifs)

    audit = (await api_client.get("/api/v1/audit", headers=admin_jwt)).json()["items"]
    mcp_tools_audited = {e["diff"]["tool"] for e in audit if e["action"] == "mcp.tool"}
    assert {
        "get_system_summary",
        "list_sources",
        "get_findings_breakdown",
        "get_source_runs",
        "get_run_stages",
        "get_quota_status",
        "list_notifications",
    }.issubset(mcp_tools_audited)


async def test_mcp_enforces_per_key_rate_limit(mcp_client, api_app, reader_key):
    from app.services.export_service import SlidingWindowRateLimiter

    api_app.state.mcp_rate_limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    r1 = await post(mcp_client, reader_key, rpc_body("initialize", INIT, 1))
    r2 = await post(mcp_client, reader_key, rpc_body("initialize", INIT, 2))
    r3 = await post(mcp_client, reader_key, rpc_body("initialize", INIT, 3))
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429


async def test_mcp_instructions_and_tool_results_mark_untrusted_data(mcp_client, reader_key, open_mcp_session):
    init_reply = rpc_response(await post(mcp_client, reader_key, rpc_body("initialize", INIT, 1)), 1)["result"]
    instructions = init_reply.get("instructions", "").lower()
    assert "untrusted" in instructions
    assert "never" in instructions and "instruction" in instructions

    request, _ = await open_mcp_session()
    findings = tool_result(await request("tools/call", {"name": "list_findings", "arguments": {"limit": 1}}))
    assert findings["_data_classification"] == "untrusted_scraped_data"
    assert "untrusted" in findings["_notice"].lower()
    assert findings["total"] >= 1

    accounts = tool_result(await request("tools/call", {"name": "list_accounts", "arguments": {"limit": 1}}))
    assert accounts["_data_classification"] == "untrusted_scraped_data"
    assert "untrusted" in accounts["_notice"].lower()


async def test_mcp_enforces_pre_auth_ip_rate_limit_before_db_lookup(mcp_client, api_app):
    from app.services.export_service import SlidingWindowRateLimiter

    api_app.state.mcp_ip_rate_limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    db_calls = 0
    real_factory = api_app.state.session_factory

    def counting_factory():
        nonlocal db_calls
        db_calls += 1
        return real_factory()

    api_app.state.session_factory = counting_factory

    r1 = await post(mcp_client, {"Authorization": "Bearer dwmon_invalid_probe_one_111111"}, rpc_body("initialize", INIT, 1))
    r2 = await post(mcp_client, {"Authorization": "Bearer dwmon_invalid_probe_two_222222"}, rpc_body("initialize", INIT, 2))
    r3 = await post(mcp_client, {"Authorization": "Bearer dwmon_invalid_probe_three_3333"}, rpc_body("initialize", INIT, 3))
    assert r1.status_code == 401
    assert r2.status_code == 401
    assert r3.status_code == 429
    assert "retry-after" in r3.headers
    assert db_calls == 2


async def test_mcp_caches_negative_api_key_lookups(mcp_client, api_app):
    db_calls = 0
    real_factory = api_app.state.session_factory

    def counting_factory():
        nonlocal db_calls
        db_calls += 1
        return real_factory()

    api_app.state.session_factory = counting_factory
    bad = {"Authorization": "Bearer dwmon_cached_invalid_key_abcdef0123456789"}

    r1 = await post(mcp_client, bad, rpc_body("initialize", INIT, 1))
    r2 = await post(mcp_client, bad, rpc_body("initialize", INIT, 2))
    assert r1.status_code == 401
    assert r2.status_code == 401
    assert db_calls == 1


async def test_mcp_get_stream_enforces_concurrency_cap_and_lifetime_timeout(mcp_client, api_client, api_app, login_as):
    from uuid import UUID

    from app.api.run_logs import RunLogStreamLimiter

    admin_jwt = await login_as("admin")
    created = await api_client.post(
        "/api/v1/auth/api-keys",
        headers=admin_jwt,
        json={"name": "mcp-stream-test", "scopes": ["findings:read"]},
    )
    assert created.status_code == 201
    key_id = UUID(created.json()["id"])
    headers = {"Authorization": f"Bearer {created.json()['api_key']}", "Accept": "text/event-stream"}

    limiter = RunLogStreamLimiter(max_per_user=1, max_total=2)
    api_app.state.mcp_stream_limiter = limiter
    with limiter.slot(key_id) as acquired:
        assert acquired is True
        denied = await mcp_client.get(MCP, headers=headers)
        assert denied.status_code == 429

    # Lifetime timeout terminates a hanging GET /mcp stream cleanly and releases the slot.
    mcp_route = next(r for r in api_app.router.routes if getattr(r, "path", None) == "/mcp")
    mcp_asgi = mcp_route.endpoint

    async def hanging_stream(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream")],
            }
        )
        await send({"type": "http.response.body", "body": b": keepalive\n\n", "more_body": True})
        await asyncio.sleep(60)

    mcp_asgi._inner = hanging_stream
    api_app.state.mcp_stream_lifetime_seconds = 0.05

    async with asyncio.timeout(2):
        resp = await mcp_client.get(MCP, headers=headers)
    assert resp.status_code == 200
    assert ": keepalive" in resp.text
    # Slot must have been released on timeout.
    with limiter.slot(key_id) as reacquired:
        assert reacquired is True


