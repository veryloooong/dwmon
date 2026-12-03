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


async def test_mcp_discovery_exposes_a_read_only_tool_catalog(open_mcp_session):
    request, _ = await open_mcp_session()
    tools = (await request("tools/list", {}))["result"]["tools"]
    assert {tool["name"] for tool in tools} == {"list_findings", "list_accounts"}
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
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
