import os
from ipaddress import IPv6Address
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.main import create_app


def _fixture_address() -> str:
    return str(IPv6Address(f"2001:db8::{uuid4().hex[:4]}:{uuid4().hex[:4]}:{uuid4().hex[:4]}"))


@pytest.fixture
async def login_redis():
    url = os.getenv("DWMON_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set DWMON_TEST_REDIS_URL to exercise Redis login throttling")
    async with Redis.from_url(url) as client:
        yield client


@pytest.mark.parametrize("same_username, limit", [(True, 5), (False, 30)])
async def test_login_limit_is_shared_across_api_instances(api_app, login_redis, same_username, limit):
    apps = [create_app(api_app.state.settings, api_app.state.session_factory, login_redis) for _ in range(2)]
    proxy = "192.0.2.10"
    peer = _fixture_address()
    clients = [
        ASGITransport(app=ProxyHeadersMiddleware(app, trusted_hosts=[proxy]), client=(peer, 12345))
        for app in apps
    ]

    async with (
        AsyncClient(transport=clients[0], base_url="http://test") as first,
        AsyncClient(transport=clients[1], base_url="http://test") as second,
    ):
        for i in range(limit):
            username = "fixture-user" if same_username else f"fixture-user-{i}"
            response = await first.post(
                "/api/v1/auth/login", json={"username": username, "password": "synthetic-test-input"}
            )
            assert response.status_code == 401

        username = "FIXTURE-user" if same_username else "fixture-user-next"
        response = await second.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "synthetic-test-input"},
            headers={"X-Forwarded-For": _fixture_address()},
        )
        assert response.status_code == 429
        assert 1 <= int(response.headers["Retry-After"]) <= 60

    forwarded = ASGITransport(
        app=ProxyHeadersMiddleware(apps[1], trusted_hosts=[proxy]), client=(proxy, 12345)
    )
    async with AsyncClient(transport=forwarded, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "synthetic-test-input"},
            headers={"X-Forwarded-For": peer},
        )
        assert response.status_code == 429
