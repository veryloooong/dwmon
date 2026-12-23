import json
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

import httpx

from app.publishers.mappers import FindingEventDTO, RunEventDTO, get_event_mapper
from app.security.ssrf import make_pinned_async_client, validate_outbound_url_syntax

FINDINGS_STREAM = "dwmon:events:findings"
RUNS_STREAM = "dwmon:events:runs"


def _safe_host_port(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return host
    return f"{host}:{port}" if port is not None else host


class OutputDeliveryError(Exception):
    """Wraps an output sink failure with non-sensitive sink and host:port metadata."""

    def __init__(
        self,
        sink: Literal["webhook", "redis"],
        target: str | None,
        cause: Exception,
    ) -> None:
        self.sink = sink
        self.target = target
        self.cause = cause
        super().__init__(f"{sink} delivery failed")


class EventPublisher(Protocol):
    async def publish_finding(
        self, event_type: str, dto: FindingEventDTO, output_settings: dict[str, Any]
    ) -> None: ...

    async def publish_run(self, dto: RunEventDTO, output_settings: dict[str, Any]) -> None: ...


class RedisStreamPublisher:
    """Publish serialized JSON events onto Redis Streams (`XADD`)."""

    def __init__(self, redis_client: Any, maxlen: int = 50_000) -> None:
        self._redis = redis_client
        self._maxlen = maxlen

    async def publish(self, stream: str, payload: dict[str, Any]) -> None:
        await self._redis.xadd(
            stream,
            {"event_type": str(payload.get("event_type") or payload.get("type_name") or "event"), "payload": json.dumps(payload)},
            maxlen=self._maxlen,
        )


class WebhookPublisher:
    """Deliver JSON event payloads to a configured HTTP Webhook / Splunk HEC URL."""

    def __init__(self, http_client: httpx.AsyncClient | None = None) -> None:
        self._client = http_client

    async def publish(self, url: str, payload: dict[str, Any]) -> None:
        safe_url = validate_outbound_url_syntax(url, require_https=True)
        if self._client is not None:
            resp = await self._client.post(safe_url, json=payload, timeout=15.0)
            resp.raise_for_status()
            return
        async with make_pinned_async_client(timeout=15.0) as client:
            resp = await client.post(safe_url, json=payload)
            resp.raise_for_status()


class CompositePublisher:
    """Route events to Redis Streams and/or HTTP Webhooks based on `scope_rules.output_settings`."""

    def __init__(
        self,
        redis_publisher: RedisStreamPublisher | None = None,
        webhook_publisher: WebhookPublisher | None = None,
    ) -> None:
        self._redis = redis_publisher
        self._webhook = webhook_publisher or WebhookPublisher()

    async def publish_finding(
        self, event_type: str, dto: FindingEventDTO, output_settings: dict[str, Any]
    ) -> None:
        mapper = get_event_mapper(output_settings.get("event_schema"))
        payload = mapper.map_finding(event_type, dto)
        await self._dispatch(FINDINGS_STREAM, payload, output_settings)

    async def publish_run(self, dto: RunEventDTO, output_settings: dict[str, Any]) -> None:
        mapper = get_event_mapper(output_settings.get("event_schema"))
        payload = mapper.map_run(dto)
        await self._dispatch(RUNS_STREAM, payload, output_settings)

    async def _dispatch(self, stream: str, payload: dict[str, Any], output_settings: dict[str, Any]) -> None:
        errors: list[Exception] = []
        if output_settings.get("redis_streams_enabled", True) and self._redis is not None:
            try:
                await self._redis.publish(stream, payload)
            except Exception as exc:
                errors.append(OutputDeliveryError("redis", None, exc))
        webhook_url = output_settings.get("webhook_url")
        if output_settings.get("webhook_enabled", False) and webhook_url:
            raw_url = str(webhook_url)
            try:
                await self._webhook.publish(raw_url, payload)
            except Exception as exc:
                errors.append(OutputDeliveryError("webhook", _safe_host_port(raw_url), exc))
        if errors:
            raise ExceptionGroup("Output delivery failed", errors)
