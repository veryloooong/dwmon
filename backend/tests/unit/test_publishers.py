import json
from datetime import UTC, date, datetime
from uuid import uuid4

import httpx
import pytest

from app.publishers.mappers import DwmonEventMapper, EcsEventMapper, OcsfEventMapper
from app.publishers.sinks import (
    CompositePublisher,
    FindingEventDTO,
    RedisStreamPublisher,
    RunEventDTO,
    WebhookPublisher,
)


def _sample_finding_dto() -> FindingEventDTO:
    return FindingEventDTO(
        id=uuid4(),
        account_id=uuid4(),
        run_id=uuid4(),
        domain="identity.monitored.example",
        login_host="identity.monitored.example",
        source_url="https://identity.monitored.example/adfs/ls",
        username="alice@monitored.example",
        email_domain="monitored.example",
        identity_class="company_email",
        password_status="leaked",
        password_masked="Ult***********",
        hibp_pwned_count=342,
        occurred_date=date(2026, 11, 30),
        retrieved_at=datetime(2026, 12, 2, 5, 1, 4, tzinfo=UTC),
        source_label="Secretline: ulp dump",
        raw_source_file="[10.000.065]_[Free]_[Url:Login:Pass].txt",
        verification_status="unverified",
        severity="p1_candidate",
        admin_notes=None,
    )


def test_event_mappers_never_emit_plaintext_and_support_schemas() -> None:
    dto = _sample_finding_dto()

    dwmon_payload = DwmonEventMapper().map_finding("dwmon.finding.created", dto)
    assert dwmon_payload["schema_version"] == "1.0"
    assert dwmon_payload["finding"]["password_masked"] == "Ult***********"
    assert "password_length" not in dwmon_payload["finding"]
    assert "password_encrypted" not in dwmon_payload["finding"]
    assert "UltraSecret99!" not in json.dumps(dwmon_payload)

    ecs_payload = EcsEventMapper().map_finding("dwmon.finding.created", dto)
    assert ecs_payload["ecs"]["version"] == "8.11"
    assert ecs_payload["user"]["email"] == "alice@monitored.example"
    assert ecs_payload["dwmon"]["password_masked"] == "Ult***********"
    assert "password_length" not in ecs_payload["dwmon"]

    ocsf_payload = OcsfEventMapper().map_finding("dwmon.finding.created", dto)
    assert ocsf_payload["class_uid"] == 2004
    assert ocsf_payload["finding_info"]["title"].startswith("Exposed credential")
    assert ocsf_payload["unmapped"]["password_masked"] == "Ult***********"
    assert "password_length" not in ocsf_payload["unmapped"]


class _FakeRedis:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    async def xadd(self, stream: str, fields: dict, maxlen: int | None = None) -> str:
        self.calls.append((stream, fields))
        return "1-0"


async def test_composite_publisher_respects_output_toggles() -> None:
    redis = _FakeRedis()
    webhook_requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        webhook_requests.append(json.loads(request.content.decode()))
        return httpx.Response(202, json={"ok": True})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    pub = CompositePublisher(
        redis_publisher=RedisStreamPublisher(redis),
        webhook_publisher=WebhookPublisher(http_client),
    )

    dto = _sample_finding_dto()
    run_dto = RunEventDTO(
        run_id=dto.run_id,
        source_name="secretline",
        status="succeeded",
        metrics={"new_rows": 1},
    )

    await pub.publish_finding(
        "dwmon.finding.created",
        dto,
        {
            "redis_streams_enabled": True,
            "webhook_enabled": True,
            "webhook_url": "https://siem.example.invalid/hec",
            "event_schema": "ecs",
        },
    )
    # Leave the webhook URL configured so the disabled toggle alone suppresses delivery.
    await pub.publish_run(
        run_dto,
        {
            "redis_streams_enabled": True,
            "webhook_enabled": False,
            "webhook_url": "https://siem.example.invalid/hec",
            "event_schema": "dwmon",
        },
    )
    await http_client.aclose()

    assert len(redis.calls) == 2
    assert redis.calls[0][0] == "dwmon:events:findings"
    assert redis.calls[1][0] == "dwmon:events:runs"
    assert len(webhook_requests) == 1
    assert webhook_requests[0]["ecs"]["version"] == "8.11"


async def test_webhook_surfaces_failed_delivery() -> None:
    def receive(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url == "https://siem.example.invalid/events"
        assert json.loads(request.content) == {"event_type": "synthetic.delivery"}
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as client:
        with pytest.raises(httpx.HTTPStatusError) as failure:
            await WebhookPublisher(client).publish(
                "https://siem.example.invalid/events", {"event_type": "synthetic.delivery"}
            )
    assert failure.value.response.status_code == 503
