import fcntl
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient, MockTransport, Response
from telethon.tl.types import PeerChannel

from app.collectors.telegram_channel import TelegramChannelCollector
from app.config import Settings
from app.db.models import Base
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role
from app.enrichers.hibp import HibpRangeEnricher
from app.main import create_app
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.services.auth_service import AuthService


class _FakeRedis:
    def __init__(self) -> None:
        self.streams: list[tuple[str, dict]] = []

    async def eval(self, _script: str, _numkeys: int, *_args: str | int) -> int:
        return 0

    async def xadd(self, stream: str, fields: dict, maxlen: int | None = None) -> str:
        self.streams.append((stream, fields))
        return "1-0"


@pytest.fixture
async def phase2_client(tmp_path: Path, monkeypatch):
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    (tmp_path / "tg.session").write_bytes(b"sqlite")
    (tmp_path / "tg2.session").write_bytes(b"sqlite")
    settings = Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        dwmon_encryption_key=Fernet.generate_key().decode(),
        dwmon_jwt_secret=token_hex(32),
        artifact_dir=str(tmp_path / "artifacts"),
        scratch_dir=str(tmp_path / "scratch"),
        tg_api_id=12345,
        tg_api_hash="test_hash",
        tg_session_path=str(tmp_path / "tg"),
    )
    fake_redis = _FakeRedis()
    app = create_app(settings=settings, session_factory=factory, redis_client=fake_redis)

    class _FakeTgClient:
        def __init__(self, session_name):
            self.session_name = session_name

        async def connect(self) -> None:
            return None

        async def is_user_authorized(self) -> bool:
            return True

        async def get_entity(self, target):
            if target == "@missing_fixture" or (target == "@tg2_fixture" and self.session_name != "tg2"):
                raise ValueError("Fixture channel is inaccessible")
            if isinstance(target, PeerChannel):
                raise ValueError("Channel is missing from the local cache")
            return SimpleNamespace(id=1000000001, username="example_channel_1")

        async def iter_dialogs(self):
            if self.session_name == "tg2":
                yield SimpleNamespace(id=-1001000000001, entity=SimpleNamespace(id=1000000001, username=None))

        async def iter_messages(self, _entity, offset_date=None):
            if False:
                yield None

        async def disconnect(self) -> None:
            return None

    app.state.collector_registry.register(
        TelegramChannelCollector(client_factory=lambda s, _i, _h: _FakeTgClient(Path(s).name), settings=settings)
    )

    async with factory() as session:
        auth = AuthService(
            users=SqlAlchemyUserRepository(session),
            api_keys=SqlAlchemyApiKeyRepository(session),
            hasher=PasswordHasher(),
            jwt_provider=JwtTokenProvider(settings.dwmon_jwt_secret),
        )
        await auth.create_user("admin", "AdminPass123!", Role.ADMIN)
        await session.commit()

    try:
        async with (
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,
            AsyncClient(transport=MockTransport(lambda request: Response(200, text=""))) as hibp_client,
        ):
            monkeypatch.setattr("app.api.pipeline_routers.HibpRangeEnricher", lambda: HibpRangeEnricher(hibp_client))
            yield client, fake_redis
    finally:
        await engine.dispose()


@pytest.mark.parametrize("channel", ["@tg2_fixture", "1000000001"])
@pytest.mark.parametrize(("session_name", "status"), [("auto", 201), ("tg", 422), ("tg2", 201)])
async def test_source_creation_checks_channel_access_on_the_selected_session(phase2_client, channel, session_name, status):
    client, _ = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    created = await client.post("/api/v1/sources", json={
        "name": "session-check", "kind": "telegram_channel",
        "config": {"channel": channel, "session_name": session_name},
    }, headers=headers)
    assert created.status_code == status
    if status == 201:
        assert (await client.get("/api/v1/runs", headers=headers)).json()["total"] == 0
        preview = await client.post(f"/api/v1/sources/{created.json()['id']}/test", headers=headers)
        assert preview.json()["status"] == "succeeded"
    else:
        assert "channel" in created.json()["detail"].lower()
        assert (await client.get("/api/v1/sources", headers=headers)).json() == []


async def test_source_update_checks_channel_binding_before_enabling_or_switching(phase2_client):
    client, _ = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    payload = {"channel": "@tg2_fixture", "session_name": "tg"}
    created = await client.post("/api/v1/sources", json={
        "name": "binding-check", "kind": "telegram_channel", "enabled": False, "config": payload,
    }, headers=headers)
    assert created.status_code == 201
    path = f"/api/v1/sources/{created.json()['id']}"
    assert (await client.patch(path, json={"enabled": True}, headers=headers)).status_code == 422
    updated = await client.patch(path, json={
        "enabled": True, "config": {**payload, "session_name": "tg2"},
    }, headers=headers)
    assert updated.status_code == 200
    assert (await client.patch(path, json={"config": payload}, headers=headers)).status_code == 422
    assert (await client.patch(path, json={
        "config": {"channel": "@missing_fixture", "session_name": "tg2"},
    }, headers=headers)).status_code == 422
    (saved,) = (await client.get("/api/v1/sources", headers=headers)).json()
    assert saved["enabled"] is True
    assert saved["config"] == {**payload, "session_name": "tg2"}


async def test_dry_run_explains_missing_telegram_channel_access(phase2_client):
    client, _ = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    created = await client.post("/api/v1/sources", json={
        "name": "unavailable-channel", "kind": "telegram_channel", "enabled": False,
        "config": {"channel": "@missing_fixture", "session_name": "tg2"},
    }, headers=headers)
    preview = await client.post(f"/api/v1/sources/{created.json()['id']}/test", headers=headers)
    assert preview.status_code == 200
    assert preview.json()["status"] == "failed"
    assert "cannot access the channel" in preview.json()["error_summary"]


async def test_source_creation_returns_a_retryable_error_for_a_busy_session(phase2_client, tmp_path, monkeypatch):
    monkeypatch.setattr("app.collectors.telegram_channel._VALIDATION_LOCK_TIMEOUT", 0.01, raising=False)
    client, _ = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    with (tmp_path / "tg2.lock").open("wb") as held_lock:
        fcntl.flock(held_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        created = await client.post("/api/v1/sources", json={
            "name": "busy-session", "kind": "telegram_channel",
            "config": {"channel": "@tg2_fixture", "session_name": "tg2"},
        }, headers=headers)
    assert created.status_code == 503
    assert "busy" in created.json()["detail"].lower()


async def test_sources_runs_notifications_and_oathnet_upload(phase2_client) -> None:
    client, fake_redis = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Register a Telegram source that uses the fixture's fake client.
    created = await client.post(
        "/api/v1/sources",
        json={
            "name": "telegram-example_ch1",
            "kind": "telegram_channel",
            "enabled": True,
            "cron_expr": "0 5 * * *",
            "catch_up": True,
            "config": {"channel": "@example_channel_1", "max_gb": 4},
        },
        headers=headers,
    )
    assert created.status_code == 201
    src_id = created.json()["id"]

    # Dry-run test source
    dry = await client.post(f"/api/v1/sources/{src_id}/test", headers=headers)
    assert dry.status_code == 200
    assert dry.json()["status"] == "succeeded"

    # Upload an OathNet HTML fixture via POST /api/v1/uploads/oathnet-html
    oathnet_html = """
    <html><body>
      <div data-stealer-results>
        <div data-log-index="0">
          STEALER LOG 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          <h3><a href="https://identity.monitored.example/adfs/ls">ADFS</a></h3>
          <div class="group/field">Subdomain|identity.monitored.example</div>
          <div class="group/field">Username|alice@monitored.example</div>
          <div class="group/field">Password|OathNetSecret99!</div>
        </div>
      </div>
    </body></html>
    """
    up = await client.post(
        "/api/v1/uploads/oathnet-html",
        files={"file": ("oathnet_identity.html", oathnet_html.encode("utf-8"), "text/html")},
        headers=headers,
    )
    assert up.status_code == 200
    run_id = up.json()["id"]
    assert up.json()["status"] == "succeeded"
    assert up.json()["metrics"]["new_rows"] == 1

    # Check stages
    stages = await client.get(f"/api/v1/runs/{run_id}/stages", headers=headers)
    assert stages.status_code == 200
    assert [s["stage"] for s in stages.json()] == ["fetch", "process", "ingest", "output"]

    # An unverified manual upload stays in the workbench.
    notifs = await client.get("/api/v1/notifications?unread_only=true", headers=headers)
    assert notifs.status_code == 200
    assert notifs.json()["total"] == 0
    assert fake_redis.streams == []

    findings = await client.get("/api/v1/findings", headers=headers)
    assert findings.json()["items"][0]["legacy_metadata"]["uploaded_by"] == "admin"

    audit = await client.get("/api/v1/audit", headers=headers)
    upload_event, = [event for event in audit.json()["items"] if event["action"] == "oathnet_html.upload"]
    assert upload_event["actor"] == "admin"
    assert upload_event["target_id"] == run_id
    assert upload_event["diff"] == {
        "filename": "oathnet_identity.html",
        "sha256": sha256(oathnet_html.encode()).hexdigest(),
        "size_bytes": len(oathnet_html.encode()),
    }


@pytest.mark.parametrize(
    ("content", "expected_status"),
    [(b"<html>Unrelated HTML</html>", 422), (b"x" * (1024 * 1024 + 1), 413)],
)
async def test_oathnet_rejects_invalid_and_oversized_uploads(phase2_client, content, expected_status):
    client, fake_redis = phase2_client
    login = await client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    request = client.build_request(
        "POST", "/api/v1/uploads/oathnet-html", headers=headers,
        files={"file": ("sample.html", content, "text/html")},
    )
    request.headers.pop("Content-Length")
    response = await client.send(request)
    assert response.status_code == expected_status
    assert (await client.get("/api/v1/runs", headers=headers)).json()["total"] == 0
    assert fake_redis.streams == []


@pytest.fixture
async def pipeline_source(api_app, api_client, login_as, monkeypatch, tmp_path):
    from app.collectors.base import CollectorResult, FetchArtifact, RawObservation

    class FixtureSource:
        kind = "telegram_channel"
        unavailable = False

        def __init__(self):
            self.logs = ["Fixture fetched"]
            self.observations = [
                RawObservation(
                    domain="identity.monitored.example",
                    username="pipeline-fixture@monitored.example",
                    password="SyntheticPipeline99!",
                    source_label="Synthetic pipeline fixture",
                ),
            ]

        async def collect(self, config, checkpoint, dry_run=False, *, scope):
            if self.unavailable:
                raise RuntimeError("Synthetic source outage")
            return CollectorResult(
                observations=self.observations,
                artifacts=[FetchArtifact(filename="fixture.txt", content=b"synthetic artifact")],
                updated_checkpoint={"cursor": "fixture-message-1"},
                logs=self.logs,
            )

    collector = FixtureSource()
    api_app.state.collector_registry.register(collector)
    api_app.state.redis_client = redis = _FakeRedis()
    api_app.state.settings.artifact_dir = str(tmp_path / "artifacts")
    enrichment_requests = []

    def hibp_response(request):
        enrichment_requests.append(request)
        return Response(200, text="")

    async with AsyncClient(transport=MockTransport(hibp_response)) as hibp_client:
        monkeypatch.setattr("app.api.pipeline_routers.HibpRangeEnricher", lambda: HibpRangeEnricher(hibp_client))
        headers = await login_as("admin")
        response = await api_client.post(
            "/api/v1/sources", headers=headers,
            json={"name": "pipeline-fixture", "kind": "telegram_channel"},
        )
        assert response.status_code == 201
        yield response.json()["id"], headers, collector, redis, enrichment_requests


async def test_fetch_excerpt_bounds_collector_log_output(api_client, pipeline_source):
    source_id, headers, collector, _, _ = pipeline_source
    collector.logs = ["initial summary", "x" * 20_000, "final line"]
    dry = await api_client.post(f"/api/v1/sources/{source_id}/test", headers=headers)
    assert dry.json()["status"] == "succeeded"
    stages = await api_client.get(f"/api/v1/runs/{dry.json()['id']}/stages", headers=headers)
    excerpt = next(stage["log_excerpt"] for stage in stages.json() if stage["stage"] == "fetch")
    assert excerpt.startswith("initial summary\n")
    assert len(excerpt) <= 8192
    assert excerpt.endswith("[log excerpt truncated]")


async def test_dry_run_preserves_source_checkpoint_and_skips_side_effects(api_client, pipeline_source, tmp_path):
    source_id, headers, _, redis, enrichment_requests = pipeline_source
    dry = await api_client.post(f"/api/v1/sources/{source_id}/test", headers=headers)
    assert dry.status_code == 200
    assert dry.json()["status"] == "succeeded"
    # Confirm the collector returned data before checking that the dry run left no side effects.
    assert dry.json()["metrics"]["fetched"] == 1

    sources = await api_client.get("/api/v1/sources", headers=headers)
    assert sources.json()[0]["checkpoint"] == {}
    findings = await api_client.get("/api/v1/findings?username=pipeline-fixture", headers=headers)
    assert findings.json()["total"] == 0
    notifications = await api_client.get("/api/v1/notifications", headers=headers)
    assert notifications.json()["total"] == 0
    assert not (tmp_path / "artifacts").exists()
    assert not enrichment_requests
    assert not redis.streams


@pytest.mark.phase3_pending
async def test_source_dry_run_exposes_a_redacted_sample_with_stage_records(api_client, pipeline_source):
    source_id, headers, _, _, _ = pipeline_source
    dry = await api_client.post(f"/api/v1/sources/{source_id}/test", headers=headers)
    assert dry.status_code == 200
    run = dry.json()

    stages = await api_client.get(f"/api/v1/runs/{run['id']}/stages", headers=headers)
    assert stages.status_code == 200
    assert [stage["stage"] for stage in stages.json()] == ["fetch", "process", "ingest", "output"]
    assert run["metrics"]["new_rows"] == 0
    assert "SyntheticPipeline99!" not in dry.text + stages.text
    assert run["metrics"].get("sample") == [
        {
            "domain": "identity.monitored.example",
            "username": "pipeline-fixture@monitored.example",
            "password_masked": "Syn*****************",
        },
    ]


async def test_dry_run_sample_caps_accepted_records_and_excludes_rejected_records(api_client, pipeline_source):
    source_id, headers, collector, _, _ = pipeline_source
    template, = collector.observations
    # Put the rejected record first to catch a cap applied before filtering.
    collector.observations = [
        replace(template, domain="falsematch1.example", username="excluded@falsematch1.example"),
        *(replace(template, username=f"sample-{index}@monitored.example") for index in range(25)),
    ]

    response = await api_client.post(f"/api/v1/sources/{source_id}/test", headers=headers)
    assert response.status_code == 200
    metrics = response.json()["metrics"]
    assert (metrics["fetched"], metrics["rejected"], metrics["new_rows"]) == (26, 1, 0)
    sample = metrics["sample"]
    assert len(sample) == 20
    assert "excluded@falsematch1.example" not in response.text
    assert "SyntheticPipeline99!" not in response.text
    assert all(set(row) == {"domain", "username", "password_masked"} for row in sample)
    assert all(row["password_masked"] == "Syn*****************" for row in sample)


async def test_repeated_ingest_deduplicates_finding_and_enrichment(api_client, pipeline_source):
    source_id, headers, _, redis, enrichment_requests = pipeline_source
    # The fixture deliberately returns the same observation after the checkpoint advances.
    for new_rows, dupes in [(1, 0), (0, 1)]:
        run = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=headers)
        assert run.status_code == 200
        assert run.json()["status"] == "succeeded"
        metrics = run.json()["metrics"]
        assert (metrics["new_rows"], metrics["dupes"]) == (new_rows, dupes)

    sources = await api_client.get("/api/v1/sources", headers=headers)
    assert sources.json()[0]["checkpoint"] == {"cursor": "fixture-message-1"}
    findings = await api_client.get("/api/v1/findings?username=pipeline-fixture", headers=headers)
    assert findings.json()["total"] == 1
    account = await api_client.get(f"/api/v1/accounts/{findings.json()['items'][0]['account_id']}", headers=headers)
    assert account.json()["account"]["finding_count"] == 1
    notifications = await api_client.get("/api/v1/notifications", headers=headers)
    assert notifications.json()["total"] == 1
    assert len(enrichment_requests) == 1
    assert [stream for stream, _ in redis.streams].count("dwmon:events:findings") == 1

    for serialized in (findings.text, notifications.text, str(redis.streams)):
        assert "SyntheticPipeline99!" not in serialized


@pytest.mark.parametrize("reclassify", [False, True], ids=["ingest", "reclassify"])
async def test_saved_domain_gets_p1_candidate_severity(api_client, pipeline_source, reclassify):
    source_id, headers, collector, _, _ = pipeline_source
    template, = collector.observations
    collector.observations = [replace(template, domain="subsidiary.test", username="fixture@subsidiary.test")]

    if reclassify:
        response = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=headers)
        assert response.json()["metrics"]["new_rows"] == 1

    settings = await api_client.patch(
        "/api/v1/settings", headers=headers, json={"company_domains": ["subsidiary.test"]},
    )
    assert settings.status_code == 200
    path = "/api/v1/settings/reclassify" if reclassify else f"/api/v1/sources/{source_id}/run"
    response = await api_client.post(path, headers=headers)
    assert response.status_code == 200
    findings = await api_client.get("/api/v1/findings?username=fixture@subsidiary.test", headers=headers)
    finding, = findings.json()["items"]
    assert finding["severity"] == "p1_candidate"


async def test_fetch_failure_is_visible_in_stages_logs_and_notifications(api_client, pipeline_source):
    source_id, headers, collector, _, _ = pipeline_source
    collector.unavailable = True
    failed = await api_client.post(f"/api/v1/sources/{source_id}/run", headers=headers)
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"
    run_id = failed.json()["id"]

    url = f"/api/v1/runs/{run_id}"
    response = await api_client.get(f"{url}/stages", headers=headers)
    assert [(stage["stage"], stage["status"]) for stage in response.json()] == [
        ("fetch", "failed"),
        ("process", "skipped"),
        ("ingest", "skipped"),
        ("output", "skipped"),
    ]
    assert (await api_client.get(f"{url}/logs")).status_code == 401
    logs = await api_client.get(f"{url}/logs", headers=headers)
    assert logs.headers["content-type"].startswith("text/event-stream")
    events = [json.loads(line[6:]) for line in logs.text.splitlines() if line.startswith("data: ")]
    assert len(events) == 4
    assert events[0]["stage"] == "fetch"
    assert events[0]["level"] == "ERROR"
    assert events[0]["message"] == "status=failed\nFetch failed: unexpected error"
    assert "Synthetic source outage" not in logs.text
    notifications = await api_client.get("/api/v1/notifications?unread_only=true", headers=headers)
    notice, = notifications.json()["items"]
    assert (notice["level"], notice["run_id"]) == ("error", run_id)
    marked = await api_client.patch(f"/api/v1/notifications/{notice['id']}/read", headers=headers)
    assert marked.status_code == 200
    assert marked.json()["read"] is True


@pytest.mark.parametrize("bad_pattern", ["--pre=/bin/sh", "-f/etc/passwd", "[invalid", 123, "a" * 300])
async def test_sources_reject_unsafe_rg_pattern_on_create_and_update(api_client, login_as, bad_pattern):
    headers = await login_as("admin")
    create_bad = await api_client.post(
        "/api/v1/sources",
        headers=headers,
        json={"name": "bad-rg-src", "kind": "telegram_channel", "config": {"rg_pattern": bad_pattern}},
    )
    assert create_bad.status_code == 422

    created = await api_client.post(
        "/api/v1/sources",
        headers=headers,
        json={"name": "good-rg-src", "kind": "telegram_channel", "config": {"rg_pattern": "monitored|portal-b"}},
    )
    assert created.status_code == 201
    source_id = created.json()["id"]

    patch_bad = await api_client.patch(
        f"/api/v1/sources/{source_id}",
        headers=headers,
        json={"config": {"rg_pattern": bad_pattern}},
    )
    assert patch_bad.status_code == 422


async def test_api_rejects_ssrf_urls_in_sources_and_webhook_settings(api_client, login_as):
    headers = await login_as("admin")

    bad_web = await api_client.post(
        "/api/v1/sources",
        headers=headers,
        json={
            "name": "ssrf-web",
            "kind": "web_bs4",
            "config": {"base_url": "http://169.254.169.254/latest/meta-data/", "item_selector": "html"},
        },
    )
    assert bad_web.status_code == 422

    bad_rest = await api_client.post(
        "/api/v1/sources",
        headers=headers,
        json={
            "name": "ssrf-rest",
            "kind": "rest_api",
            "config": {
                "url": "http://127.0.0.1:8000/api/v1/health",
                "records_path": "items",
                "fields": {"domain": "d", "username": "u"},
            },
        },
    )
    assert bad_rest.status_code == 422

    bad_webhook = await api_client.patch(
        "/api/v1/settings",
        headers=headers,
        json={
            "output_settings": {
                "redis_streams_enabled": True,
                "webhook_enabled": True,
                "webhook_url": "http://169.254.169.254/latest/api/token",
                "event_schema": "dwmon",
            }
        },
    )
    assert bad_webhook.status_code == 422
