import httpx
import pytest

from app.collectors.base import CollectionScope
from app.collectors.rest_api import RestSourceConfig
from app.collectors.web_bs4 import WebBs4Collector
from app.publishers.sinks import WebhookPublisher
from app.security.ssrf import validate_outbound_url, validate_outbound_url_syntax


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/api/v1/health",
        "http://localhost:5432/",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/admin",
        "http://[::1]/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "https://[::ffff:100.100.100.200]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
    ],
)
def test_ssrf_syntax_guard_blocks_internal_and_non_http_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_outbound_url_syntax(bad_url)


def test_ssrf_dns_guard_blocks_hostname_resolving_to_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.security.ssrf._resolve_ips", lambda _host, _port: ["10.0.0.5"])
    with pytest.raises(ValueError, match="private|blocked|public"):
        validate_outbound_url("https://rebind.example.com/data")

    monkeypatch.setattr("app.security.ssrf._resolve_ips", lambda _host, _port: ["93.184.216.34"])
    assert validate_outbound_url("https://public.example.com/data") == "https://public.example.com/data"


async def test_web_bs4_collector_blocks_ssrf_url() -> None:
    collector = WebBs4Collector()
    with pytest.raises(ValueError):
        await collector.collect(
            config={
                "base_url": "http://169.254.169.254/latest/meta-data/",
                "item_selector": "html",
                "fields": {"domain": "title", "username": "body"},
            },
            checkpoint={},
            dry_run=True,
            scope=CollectionScope(("monitored.example",), ()),
        )


def test_rest_source_config_blocks_ssrf_and_plaintext_http_urls() -> None:
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "http://api.example.invalid/records",
    ):
        with pytest.raises(ValueError):
            RestSourceConfig.model_validate(
                {
                    "url": bad_url,
                    "records_path": "data",
                    "fields": {"domain": "d", "username": "u"},
                }
            )
    valid = RestSourceConfig.model_validate(
        {
            "url": "https://api.example.invalid/records",
            "records_path": "data",
            "fields": {"domain": "d", "username": "u"},
        }
    )
    assert valid.url == "https://api.example.invalid/records"


async def test_webhook_publisher_blocks_non_https_and_private_urls() -> None:
    pub = WebhookPublisher()
    for bad in ("http://169.254.169.254/latest/api/token", "http://siem.example.com/hook", "https://127.0.0.1/hook"):
        with pytest.raises(ValueError):
            await pub.publish(bad, {"event": "test"})


@pytest.mark.parametrize("raw_host", ["rebind.test", b"rebind.test"])
async def test_pinned_network_backend_resolves_once_and_connects_to_validated_ip(
    monkeypatch: pytest.MonkeyPatch, raw_host: str | bytes
) -> None:
    from app.security.ssrf import PinnedAsyncNetworkBackend

    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    monkeypatch.setattr("app.security.ssrf._resolve_ips", lambda _host, _port: next(answers))

    connected_hosts: list[str] = []

    class _FakeInnerBackend:
        async def connect_tcp(self, host: str, port: int, **kwargs):
            connected_hosts.append(host)
            return object()

        async def sleep(self, seconds: float) -> None:
            return None

    backend = PinnedAsyncNetworkBackend(_FakeInnerBackend())
    await backend.connect_tcp(raw_host, 443)
    assert connected_hosts == ["93.184.216.34"]

    # Second connection attempt sees the rebind to 127.0.0.1 and must be blocked before connect_tcp.
    with pytest.raises(ValueError, match="non-public|not a public"):
        await backend.connect_tcp(raw_host, 443)
    assert connected_hosts == ["93.184.216.34"]


async def test_web_bs4_and_webhook_pin_validated_ip_preventing_dns_rebinding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate classic DNS rebinding: 1st lookup returns public IP, any 2nd lookup returns loopback.
    lookup_count = 0

    def _rebinding_resolve(_host: str, _port: int) -> list[str]:
        nonlocal lookup_count
        lookup_count += 1
        return ["93.184.216.34"] if lookup_count == 1 else ["127.0.0.1"]

    monkeypatch.setattr("app.security.ssrf._resolve_ips", _rebinding_resolve)

    connected_targets: list[tuple[str, int]] = []

    class _AbortAfterCaptureBackend:
        async def connect_tcp(self, host: str, port: int, **kwargs):
            connected_targets.append((host, port))
            raise OSError("synthetic connect stop")

        async def sleep(self, seconds: float) -> None:
            return None

    monkeypatch.setattr(
        "app.security.ssrf._default_inner_backend",
        lambda _existing: _AbortAfterCaptureBackend(),
    )

    # SSRF-1: web_bs4 must resolve once and connect strictly to 93.184.216.34, never 127.0.0.1.
    collector = WebBs4Collector()
    with pytest.raises((OSError, httpx.HTTPError)):
        await collector.collect(
            config={
                "base_url": "http://rebind.test:18081/ssrf1",
                "item_selector": "html",
                "fields": {"domain": "title", "username": "body"},
            },
            checkpoint={},
            dry_run=True,
            scope=CollectionScope(("monitored.example",), ()),
        )
    assert lookup_count == 1
    assert connected_targets == [("93.184.216.34", 18081)]

    # SSRF-3: WebhookPublisher must resolve once and connect strictly to 93.184.216.34, never 127.0.0.1.
    lookup_count = 0
    connected_targets.clear()
    pub = WebhookPublisher()
    with pytest.raises((OSError, httpx.HTTPError)):
        await pub.publish("https://rebind.test:18443/ssrf3", {"event": "synthetic"})
    assert lookup_count == 1
    assert connected_targets == [("93.184.216.34", 18443)]


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://127.1:8000/api/v1/health",
        "https://2130706433:8000/api/v1/health",
        "https://0x7f.0x0.0x0.1:8000/api/v1/health",
        "https://172.017.0.1:8000/",
        "https://172.17.0000.1:8000/",
        "https://172\u300217\u30020\u30021:8000/",
        "https://172.17.0.1%2e8000/",
        "https://172.17.0.1%3a8000/",
        "https://0177.0.0.1/",
        "http://127.1/",
    ],
)
def test_validate_outbound_url_syntax_rejects_non_canonical_and_malformed_ip_encodings(bad_url: str) -> None:
    from app.security.ssrf import validate_outbound_url_syntax

    with pytest.raises(ValueError):
        validate_outbound_url_syntax(bad_url, require_https=False)


@pytest.mark.parametrize("bad_host", ["127.0.0.1", "172.17.0.1", "127.1", "0x7f.0x0.0x0.1", "10.0.0.1"])
def test_fetch_policy_rejects_non_public_and_non_canonical_hosts(bad_host: str) -> None:
    from app.script_runtime.protocol import FetchPolicy

    with pytest.raises(ValueError):
        FetchPolicy(pages={bad_host: ["/"]}, downloads={})


def test_dwmon_debug_1_disables_ssrf_gate_and_rejects_other_truthy_forms(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.security import ssrf

    monkeypatch.delenv("DWMON_DEBUG", raising=False)
    with pytest.raises(ValueError, match="HTTPS"):
        validate_outbound_url_syntax("http://example.com/hook", require_https=True)
    with pytest.raises(ValueError):
        validate_outbound_url_syntax("http://127.0.0.1:9000/hook", require_https=True)

    for non_one in ("true", "True", "TRUE", "yes", "on", "0", ""):
        monkeypatch.setenv("DWMON_DEBUG", non_one)
        with pytest.raises(ValueError, match="HTTPS"):
            validate_outbound_url_syntax("http://example.com/hook", require_https=True)
        with pytest.raises(ValueError):
            validate_outbound_url_syntax("http://127.0.0.1:9000/hook", require_https=False)

    monkeypatch.setenv("DWMON_DEBUG", "1")
    for url in (
        "http://example.com/hook",
        "https://example.com/hook",
        "http://127.0.0.1:9000/hook",
        "http://10.0.0.5:8080/hook",
        "http://localhost:9000/hook",
        "http://host.docker.internal:9000/hook",
    ):
        assert validate_outbound_url_syntax(url, require_https=True) == url

    assert ssrf.resolve_pinned_host("127.0.0.1", 9000) == "127.0.0.1"
    monkeypatch.setattr(ssrf, "_resolve_ips", lambda host, port: ["172.17.0.1"])
    assert ssrf.resolve_pinned_host("host.docker.internal", 9000) == "172.17.0.1"


