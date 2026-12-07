import httpx
import pytest

from app.collectors.base import CollectionScope
from app.collectors.custom.secretline import SecretlineCollector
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


def test_rest_source_config_blocks_ssrf_url() -> None:
    with pytest.raises(ValueError):
        RestSourceConfig.model_validate(
            {
                "url": "http://169.254.169.254/latest/meta-data/",
                "records_path": "data",
                "fields": {"domain": "d", "username": "u"},
            }
        )


async def test_webhook_publisher_blocks_non_https_and_private_urls() -> None:
    pub = WebhookPublisher()
    for bad in ("http://169.254.169.254/latest/api/token", "http://siem.example.com/hook", "https://127.0.0.1/hook"):
        with pytest.raises(ValueError):
            await pub.publish(bad, {"event": "test"})


def test_secretline_extract_mirrors_rejects_substring_spoofing() -> None:
    spoofed_html = """
    <a href="http://169.254.169.254/latest/meta-data/?x=mediafire.com/file/abc">spoof1</a>
    <a href="https://evil.example/mega.nz/file/abc">spoof2</a>
    <a href="http://127.0.0.1/pixeldrain.com/u/abc123">spoof3</a>
    <a href="https://pixeldrain.com/u/valid123">good1</a>
    <a href="https://www.mediafire.com/file/abc123/dump.txt/file">good2</a>
    <a href="https://mega.nz/file/xyz#key">good3</a>
    """
    mirrors = SecretlineCollector.extract_mirrors(spoofed_html)
    assert mirrors == {
        "pixeldrain": "https://pixeldrain.com/api/file/valid123",
        "mediafire": "https://www.mediafire.com/file/abc123/dump.txt/file",
        "mega": "https://mega.nz/file/xyz#key",
    }


async def test_secretline_collector_blocks_non_allowlisted_base_url(tmp_path) -> None:
    collector = SecretlineCollector()
    with pytest.raises(ValueError):
        await collector.collect(
            config={"base_url": "http://169.254.169.254", "scratch_dir": str(tmp_path)},
            checkpoint={},
            dry_run=True,
            scope=CollectionScope(("monitored.example",), ()),
        )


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
