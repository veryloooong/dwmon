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
