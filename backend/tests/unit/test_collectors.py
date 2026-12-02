from datetime import UTC, datetime

import httpx

from app.collectors.base import parse_ulp_line
from app.collectors.custom.secretline import SecretlineCollector
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.telegram_channel import TelegramChannelCollector, caption_password, channel_cutoff
from app.collectors.web_bs4 import WebBs4Collector


def test_parse_ulp_line() -> None:
    assert parse_ulp_line("https://identity.monitored.example/adfs/ls:alice@monitored.example:Pass123!") == (
        "identity.monitored.example",
        "alice@monitored.example",
        "Pass123!",
    )
    assert parse_ulp_line("portal.portal-a.test:443/login:bob@gmail.com:Sec:ret1") == (
        "portal.portal-a.test",
        "bob@gmail.com",
        "Sec:ret1",
    )
    assert parse_ulp_line("malformed-no-colons") is None


async def test_web_bs4_collector_parses_cards_and_skips_vip() -> None:
    page1_html = """
    <html><body>
      <div class="file-item" data-file-id="vip1">
        <a class="view-file-btn">Dump [VIP]</a>
      </div>
      <div class="file-item" data-file-id="free1">
        <a class="view-file-btn">Daily Dump 1</a>
        <pre class="lines">https://identity.monitored.example/adfs/ls:alice@monitored.example:StrongPass99</pre>
      </div>
      <a href="/?page=1">1</a>
    </body></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=page1_html)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = WebBs4Collector(client=client)
    res = await collector.collect(
        config={
            "base_url": "https://example.local/",
            "pagination": {"param": "page", "max_pages": 1},
            "item_selector": "div.file-item[data-file-id]",
            "fields": {"id": "@data-file-id", "title": ".view-file-btn", "lines": "pre.lines"},
            "skip_if_regex": r"\[vip\]",
            "source_label": "WebBS4: example",
        },
        checkpoint={},
    )
    await client.aclose()

    assert len(res.observations) == 1
    assert res.observations[0].domain == "identity.monitored.example"
    assert res.observations[0].username == "alice@monitored.example"
    assert res.observations[0].password == "StrongPass99"
    assert res.observations[0].raw_source_file == "Daily Dump 1"


def test_manual_upload_oathnet_html_parser() -> None:
    html = """
    <html><body>
      <div data-stealer-results>
        <div data-log-index="0">
          STEALER LOG 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          <h3><a href="https://identity.monitored.example/adfs/ls">ADFS</a></h3>
          <span aria-label="When this credential was stolen from the victim's device">2026-10-01</span>
          <span aria-label="When we first discovered and saved this record">2026-10-05</span>
          <div class="group/field">Subdomain|identity.monitored.example</div>
          <div class="group/field">Username|alice@monitored.example</div>
          <div class="group/field">Password|StealerPass99</div>
        </div>
        <div data-log-index="1">
          CREDENTIAL LEAK
          <div class="group/field">Subdomain|monitored.example</div>
          <div class="group/field">Password|*none*</div>
        </div>
      </div>
    </body></html>
    """
    obs = ManualUploadCollector.parse_oathnet_html(html, filename="oathnet_identity_monitored_example.html")
    assert len(obs) == 1  # skips card without Username
    row = obs[0]
    assert row.domain == "identity.monitored.example"
    assert row.username == "alice@monitored.example"
    assert row.password == "StealerPass99"
    assert row.source_label == "OathNet: stealer log"
    assert row.victim_hash == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    assert row.occurred_date.isoformat() == "2026-10-01"


def test_secretline_helpers_and_tg_catchup() -> None:
    tok, ans = SecretlineCollector.solve_captcha(
        '<span class="auth-captcha-question">14 - 5 =</span>'
        '<input type="hidden" name="captcha_token" value="tok99">'
    )
    assert tok == "tok99"
    assert ans == "9"

    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    assert channel_cutoff({"last_run": "2026-11-30 05:00:00"}, now, 24, True, 14) == datetime(
        2026, 11, 30, 3, 0, tzinfo=UTC
    )
    assert caption_password("Archive\nPassword:\n`pass123`") == "pass123"
    assert isinstance(TelegramChannelCollector(), object)
