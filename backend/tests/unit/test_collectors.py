import asyncio
import shutil
import subprocess
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from stat import S_IFLNK
from subprocess import TimeoutExpired
from types import SimpleNamespace
from typing import Any
from zipfile import ZipFile, ZipInfo

import httpx
import pytest

from app.collectors.base import CollectionScope, parse_ulp_line
from app.collectors.custom.secretline import SecretlineCollector
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.telegram_channel import (
    TelegramChannelCollector,
    caption_password,
    channel_cutoff,
    parse_exclude_keywords,
)
from app.collectors.web_bs4 import WebBs4Collector
from app.config import Settings
from app.domain.classifiers import DEFAULT_COMPANY_DOMAINS, DEFAULT_EXCLUSION_PATTERNS

DEFAULT_SCOPE = CollectionScope(DEFAULT_COMPANY_DOMAINS, DEFAULT_EXCLUSION_PATTERNS)
CUSTOM_SCOPE = CollectionScope(("subsidiary.test",), (r"excluded@",))


def _deployment_settings(tmp_path: Path) -> Settings:
    return Settings(_env_file=None, scratch_dir=str(tmp_path), tg_session_path=str(tmp_path / "tg"))


def _write_scope_fixture(path: Path) -> None:
    path.write_text(
        "https://portal.subsidiary.test/login:match@subsidiary.test:fixture-pass\n"
        "https://external.test/login:remote@subsidiary.test:fixture-pass\n"
        "https://portal.subsidiary.test/login:excluded@subsidiary.test:fixture-pass\n"
        "https://identity.monitored.example/login:removed@monitored.example:fixture-pass\n"
        "https://external.test/login:other@external.test:subsidiary.test\n",
        encoding="utf-8",
    )


def test_parse_ulp_line() -> None:
    assert parse_ulp_line("https://identity.monitored.example/adfs/ls:alice@monitored.example:Pass123!") == (
        "identity.monitored.example",
        "alice@monitored.example",
        "Pass123!",
    )
    # The parser must separate the host's port and preserve the colon inside the password.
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
            "base_url": "https://example.invalid/",
            "pagination": {"param": "page", "max_pages": 1},
            "item_selector": "div.file-item[data-file-id]",
            "fields": {"id": "@data-file-id", "title": ".view-file-btn", "lines": "pre.lines"},
            "skip_if_regex": r"\[vip\]",
            "source_label": "WebBS4: example",
        },
        checkpoint={},
        scope=DEFAULT_SCOPE,
    )
    await client.aclose()

    assert len(res.observations) == 1
    assert res.observations[0].domain == "identity.monitored.example"
    assert res.observations[0].username == "alice@monitored.example"
    assert res.observations[0].password == "StrongPass99"
    assert res.observations[0].raw_source_file == "Daily Dump 1"
    assert res.updated_checkpoint is not None
    assert datetime.strptime(res.updated_checkpoint["last_run"], "%Y-%m-%d %H:%M:%S")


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
    # Catch-up scans two hours before the last run to cover late arrivals.
    assert channel_cutoff({"last_run": "2026-11-30 05:00:00"}, now, 24, True, 14) == datetime(
        2026, 11, 30, 3, 0, tzinfo=UTC
    )
    assert caption_password("Archive\nPassword:\n`pass123`") == "pass123"
    assert isinstance(TelegramChannelCollector(), object)


def test_secretline_extract_mirrors_and_parse_hit_lines() -> None:
    html = """
    <html><body>
      <a href="https://pixeldrain.com/u/abcd1234">Pixeldrain</a>
      <a href="https://www.mediafire.com/file/xyz999/dump.txt/file">Mediafire</a>
      <a href="https://mega.nz/file/foo#bar">Mega</a>
    </body></html>
    """
    mirrors = SecretlineCollector.extract_mirrors(html)
    assert mirrors == {
        "pixeldrain": "https://pixeldrain.com/api/file/abcd1234",
        "mediafire": "https://www.mediafire.com/file/xyz999/dump.txt/file",
        "mega": "https://mega.nz/file/foo#bar",
    }

    # Include a password-only match and a lookalike domain to exercise both scope exclusions.
    lines = [
        "https://identity.monitored.example/adfs/ls:alice@monitored.example:StrongPass1",
        "https://unrelated.example.com/login:bob@gmail.com:monitored_in_password",
        "https://falsematch1.example/login:alice@falsematch1.example:Pass123",
    ]
    obs = SecretlineCollector.parse_hit_lines(lines, dump_title="Daily Mix #1", file_id="f100", scope=DEFAULT_SCOPE)
    assert len(obs) == 1
    assert obs[0].domain == "identity.monitored.example"
    assert obs[0].username == "alice@monitored.example"
    assert obs[0].password == "StrongPass1"
    assert obs[0].source_label == "Secretline: ulp dump"
    assert obs[0].raw_source_file == "Daily Mix #1"
    assert obs[0].external_record_id == "f100"


class _FakeHttpResp:
    def __init__(self, body: str, url: str = "https://secretline.top/", status: int = 200) -> None:
        self._body = body.encode("utf-8")
        self._url = url
        self.status = status

    def geturl(self) -> str:
        return self._url

    def read(self) -> bytes:
        return self._body


class _FakeSecretlineOpener:
    def __init__(self, pages: dict[str, str]) -> None:
        self.pages = pages
        self.calls: list[str] = []

    def open(self, req_or_url, timeout: int = 20):
        url = req_or_url.full_url if hasattr(req_or_url, "full_url") else str(req_or_url)
        self.calls.append(url)
        return _FakeHttpResp(self.pages[url], url=url)


async def test_secretline_collect_dry_run_skips_vip_and_seen(tmp_path: Path) -> None:
    index_html = """
    <html><body>
      <div class="file-item" data-file-id="seen1"><a class="view-file-btn">Already Seen</a></div>
      <div class="file-item file-item--vip" data-file-id="vip1"><a class="view-file-btn">VIP Pack [VIP]</a></div>
      <div class="file-item" data-file-id="new1"><a class="view-file-btn">Fresh Free NEW</a></div>
      <a href="/?page=1">1</a>
    </body></html>
    """
    opener = _FakeSecretlineOpener({"https://secretline.top/?page=1": index_html})
    collector = SecretlineCollector(
        opener_factory=lambda _cookie_path, _base_url: opener, settings=_deployment_settings(tmp_path),
    )
    res = await collector.collect(
        config={"base_url": "https://secretline.top"},
        checkpoint={"seen_ids": ["seen1"]},
        dry_run=True,
        scope=DEFAULT_SCOPE,
    )
    assert res.observations == []
    assert res.updated_checkpoint is None
    assert res.metrics["pages"] == 1
    assert res.metrics["targets"] == 1
    # Dry run never fetches /file/ or /like/file/
    assert opener.calls == ["https://secretline.top/?page=1"]


async def test_secretline_scans_and_filters_with_configured_scope(tmp_path: Path) -> None:
    base_url = "https://secretline.test"
    opener = _FakeSecretlineOpener({
        f"{base_url}/?page=1": '<div class="file-item" data-file-id="fixture"><a class="view-file-btn">Free</a></div>',
        f"{base_url}/file/fixture": '<a href="https://pixeldrain.com/u/abcd1234">Mirror</a>',
    })

    def download_fixture(_mirrors, dest, _max_bytes):
        _write_scope_fixture(dest)
        return True

    collector = SecretlineCollector(
        opener_factory=lambda *_args: opener, downloader=download_fixture, settings=_deployment_settings(tmp_path),
    )
    result = await collector.collect(
        config={"base_url": base_url, "item_delay_sec": 0, "rg_pattern": "monitored"},
        checkpoint={},
        scope=CUSTOM_SCOPE,
    )

    assert [obs.username for obs in result.observations] == ["match@subsidiary.test", "remote@subsidiary.test"]


async def test_secretline_reports_mirror_timeout_and_retry(tmp_path: Path, monkeypatch) -> None:
    base_url = "https://secretline.test"
    opener = _FakeSecretlineOpener({
        f"{base_url}/?page=1": '<div class="file-item" data-file-id="fixture"><a class="view-file-btn">Free</a></div>',
        f"{base_url}/file/fixture": (
            '<a href="https://mega.nz/file/abcdefgh">First mirror</a>'
            '<a href="https://pixeldrain.com/u/abcd1234">Second mirror</a>'
        ),
    })
    collector = SecretlineCollector(opener_factory=lambda *_args: opener, settings=_deployment_settings(tmp_path))
    monkeypatch.setattr("app.collectors.custom.secretline.validate_outbound_url", lambda url, **_: url)
    monkeypatch.setattr(
        "app.collectors.custom.secretline.resolve_pinned_outbound_url",
        lambda url, **_: (url, "pixeldrain.com", 443, "192.0.2.1"),
    )
    events = []

    async def report(level, message):
        events.append((level, message))

    def download(args, **options):
        if args[0] == "megadl":
            raise TimeoutExpired(args, options["timeout"])
        assert ("WARN", "Download attempt for file 1 timed out") in events
        assert ("WARN", "Retrying file 1 with another mirror") in events
        _write_scope_fixture(Path(args[args.index("-o") + 1]))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("app.collectors.custom.secretline.subprocess.run", download)
    monkeypatch.setattr("app.collectors.custom.secretline.scan_scope_lines", lambda path, *_: path.read_text().splitlines())
    result = await collector.collect(
        config={"base_url": base_url, "item_delay_sec": 0},
        checkpoint={},
        scope=CollectionScope(CUSTOM_SCOPE.company_domains, CUSTOM_SCOPE.exclusion_patterns, report),
    )

    assert result.metrics["scanned"] == 1
    assert any("Scanned file 1" in message for _, message in events)


def test_telegram_extract_and_scan_filters_scope_and_cleans_up(tmp_path: Path) -> None:
    # The second line mentions the company only in the password field.
    target = tmp_path / "drop.txt"
    target.write_text(
        "https://identity.monitored.example/adfs/ls:alice@monitored.example:StrongPass9\n"
        "https://other.example.com/login:bob@gmail.com:monitored_pass_only\n",
        encoding="utf-8",
    )
    obs = TelegramChannelCollector.extract_and_scan(
        target,
        password="",
        channel_label="example_channel_1",
        msg_date=date(2026, 12, 2),
        msg_id=42,
        scope=DEFAULT_SCOPE,
    )
    assert len(obs) == 1
    assert obs[0].domain == "identity.monitored.example"
    assert obs[0].username == "alice@monitored.example"
    assert obs[0].password == "StrongPass9"
    assert obs[0].source_label == "Telegram: channel drop"
    assert obs[0].raw_source_file == "example_channel_1_2026-12-02_42"
    assert not target.exists()


@pytest.mark.skipif(shutil.which("7z") is None, reason="7z is required for archive extraction")
def test_telegram_extraction_disables_symbolic_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "drop.zip"
    alias = ZipInfo("alias.txt")
    alias.create_system = 3
    alias.external_attr = (S_IFLNK | 0o777) << 16
    with ZipFile(archive, "w") as fixture:
        fixture.writestr("nested/drop.txt", "example.invalid:match@subsidiary.test:fixture-pass\n")
        fixture.writestr(alias, "nested/drop.txt")

    def check_extracted_files(command, **kwargs):
        result = subprocess.run(command, **kwargs)
        directory = Path(next(arg[2:] for arg in command if arg.startswith("-o")))
        assert not any(path.is_symlink() for path in directory.rglob("*"))
        return result

    monkeypatch.setattr(
        "app.collectors.telegram_channel.subprocess", SimpleNamespace(run=check_extracted_files)
    )
    observations = TelegramChannelCollector.extract_and_scan(
        archive, "", "fixture", None, 1, scope=CUSTOM_SCOPE,
    )
    assert [observation.username for observation in observations] == ["match@subsidiary.test"]
    assert not list(tmp_path.iterdir())


def test_telegram_archive_scan_skips_symbolic_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "drop.zip"
    archive.touch()

    def fixture_extraction(command, **_kwargs):
        directory = Path(next(arg[2:] for arg in command if arg.startswith("-o")))
        regular = directory / "drop.txt"
        regular.write_text("example.invalid:match@subsidiary.test:fixture-pass\n", encoding="utf-8")
        (directory / "alias.txt").symlink_to(regular.name)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(
        "app.collectors.telegram_channel.subprocess", SimpleNamespace(run=fixture_extraction)
    )
    observations = TelegramChannelCollector.extract_and_scan(
        archive, "", "fixture", None, 1, scope=CUSTOM_SCOPE,
    )
    assert [observation.username for observation in observations] == ["match@subsidiary.test"]


class _FakeTelethonClient:
    def __init__(self, messages: list[Any]) -> None:
        self._messages = messages
        self.downloaded: list[int] = []
        self.disconnected = False

    async def connect(self) -> None:
        return None

    async def is_user_authorized(self) -> bool:
        return True

    async def get_entity(self, target):
        return SimpleNamespace(id=1000000001, username="example_channel_1")

    async def iter_messages(self, entity, offset_date=None):
        for m in self._messages:
            yield m

    async def download_media(self, msg, file: str) -> str:
        self.downloaded.append(msg.id)
        return file

    async def disconnect(self) -> None:
        self.disconnected = True


async def test_telegram_uses_deployment_paths_with_legacy_config(tmp_path: Path) -> None:
    configured = tmp_path / "configured"
    configured.mkdir()
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    for directory in (configured, legacy):
        (directory / "tg.session").write_bytes(b"synthetic session placeholder")

    opened_sessions = []
    download_paths = []

    class Client(_FakeTelethonClient):
        async def download_media(self, msg, file: str) -> str:
            download_paths.append(Path(file))
            Path(file).write_text("", encoding="utf-8")
            return await super().download_media(msg, file)

    message = SimpleNamespace(
        id=1, date=datetime.now(UTC), raw_text="",
        document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="fixture.txt")]),
    )

    def client_factory(session_path, _api_id, _api_hash):
        opened_sessions.append(Path(session_path))
        return Client([message])

    settings = Settings(_env_file=None, scratch_dir=str(configured), tg_session_path=str(configured / "tg"))
    collector = TelegramChannelCollector(client_factory=client_factory, settings=settings)
    result = await collector.collect(
        config={"api_id": 123, "api_hash": "fixture", "scratch_dir": str(legacy), "session_path": str(legacy / "tg")},
        checkpoint={}, scope=DEFAULT_SCOPE,
    )
    assert result.metrics["downloaded"] == 1
    assert opened_sessions == [configured / "tg"]
    assert [path.parent for path in download_paths] == [configured / "tg_dl"]


async def test_secretline_uses_deployment_scratch_with_legacy_config(tmp_path: Path, monkeypatch) -> None:
    configured = tmp_path / "configured"
    expected_cookie_path = configured / "secretline_cookies.json"
    settings = Settings(_env_file=None, scratch_dir=str(configured))
    monkeypatch.setattr("app.collectors.custom.secretline.get_settings", lambda: settings)
    opener = _FakeSecretlineOpener({"https://secretline.top/?page=1": "<html></html>"})
    opened_caches = []

    def opener_factory(cookie_path, _base_url):
        opened_caches.append(cookie_path)
        return opener

    await SecretlineCollector(opener_factory=opener_factory).collect(
        config={"scratch_dir": str(tmp_path / "legacy")}, checkpoint={}, dry_run=True, scope=DEFAULT_SCOPE,
    )
    assert opened_caches == [expected_cookie_path]


async def test_telegram_collect_dry_run_with_mock_client(tmp_path: Path) -> None:
    sess = tmp_path / "tg.session"
    # A placeholder satisfies the file check. The fake client handles the session.
    sess.write_bytes(b"sqlite")
    now = datetime.now(UTC)
    # The four messages represent seen, eligible, oversized, and expired attachments.
    msgs = [
        SimpleNamespace(
            id=100,
            date=now - timedelta(hours=1),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="seen.txt")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=102,
            date=now - timedelta(hours=2),
            document=SimpleNamespace(size=2048, attributes=[SimpleNamespace(file_name="daily.rar")]),
            raw_text="Password:\n`pass123`",
        ),
        SimpleNamespace(
            id=101,
            date=now - timedelta(hours=3),
            document=SimpleNamespace(size=6 * 1024**3, attributes=[SimpleNamespace(file_name="huge.rar")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=99,
            date=now - timedelta(days=30),
            document=SimpleNamespace(size=500, attributes=[SimpleNamespace(file_name="old.txt")]),
            raw_text="",
        ),
    ]
    fake_client = _FakeTelethonClient(msgs)
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: fake_client, settings=_deployment_settings(tmp_path),
    )
    res = await collector.collect(
        config={
            "channel": "@example_channel_1",
            "max_gb": 4,
            "catch_up": True,
            "api_id": 12345,
            "api_hash": "abc",
        },
        checkpoint={"seen": [100], "last_run": (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")},
        dry_run=True,
        scope=DEFAULT_SCOPE,
    )
    assert res.observations == []
    assert res.updated_checkpoint is None
    assert res.metrics["candidates"] == 1
    assert res.metrics["oversized"] == 1
    assert fake_client.downloaded == []
    assert fake_client.disconnected is True


async def test_telegram_reports_a_transfer_retry_during_the_download(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "tg.session").write_bytes(b"synthetic session placeholder")
    retry_seen = asyncio.Event()
    events = []
    message = SimpleNamespace(
        id=777,
        date=datetime.now(UTC),
        document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="fixture.txt")]),
        raw_text="",
    )

    class RetryingClient(_FakeTelethonClient):
        def __init__(self, *_args, base_logger=None):
            super().__init__([message])
            self.base_logger = base_logger

        async def download_media(self, msg, file, progress_callback=None):
            logger = self.base_logger.getChild("client.downloads")
            logger.info("Got timeout while downloading file, retrying once")
            logger.warning("SyntheticSensitiveLogValue")
            await asyncio.wait_for(retry_seen.wait(), 2)
            Path(file).write_text("", encoding="utf-8")

    async def report(level, text):
        events.append((level, text))
        if "Retrying." in text:
            retry_seen.set()

    monkeypatch.setattr("telethon.TelegramClient", RetryingClient)
    result = await TelegramChannelCollector(settings=_deployment_settings(tmp_path)).collect(
        config={"api_id": 123, "api_hash": "fixture"},
        checkpoint={},
        scope=CollectionScope(DEFAULT_SCOPE.company_domains, DEFAULT_SCOPE.exclusion_patterns, report),
    )
    assert result.metrics["downloaded"] == 1
    assert ("WARN", "Telegram download timed out. Retrying.") in events
    assert all("SyntheticSensitiveLogValue" not in text for _, text in events)


async def test_telegram_collect_filters_excluded_filename_keywords(tmp_path: Path) -> None:
    sess = tmp_path / "tg.session"
    sess.write_bytes(b"sqlite")
    now = datetime.now(UTC)
    msgs = [
        SimpleNamespace(
            id=201,
            date=now - timedelta(hours=1),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="MUSIC_COOKIES.zip")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=202,
            date=now - timedelta(hours=2),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="discord_Token_list.txt")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=203,
            date=now - timedelta(hours=3),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="fresh_CARDS.rar")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=204,
            date=now - timedelta(hours=4),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="valid_logs.txt")]),
            raw_text="",
        ),
    ]
    base_cfg = {
        "channel": "1000000003",
        "max_gb": 4,
        "catch_up": False,
        "exclude_filename_keywords": ["cookies", "token", "cards"],
        "api_id": 12345,
        "api_hash": "abc",
        "rg_pattern": "monitored",
    }

    dry_client = _FakeTelethonClient(msgs)
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: dry_client, settings=_deployment_settings(tmp_path),
    )
    dry_res = await collector.collect(config=base_cfg, checkpoint={}, dry_run=True, scope=CUSTOM_SCOPE)
    assert dry_res.metrics["filtered"] == 3
    assert dry_res.metrics["candidates"] == 1
    assert dry_client.downloaded == []

    class FixtureClient(_FakeTelethonClient):
        async def download_media(self, msg, file: str) -> str:
            path = await super().download_media(msg, file)
            _write_scope_fixture(Path(path))
            return path

    live_client = FixtureClient(msgs)
    live_collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: live_client, settings=_deployment_settings(tmp_path),
    )
    live_res = await live_collector.collect(config=base_cfg, checkpoint={}, scope=CUSTOM_SCOPE)
    assert live_res.metrics["filtered"] == 3
    assert live_res.metrics["downloaded"] == 1
    assert live_client.downloaded == [204]
    assert live_res.updated_checkpoint is not None
    assert live_res.updated_checkpoint["seen"] == [201, 202, 203, 204]
    assert [obs.username for obs in live_res.observations] == ["match@subsidiary.test", "remote@subsidiary.test"]


async def test_telegram_collect_rejects_string_exclude_filename_keywords(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="exclude_filename_keywords"):
        parse_exclude_keywords("token")
    with pytest.raises(ValueError, match="exclude_filename_keywords"):
        parse_exclude_keywords(["cookies", 123])  # type: ignore[list-item]

    sess = tmp_path / "tg.session"
    sess.write_bytes(b"sqlite")
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: _FakeTelethonClient([]), settings=_deployment_settings(tmp_path),
    )
    with pytest.raises(ValueError, match="exclude_filename_keywords"):
        await collector.collect(
            config={
                "channel": "1000000003",
                "exclude_filename_keywords": "token",
                "api_id": 12345,
                "api_hash": "abc",
            },
            checkpoint={},
            dry_run=True,
            scope=DEFAULT_SCOPE,
        )


def test_secretline_rejects_path_traversal_file_ids(tmp_path: Path) -> None:
    html = """
    <div class="file-item" data-file-id="../../sessions/tg"><a class="view-file-btn">bad1</a></div>
    <div class="file-item" data-file-id="/etc/passwd"><a class="view-file-btn">bad2</a></div>
    <div class="file-item" data-file-id="a/b"><a class="view-file-btn">bad3</a></div>
    <div class="file-item" data-file-id=".."><a class="view-file-btn">bad4</a></div>
    <div class="file-item" data-file-id="100045"><a class="view-file-btn">good_dump</a></div>
    <div class="file-item" data-file-id="abc_123-x"><a class="view-file-btn">good_dump_2</a></div>
    """
    rows, _ = SecretlineCollector.parse_index_page(html)
    assert [r["file_id"] for r in rows] == ["100045", "abc_123-x"]

    for bad_id in ("../../sessions/tg", "/etc/passwd", "a/b", "..", "", "bad id"):
        with pytest.raises(ValueError, match="file_id"):
            SecretlineCollector._safe_download_dest(tmp_path, bad_id)

    safe_dest = SecretlineCollector._safe_download_dest(tmp_path, "100045")
    assert safe_dest == (tmp_path / "100045.txt").resolve()


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "--pre=/bin/sh",
        "-e foo",
        "-",
        "monitored\n--pre=sh",
        "monitored\x00bad",
        "[unclosed",
        "a" * 300,
    ],
)
def test_scan_scope_lines_rejects_unsafe_rg_pattern(tmp_path: Path, monkeypatch, bad_pattern: str) -> None:
    from app.collectors.base import scan_scope_lines

    called = False

    def _forbid_run(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called for invalid rg_pattern")

    monkeypatch.setattr("app.collectors.base.subprocess.run", _forbid_run)
    target = tmp_path / "dump.txt"
    target.write_text("portal.monitored.example:alice@monitored.example:StrongPass123\n", encoding="utf-8")

    with pytest.raises(ValueError, match="rg_pattern"):
        scan_scope_lines(target, CUSTOM_SCOPE, bad_pattern)
    assert not called


async def test_telegram_persists_zero_hit_seen_ids_incrementally_and_keeps_5000_cap(tmp_path: Path) -> None:
    (tmp_path / "tg.session").write_bytes(b"synthetic session placeholder")
    now = datetime.now(UTC)
    old_last_run = (now - timedelta(hours=12)).strftime("%Y-%m-%d %H:%M:%S")
    existing_seen = list(range(1, 601))  # 600 existing IDs (> legacy 500 cap)
    msgs = [
        SimpleNamespace(
            id=9004,
            date=now - timedelta(minutes=5),
            document=SimpleNamespace(size=50, attributes=[SimpleNamespace(file_name="cookies_dump.txt")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=9003,
            date=now - timedelta(minutes=10),
            document=SimpleNamespace(size=6 * 1024**3, attributes=[SimpleNamespace(file_name="huge.rar")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=9002,
            date=now - timedelta(minutes=15),
            document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="empty.txt")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=9001,
            date=now - timedelta(minutes=20),
            document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="hit.txt")]),
            raw_text="",
        ),
    ]

    class _WritingClient(_FakeTelethonClient):
        async def download_media(self, msg, file, progress_callback=None):
            self.downloaded.append(msg.id)
            if msg.id == 9001:
                Path(file).write_text("https://portal.monitored.example:alice@monitored.example:StrongPass123\n", encoding="utf-8")
            else:
                Path(file).write_text("https://unrelated.example:bob@unrelated.example:pass123\n", encoding="utf-8")

    saved_checkpoints: list[dict] = []

    async def _on_checkpoint(cp: dict) -> None:
        saved_checkpoints.append(cp)

    scope = CollectionScope(
        company_domains=DEFAULT_SCOPE.company_domains,
        exclusion_patterns=DEFAULT_SCOPE.exclusion_patterns,
        on_checkpoint=_on_checkpoint,
    )
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: _WritingClient(msgs), settings=_deployment_settings(tmp_path),
    )
    res = await collector.collect(
        config={
            "channel": "@example_channel_1",
            "max_gb": 4,
            "catch_up": True,
            "exclude_filename_keywords": ["cookies"],
            "api_id": 12345,
            "api_hash": "abc",
        },
        checkpoint={"seen": existing_seen, "last_run": old_last_run},
        dry_run=False,
        scope=scope,
    )

    # Filtered (9004), oversized (9003), and 0-match (9002) persisted incrementally without advancing last_run.
    assert len(saved_checkpoints) == 3
    for cp in saved_checkpoints:
        assert cp["last_run"] == old_last_run
        assert 9001 not in cp["seen"]  # Hit file held out until atomic commit!
    assert {9004, 9003, 9002}.issubset(set(saved_checkpoints[-1]["seen"]))
    assert len(saved_checkpoints[-1]["seen"]) == 603  # Exceeds legacy 500 cap cleanly.

    # Final checkpoint includes hit file (9001) and advances last_run.
    assert res.updated_checkpoint is not None
    assert 9001 in res.updated_checkpoint["seen"]
    assert len(res.updated_checkpoint["seen"]) == 604
    assert res.updated_checkpoint["last_run"] != old_last_run


async def test_telegram_stops_cleanly_at_max_run_minutes_and_preserves_last_run(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "tg.session").write_bytes(b"synthetic session placeholder")
    now = datetime.now(UTC)
    old_last_run = (now - timedelta(hours=12)).strftime("%Y-%m-%d %H:%M:%S")
    msgs = [
        SimpleNamespace(
            id=8002,
            date=now - timedelta(minutes=5),
            document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="first_hit.txt")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=8001,
            date=now - timedelta(minutes=10),
            document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="second_file.txt")]),
            raw_text="",
        ),
    ]

    clock = [100.0]

    def _fake_monotonic() -> float:
        return clock[0]

    monkeypatch.setattr("app.collectors.telegram_channel.time.monotonic", _fake_monotonic)

    class _SlowFirstClient(_FakeTelethonClient):
        async def download_media(self, msg, file, progress_callback=None):
            self.downloaded.append(msg.id)
            Path(file).write_text("https://portal.monitored.example:alice@monitored.example:StrongPass123\n", encoding="utf-8")
            clock[0] += 1805.0  # Exceed 30-minute budget after first file

    progress_events: list[tuple[str, str]] = []

    async def _on_progress(level: str, msg: str) -> None:
        progress_events.append((level, msg))

    scope = CollectionScope(
        company_domains=DEFAULT_SCOPE.company_domains,
        exclusion_patterns=DEFAULT_SCOPE.exclusion_patterns,
        on_progress=_on_progress,
    )
    client = _SlowFirstClient(msgs)
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: client, settings=_deployment_settings(tmp_path),
    )
    res = await collector.collect(
        config={
            "channel": "@example_channel_1",
            "max_gb": 4,
            "max_run_minutes": 30,
            "catch_up": True,
            "api_id": 12345,
            "api_hash": "abc",
        },
        checkpoint={"seen": [7000], "last_run": old_last_run},
        dry_run=False,
        scope=scope,
    )

    assert client.downloaded == [8002]
    assert len(res.observations) == 1
    assert res.metrics["budget_reached"] is True
    assert res.updated_checkpoint is not None
    assert res.updated_checkpoint["last_run"] == old_last_run
    assert set(res.updated_checkpoint["seen"]) == {7000, 8002}
    assert any("max_run_minutes (30 min)" in msg for _, msg in progress_events)
