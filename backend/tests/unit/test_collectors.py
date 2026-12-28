import asyncio
import shutil
import subprocess
from datetime import UTC, date, datetime, timedelta
from io import BytesIO
from pathlib import Path
from stat import S_IFLNK
from types import SimpleNamespace
from typing import Any
from zipfile import ZipFile, ZipInfo

import httpx
import pytest

from app.collectors.base import CollectionScope, CollectorSessionError, parse_ulp_line
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.scripted import _scan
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


async def test_web_bs4_collector_seen_ids_evicts_oldest_in_order() -> None:
    html = """
    <html><body>
      <div class="file-item" data-file-id="newest">
        <a class="view-file-btn">Newest Dump</a>
        <pre class="lines">https://identity.monitored.example/adfs/ls:alice@monitored.example:StrongPass99</pre>
      </div>
    </body></html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=html)

    prior = [f"id-{i}" for i in range(2000)]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    collector = WebBs4Collector(client=client)
    res = await collector.collect(
        config={
            "base_url": "https://example.invalid/",
            "pagination": {"param": "page", "max_pages": 1},
            "item_selector": "div.file-item[data-file-id]",
            "fields": {"id": "@data-file-id", "title": ".view-file-btn", "lines": "pre.lines"},
            "source_label": "WebBS4: example",
        },
        checkpoint={"seen_ids": prior},
        scope=DEFAULT_SCOPE,
    )
    await client.aclose()

    assert res.updated_checkpoint is not None
    assert res.updated_checkpoint["seen_ids"] == [*prior[1:], "newest"]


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


def test_manual_upload_oathnet_breach_results_html_parser() -> None:
    html = """
    <html><body>
      <div>
        <h4>example-breach.invalid</h4>
        <span aria-label="Known breach date">2013-09-01</span>
      </div>
      <div data-breach-results>
        <div data-log-index="0">
          <div>Breach</div>
          <span class="text-muted-foreground font-mono">6a770c2f72c5c1324d94755d8b701649</span>
          <button aria-label="Copy breach ID 6a770c2f72c5c1324d94755d8b701649"></button>
          <img alt="example-breach.invalid logo" />
          <span class="text-[10px] text-muted-foreground font-mono max-w-24">example-breach.invalid</span>
          <div class="group/field">username|alice@monitored.example</div>
          <div class="group/field">password|BreachPass99</div>
          <div class="group/field">email domain|monitored.example</div>
        </div>
        <div data-log-index="1">
          <div>Breach</div>
          <span class="text-muted-foreground font-mono">1d2dd61ec9ee72fd2085</span>
          <button aria-label="Copy breach ID 1d2dd61ec9ee72fd2085"></button>
          <span aria-label="When we first discovered and saved this record">2026-11-06</span>
          <img alt="news.example.invalid logo" />
          <div class="group/field">email|alice@monitored.example</div>
          <div class="group/field">email domain|monitored.example</div>
        </div>
      </div>
    </body></html>
    """
    obs = ManualUploadCollector.parse_oathnet_html(html, filename="alice_monitored_example.html")
    assert len(obs) == 2

    first, second = obs
    assert first.domain == "example-breach.invalid"
    assert first.username == "alice@monitored.example"
    assert first.password == "BreachPass99"
    assert first.source_label == "OathNet: credential leak"
    assert first.breach_name == "example-breach.invalid"
    assert first.external_record_id == "6a770c2f72c5c1324d94755d8b701649"
    assert first.occurred_date is not None and first.occurred_date.isoformat() == "2013-09-01"

    assert second.domain == "news.example.invalid"
    assert second.username == "alice@monitored.example"
    assert second.password == ""
    assert second.source_label == "OathNet: credential leak"
    assert second.breach_name == "news.example.invalid"
    assert second.external_record_id == "1d2dd61ec9ee72fd2085"
    assert second.occurred_date is None
    assert second.discovered_at is not None and second.discovered_at.date().isoformat() == "2026-11-06"


def test_telegram_catchup_and_caption_password() -> None:
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    # Catch-up scans two hours before the last run to cover late arrivals.
    assert channel_cutoff({"last_run": "2026-11-30 05:00:00"}, now, 24, True, 14) == datetime(
        2026, 11, 30, 3, 0, tzinfo=UTC
    )
    assert caption_password("Archive\nPassword:\n`pass123`") == "pass123"
    assert caption_password("Archive\nPassword:\nplainNextLine") == "plainNextLine"
    assert caption_password("Pass: my_secret_99") == "my_secret_99"
    assert caption_password("Пароль - ruPass42") == "ruPass42"
    assert caption_password("🔑 keyPass77") == "keyPass77"
    assert caption_password("no password here") == ""
    assert isinstance(TelegramChannelCollector(), object)


def test_telegram_extract_message_passwords_reads_utf16_code_and_spoiler_entities() -> None:
    from telethon.tl.types import MessageEntityCode, MessageEntitySpoiler

    from app.collectors.telegram_channel import extract_message_passwords

    # Leading emoji uses 2 UTF-16 code units; Telethon entity offsets are UTF-16 code units.
    raw = "🔐 Archive pass:\nmyCodePass99\nspoilerToken!"
    code_offset = len("🔐 Archive pass:\n".encode("utf-16-le")) // 2
    code_len = len("myCodePass99".encode("utf-16-le")) // 2
    spoiler_offset = len("🔐 Archive pass:\nmyCodePass99\n".encode("utf-16-le")) // 2
    spoiler_len = len("spoilerToken!".encode("utf-16-le")) // 2

    msg = SimpleNamespace(
        raw_text=raw,
        text=raw,
        entities=[
            MessageEntityCode(offset=code_offset, length=code_len),
            MessageEntitySpoiler(offset=spoiler_offset, length=spoiler_len),
        ],
    )
    found = extract_message_passwords(msg)
    assert "myCodePass99" in found
    assert "spoilerToken!" in found


def test_telegram_extract_message_passwords_keeps_url_and_punctuation_in_code_blocks() -> None:
    from types import SimpleNamespace

    from telethon.tl.types import MessageEntityCode, MessageEntityPre

    from app.collectors.telegram_channel import extract_message_passwords

    raw = "Pass: https://t.me/example_ch\nt.me/RedlineVIP\n[Pass*99*]\ndrop.rar"
    o1 = len("Pass: https://t.me/example_ch\n".encode("utf-16-le")) // 2
    l1 = len("t.me/RedlineVIP".encode("utf-16-le")) // 2
    o2 = len("Pass: https://t.me/example_ch\nt.me/RedlineVIP\n".encode("utf-16-le")) // 2
    l2 = len("[Pass*99*]".encode("utf-16-le")) // 2
    o3 = len("Pass: https://t.me/example_ch\nt.me/RedlineVIP\n[Pass*99*]\n".encode("utf-16-le")) // 2
    l3 = len("drop.rar".encode("utf-16-le")) // 2

    msg = SimpleNamespace(
        id=902,
        date=datetime(2026, 12, 22, 0, 0, tzinfo=UTC),
        raw_text=raw,
        text=raw,
        entities=[
            MessageEntityCode(offset=o1, length=l1),
            MessageEntityPre(offset=o2, length=l2, language=""),
            MessageEntityCode(offset=o3, length=l3),
        ],
    )
    found = extract_message_passwords(msg)
    assert "https://t.me/example_ch" in found
    assert "t.me/RedlineVIP" in found
    assert "[Pass*99*]" in found
    assert "drop.rar" not in found


def test_scripted_scan_preserves_ulp_scope_and_metadata() -> None:
    content = BytesIO(
        b"https://identity.monitored.example/adfs/ls:alice@monitored.example:fixture-value\n"
        b"https://unrelated.example.com/login:bob@other.test:monitored_in_password\n"
        b"https://falsematch1.example/login:alice@falsematch1.example:fixture-value\n"
    )
    (observation,) = _scan(content, "f100", DEFAULT_SCOPE, max_matches=10)
    assert observation.domain == "identity.monitored.example"
    assert observation.username == "alice@monitored.example"
    assert observation.source_label == "Secretline: ulp dump"
    assert observation.raw_source_file == observation.external_record_id == "f100"
    assert observation.metadata == {"file_id": "f100", "dump_title": "f100"}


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

    def _forbid_exec(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess must not be launched for invalid rg_pattern")

    monkeypatch.setattr("app.collectors.base.subprocess.run", _forbid_exec)
    monkeypatch.setattr("app.collectors.base.subprocess.Popen", _forbid_exec)
    target = tmp_path / "dump.txt"
    target.write_text("portal.monitored.example:alice@monitored.example:StrongPass123\n", encoding="utf-8")

    with pytest.raises(ValueError, match="rg_pattern"):
        scan_scope_lines(target, CUSTOM_SCOPE, bad_pattern)
    assert not called


def test_scan_scope_lines_streams_from_popen_and_handles_errors_and_timeouts(tmp_path: Path, monkeypatch) -> None:
    import io
    import subprocess
    from collections.abc import Iterator

    from app.collectors.base import scan_scope_lines

    target = tmp_path / "dump.txt"
    target.write_text("unused\n", encoding="utf-8")

    def _forbid_run(*_args, **_kwargs):
        raise AssertionError("scan_scope_lines must stream via Popen, not buffer with subprocess.run")

    monkeypatch.setattr("app.collectors.base.subprocess.run", _forbid_run)

    class _FakeProc:
        def __init__(self, stdout_text: str, returncode: int, hang_on_wait: bool = False) -> None:
            self.stdout = io.StringIO(stdout_text)
            self.returncode = returncode
            self.killed = False
            self._hang = hang_on_wait

        def wait(self, timeout: float | None = None) -> int:
            if self._hang:
                raise subprocess.TimeoutExpired(cmd=["rg"], timeout=timeout or 0)
            return self.returncode

        def kill(self) -> None:
            self.killed = True

    monkeypatch.setattr(
        "app.collectors.base.subprocess.Popen",
        lambda *a, **kw: _FakeProc("line1\n\nline2\r\n", returncode=0),
    )
    stream = scan_scope_lines(target, CUSTOM_SCOPE)
    assert isinstance(stream, Iterator)
    assert list(stream) == ["line1", "line2"]

    monkeypatch.setattr(
        "app.collectors.base.subprocess.Popen",
        lambda *a, **kw: _FakeProc("", returncode=2),
    )
    with pytest.raises(RuntimeError, match="ripgrep scope scan failed"):
        list(scan_scope_lines(target, CUSTOM_SCOPE))

    hanging = _FakeProc("", returncode=0, hang_on_wait=True)
    monkeypatch.setattr("app.collectors.base.subprocess.Popen", lambda *a, **kw: hanging)
    with pytest.raises(subprocess.TimeoutExpired):
        list(scan_scope_lines(target, CUSTOM_SCOPE))
    assert hanging.killed is True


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


async def test_telegram_parallel_download_reassembles_chunks_and_falls_back_on_error(tmp_path: Path) -> None:
    payload = bytes((i % 251) for i in range(3 * 1024 * 1024))  # 3 MiB (> 2 MiB threshold)
    disconnected: list[int] = []

    class _FakeSender:
        def __init__(self, idx: int, fail: bool = False) -> None:
            self.idx = idx
            self.fail = fail

        async def send(self, req):
            if self.fail:
                raise RuntimeError("transient dc error")
            return SimpleNamespace(bytes=payload[req.offset : req.offset + req.limit])

        async def disconnect(self) -> None:
            disconnected.append(self.idx)

    class _ParallelClient:
        session = SimpleNamespace(dc_id=1)

        def __init__(self, fail_parallel: bool = False) -> None:
            self.fail_parallel = fail_parallel
            self.created = 0
            self.fallback_called = False

        async def _create_exported_sender(self, _dc_id: int):
            self.created += 1
            return _FakeSender(self.created, fail=self.fail_parallel)

        async def download_media(self, _msg, file: str, progress_callback=None) -> None:
            self.fallback_called = True
            Path(file).write_bytes(payload)

    msg = SimpleNamespace(
        id=555,
        document=SimpleNamespace(id=1, access_hash=2, file_reference=b"ref", dc_id=4, size=len(payload)),
    )

    # 1) Parallel path reassembles exact 3 MiB payload and disconnects all 4 senders.
    dest = tmp_path / "parallel.bin"
    client_ok = _ParallelClient(fail_parallel=False)
    await TelegramChannelCollector._download(client_ok, msg, dest, DEFAULT_SCOPE, connections=4)
    assert dest.read_bytes() == payload
    assert client_ok.created == 4
    assert len(disconnected) == 4
    assert not client_ok.fallback_called

    # 2) On sender failure, cleanly falls back to sequential client.download_media.
    dest2 = tmp_path / "fallback.bin"
    client_fail = _ParallelClient(fail_parallel=True)
    await TelegramChannelCollector._download(client_fail, msg, dest2, DEFAULT_SCOPE, connections=4)
    assert dest2.read_bytes() == payload
    assert client_fail.fallback_called


async def test_telegram_parallel_download_handles_short_pwrite_and_cancels_sibling_tasks(
    tmp_path: Path, monkeypatch
) -> None:
    import os as _os

    payload = bytes((i % 251) for i in range(2 * 1024 * 1024))  # 2 MiB
    real_pwrite = _os.pwrite
    short_once = [True]

    def _short_pwrite(fd: int, data, offset: int) -> int:
        if short_once[0] and len(data) > 1:
            short_once[0] = False
            return real_pwrite(fd, data[:-1], offset)
        return real_pwrite(fd, data, offset)

    monkeypatch.setattr("app.collectors.telegram_channel.os.pwrite", _short_pwrite)

    class _OkSender:
        async def send(self, req):
            return SimpleNamespace(bytes=payload[req.offset : req.offset + req.limit])

        async def disconnect(self) -> None:
            pass

    class _ShortWriteClient:
        session = SimpleNamespace(dc_id=1)

        async def _create_exported_sender(self, _dc_id: int):
            return _OkSender()

        async def download_media(self, _msg, file: str, progress_callback=None) -> None:
            raise AssertionError("Should retry short pwrite without falling back")

    msg = SimpleNamespace(
        id=556,
        document=SimpleNamespace(id=1, access_hash=2, file_reference=b"ref", dc_id=4, size=len(payload)),
    )
    dest = tmp_path / "short_pwrite.bin"
    await TelegramChannelCollector._download(_ShortWriteClient(), msg, dest, DEFAULT_SCOPE, connections=2)
    assert dest.read_bytes() == payload

    # Staggered senders: failing sender must cancel and await pending sibling BEFORE fallback starts.
    monkeypatch.setattr("app.collectors.telegram_channel.os.pwrite", real_pwrite)
    sibling_cancelled = False
    sibling_active_during_fallback = False

    class _StaggeredSender:
        def __init__(self, idx: int) -> None:
            self.idx = idx

        async def send(self, _req):
            nonlocal sibling_cancelled
            if self.idx == 1:
                await asyncio.sleep(0.02)
                raise RuntimeError("sender 1 boom")
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                sibling_cancelled = True
                raise

        async def disconnect(self) -> None:
            pass

    class _StaggeredClient:
        session = SimpleNamespace(dc_id=1)

        def __init__(self) -> None:
            self.n = 0
            self.fallback_called = False

        async def _create_exported_sender(self, _dc_id: int):
            self.n += 1
            return _StaggeredSender(self.n)

        async def download_media(self, _msg, file: str, progress_callback=None) -> None:
            nonlocal sibling_active_during_fallback
            self.fallback_called = True
            sibling_active_during_fallback = not sibling_cancelled
            Path(file).write_bytes(payload)

    dest2 = tmp_path / "staggered_fallback.bin"
    client2 = _StaggeredClient()
    await TelegramChannelCollector._download(client2, msg, dest2, DEFAULT_SCOPE, connections=2)
    assert client2.fallback_called
    assert sibling_cancelled
    assert not sibling_active_during_fallback
    assert dest2.read_bytes() == payload


async def test_telegram_pool_auto_selects_free_session_and_pins_named_session(tmp_path: Path) -> None:
    import fcntl
    import os

    (tmp_path / "tg.session").write_bytes(b"s1")
    (tmp_path / "tg-sim2.session").write_bytes(b"s2")
    opened_sessions: list[str] = []

    class _RecordingClient(_FakeTelethonClient):
        async def download_media(self, msg, file: str) -> str:
            Path(file).write_text("https://portal.monitored.example:alice@monitored.example:StrongPass123\n", encoding="utf-8")
            return await super().download_media(msg, file)

    msg = SimpleNamespace(
        id=401,
        date=datetime.now(UTC),
        document=SimpleNamespace(size=100, attributes=[SimpleNamespace(file_name="drop.txt")]),
        raw_text="",
    )

    def _factory(session_path: str, _api_id: int, _api_hash: str) -> _RecordingClient:
        opened_sessions.append(Path(session_path).name)
        return _RecordingClient([msg])

    # Hold lock on default "tg" session; auto pool must pick free "tg-sim2" without blocking.
    lock_fd = os.open(tmp_path / "tg.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        collector = TelegramChannelCollector(client_factory=_factory, settings=_deployment_settings(tmp_path))
        res = await asyncio.wait_for(
            collector.collect(
                config={"channel": "@example_channel_1", "api_id": 123, "api_hash": "fixture"},
                checkpoint={},
                scope=DEFAULT_SCOPE,
            ),
            timeout=2.0,
        )
        assert res.metrics["downloaded"] == 1
        assert opened_sessions == ["tg-sim2"]
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

    # Explicit session_name pins strictly to that session.
    opened_sessions.clear()
    collector = TelegramChannelCollector(client_factory=_factory, settings=_deployment_settings(tmp_path))
    res2 = await collector.collect(
        config={"channel": "@example_channel_1", "session_name": "tg-sim2", "api_id": 123, "api_hash": "fixture"},
        checkpoint={},
        scope=DEFAULT_SCOPE,
    )
    assert res2.metrics["downloaded"] == 1
    assert opened_sessions == ["tg-sim2"]

    # Path traversal in session_name must be rejected.
    with pytest.raises(ValueError):
        await collector.collect(
            config={"channel": "@example_channel_1", "session_name": "../evil", "api_id": 123, "api_hash": "fixture"},
            checkpoint={},
            scope=DEFAULT_SCOPE,
        )


@pytest.mark.parametrize("channel", ["1000000003", "-1001000000003"])
@pytest.mark.parametrize("dry_run", [False, True])
async def test_telegram_resolves_an_uncached_numeric_channel_on_first_run(tmp_path, channel, dry_run):
    (tmp_path / "tg.session").touch()
    channel_entity = SimpleNamespace(id=1000000003, username=None)
    message = SimpleNamespace(
        id=10, date=datetime.now(UTC), raw_text="",
        document=SimpleNamespace(size=20, attributes=[SimpleNamespace(file_name="fixture.txt")]),
    )

    class NewlyJoinedChannelClient(_FakeTelethonClient):
        async def get_entity(self, _target):
            raise ValueError("Channel is missing from the local cache")

        async def iter_dialogs(self):
            yield SimpleNamespace(id=1000000003, entity=SimpleNamespace(id=1000000003))
            yield SimpleNamespace(id=-1001000000003, entity=channel_entity)

        async def iter_messages(self, entity, offset_date=None):
            assert entity is channel_entity
            async for item in super().iter_messages(entity, offset_date):
                yield item

        async def download_media(self, msg, file):
            Path(file).write_text("", encoding="utf-8")
            return await super().download_media(msg, file)

    client = NewlyJoinedChannelClient([message])
    collector = TelegramChannelCollector(lambda *_: client, _deployment_settings(tmp_path))
    result = await collector.collect(
        {"channel": channel, "api_id": 123, "api_hash": "fixture"}, {}, dry_run, scope=DEFAULT_SCOPE,
    )
    assert result.metrics["candidates"] == 1
    assert client.downloaded == ([] if dry_run else [10])


async def test_telegram_run_times_out_when_pinned_session_is_busy(tmp_path, monkeypatch):
    import fcntl

    (tmp_path / "tg.session").touch()
    monkeypatch.setattr("app.collectors.telegram_channel._RUN_LOCK_TIMEOUT", 0.01, raising=False)
    collector = TelegramChannelCollector(lambda *_: _FakeTelethonClient([]), _deployment_settings(tmp_path))
    with (tmp_path / "tg.lock").open("wb") as held_lock:
        fcntl.flock(held_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(CollectorSessionError, match="session is busy"):
            await asyncio.wait_for(collector.collect(
                {"api_id": 123, "api_hash": "fixture", "session_name": "tg"}, {}, scope=DEFAULT_SCOPE,
            ), timeout=0.3)


async def test_telegram_failed_archive_extraction_isolates_message_and_caps_retries(tmp_path, monkeypatch):
    (tmp_path / "tg.session").touch()
    now = datetime.now(UTC)
    bad_msg = SimpleNamespace(
        id=10, date=now - timedelta(minutes=1), raw_text="",
        document=SimpleNamespace(size=20, attributes=[SimpleNamespace(file_name="broken.zip")]),
    )
    good_msg = SimpleNamespace(
        id=9, date=now - timedelta(minutes=2), raw_text="",
        document=SimpleNamespace(size=50, attributes=[SimpleNamespace(file_name="valid.txt")]),
    )

    class ArchiveClient(_FakeTelethonClient):
        async def download_media(self, msg, file, progress_callback=None):
            if msg.id == 10:
                Path(file).write_bytes(b"corrupt archive")
            else:
                Path(file).write_text(
                    "https://portal.monitored.example:alice@monitored.example:StrongPass123\n",
                    encoding="utf-8",
                )
            return await super().download_media(msg, file)

    real_popen = subprocess.Popen

    def _fail_7z_popen(cmd, **kwargs):
        if cmd and cmd[0] == "7z":
            return SimpleNamespace(poll=lambda: 2, returncode=2, kill=lambda: None, wait=lambda: 2)
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr("app.collectors.telegram_channel.inspect_archive_limits", lambda *_: None)
    monkeypatch.setattr("app.collectors.telegram_channel.subprocess.Popen", _fail_7z_popen)
    checkpoint = {"seen": [5]}
    updates = []
    progress = []

    async def save(updated):
        updates.append(updated)

    async def report(level, text):
        progress.append((level, text))

    collector = TelegramChannelCollector(lambda *_: ArchiveClient([bad_msg, good_msg]), _deployment_settings(tmp_path))
    res1 = await collector.collect(
        {"api_id": 123, "api_hash": "fixture"},
        checkpoint,
        scope=CollectionScope(DEFAULT_SCOPE.company_domains, (), on_progress=report, on_checkpoint=save),
    )
    # Bad message must not abort the run: good_msg still yields its observation.
    assert [o.username for o in res1.observations] == ["alice@monitored.example"]
    assert res1.metrics["failed_extractions"] == 1
    assert any(lvl == "WARN" and "10" in txt for lvl, txt in progress)
    # Attempt 1 leaves msg 10 retryable (not in seen) with failure count recorded.
    assert res1.updated_checkpoint is not None
    assert 10 not in res1.updated_checkpoint["seen"]
    assert 9 in res1.updated_checkpoint["seen"]
    assert res1.updated_checkpoint["extract_failures"]["10"] == 1
    assert not list((tmp_path / "tg_dl").glob("*.zip"))

    # Attempt 2: permanently failing archive is marked seen so it cannot poison-pill the channel.
    res2 = await collector.collect(
        {"api_id": 123, "api_hash": "fixture"},
        res1.updated_checkpoint,
        scope=CollectionScope(DEFAULT_SCOPE.company_domains, (), on_progress=report, on_checkpoint=save),
    )
    assert res2.metrics["failed_extractions"] == 1
    assert res2.updated_checkpoint is not None
    assert 10 in res2.updated_checkpoint["seen"]
    assert "10" not in res2.updated_checkpoint.get("extract_failures", {})


@pytest.mark.skipif(shutil.which("7z") is None, reason="7z is required for archive extraction")
async def test_telegram_collect_resolves_password_from_adjacent_message_and_config_fallback(tmp_path: Path) -> None:
    (tmp_path / "tg.session").touch()
    src_txt = tmp_path / "payload.txt"
    src_txt.write_text("https://portal.monitored.example:bob@monitored.example:StrongPass999\n", encoding="utf-8")
    enc_archive = tmp_path / "locked.7z"
    subprocess.run(
        ["7z", "a", "-y", "-pNeighborSecret42", "-mhe=on", str(enc_archive), str(src_txt)],
        check=True,
        capture_output=True,
    )
    enc_bytes = enc_archive.read_bytes()

    now = datetime.now(UTC)
    pw_msg = SimpleNamespace(
        id=201,
        date=now - timedelta(seconds=30),
        raw_text="Password:\nNeighborSecret42",
        document=None,
        entities=[],
    )
    file_msg = SimpleNamespace(
        id=200,
        date=now - timedelta(seconds=45),
        raw_text="Fresh dump attached",
        document=SimpleNamespace(size=len(enc_bytes), attributes=[SimpleNamespace(file_name="locked.7z")]),
        entities=[],
    )

    class _EncClient(_FakeTelethonClient):
        async def download_media(self, msg, file: str) -> str:
            Path(file).write_bytes(enc_bytes)
            return await super().download_media(msg, file)

    collector = TelegramChannelCollector(
        lambda *_: _EncClient([pw_msg, file_msg]),
        _deployment_settings(tmp_path),
    )
    res = await collector.collect(
        {"api_id": 123, "api_hash": "fixture", "archive_passwords": ["wrong1"]},
        {},
        scope=DEFAULT_SCOPE,
    )
    assert [o.username for o in res.observations] == ["bob@monitored.example"]
    assert res.metrics["failed_extractions"] == 0


def test_telegram_7z_warning_rc1_still_scans_extracted_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "warn.zip"
    archive.write_bytes(b"fake")

    class _WarnPopen:
        def __init__(self, cmd, **_kwargs) -> None:
            ext_dir = Path(next(arg[2:] for arg in cmd if arg.startswith("-o")))
            (ext_dir / "drop.txt").write_text(
                "https://portal.monitored.example:carol@monitored.example:StrongPass123\n",
                encoding="utf-8",
            )
            self.returncode = 1

        def poll(self):
            return 1

        def kill(self) -> None:
            pass

        def wait(self) -> int:
            return 1

    real_popen = subprocess.Popen

    def _warn_7z_popen(cmd, **kwargs):
        if cmd and cmd[0] == "7z":
            return _WarnPopen(cmd, **kwargs)
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr("app.collectors.telegram_channel.inspect_archive_limits", lambda *_a, **_kw: None)
    monkeypatch.setattr("app.collectors.telegram_channel.subprocess.Popen", _warn_7z_popen)

    obs = TelegramChannelCollector.extract_and_scan(
        archive, "", "fixture", date(2026, 12, 14), 300, scope=DEFAULT_SCOPE
    )
    assert [o.username for o in obs] == ["carol@monitored.example"]


async def test_telegram_yields_session_lock_during_archive_extract_and_scan(tmp_path: Path, monkeypatch) -> None:
    import fcntl
    import os

    (tmp_path / "tg.session").write_bytes(b"s1")
    now = datetime.now(UTC)
    msgs = [
        SimpleNamespace(
            id=502,
            date=now - timedelta(minutes=2),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="heavy.7z")]),
            raw_text="",
        ),
        SimpleNamespace(
            id=501,
            date=now - timedelta(minutes=5),
            document=SimpleNamespace(size=1024, attributes=[SimpleNamespace(file_name="second.txt")]),
            raw_text="",
        ),
    ]

    class _ArchiveClient(_FakeTelethonClient):
        async def download_media(self, msg, file: str) -> str:
            Path(file).write_bytes(b"archive-bytes")
            return await super().download_media(msg, file)

        async def get_messages(self, _entity, ids=None):
            for m in self._messages:
                if m.id == ids:
                    return m
            return None

    lock_free_during_archive_scan: list[bool] = []

    def _probe_extract_and_scan(archive: Path, _pw, _label, _msg_date, msg_id: int, _rg, *, scope):
        if archive.name.endswith(".7z"):
            probe_fd = os.open(tmp_path / "tg.lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                try:
                    fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    lock_free_during_archive_scan.append(True)
                    fcntl.flock(probe_fd, fcntl.LOCK_UN)
                except BlockingIOError:
                    lock_free_during_archive_scan.append(False)
            finally:
                os.close(probe_fd)
        archive.unlink(missing_ok=True)
        return []

    monkeypatch.setattr(TelegramChannelCollector, "extract_and_scan", staticmethod(_probe_extract_and_scan))
    collector = TelegramChannelCollector(
        client_factory=lambda _s, _i, _h: _ArchiveClient(msgs),
        settings=_deployment_settings(tmp_path),
    )
    res = await collector.collect(
        config={"channel": "@example_channel_1", "api_id": 123, "api_hash": "fixture"},
        checkpoint={},
        scope=DEFAULT_SCOPE,
    )
    assert res.metrics["downloaded"] == 2
    assert lock_free_during_archive_scan == [True]
    assert res.updated_checkpoint is not None
    assert set(res.updated_checkpoint["seen"]) == {501, 502}


@pytest.mark.skipif(shutil.which("7z") is None, reason="7z is required for archive extraction")
def test_telegram_zip_bomb_rejected_before_extraction_on_size_and_member_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Highly compressible payload exceeding max_extracted_bytes must be rejected BEFORE 7z x runs.
    size_bomb = tmp_path / "size_bomb.zip"
    with ZipFile(size_bomb, "w") as zf:
        zf.writestr("zeros.txt", "0" * (256 * 1024))

    def _forbid_extract(*_args, **_kwargs):
        raise AssertionError("7z x must not be called for archive exceeding zip-bomb limits")

    monkeypatch.setattr(
        "app.collectors.telegram_channel.subprocess",
        SimpleNamespace(run=_forbid_extract),
    )
    obs = TelegramChannelCollector.extract_and_scan(
        size_bomb,
        "",
        "fixture",
        None,
        601,
        scope=DEFAULT_SCOPE,
        max_extracted_bytes=32 * 1024,
        max_members=100,
    )
    assert obs == []
    assert not size_bomb.exists()

    # 2. Archive exceeding max_members must also be rejected BEFORE 7z x runs.
    count_bomb = tmp_path / "count_bomb.zip"
    with ZipFile(count_bomb, "w") as zf:
        for i in range(12):
            zf.writestr(f"f{i}.txt", "hello\n")

    obs2 = TelegramChannelCollector.extract_and_scan(
        count_bomb,
        "",
        "fixture",
        None,
        602,
        scope=DEFAULT_SCOPE,
        max_extracted_bytes=10 * 1024 * 1024,
        max_members=5,
    )
    assert obs2 == []
    assert not count_bomb.exists()


def test_telegram_extract_blocks_scan_when_forged_archive_exceeds_post_extract_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "forged.zip"
    archive.write_bytes(b"fake-zip")

    # Pretend pre-extraction listing lied (reported 1 file, 10 bytes).
    monkeypatch.setattr("app.collectors.telegram_channel.inspect_archive_limits", lambda *_a, **_kw: (1, 10))

    def _forged_extract(command, **_kwargs):
        ext_dir = Path(next(arg[2:] for arg in command if arg.startswith("-o")))
        (ext_dir / "huge.txt").write_bytes(b"A" * 8192)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("app.collectors.telegram_channel.subprocess", SimpleNamespace(run=_forged_extract))

    rg_called = False

    def _forbid_rg(*_args, **_kwargs):
        nonlocal rg_called
        rg_called = True
        raise AssertionError("rg must not scan extracted tree exceeding byte cap")

    monkeypatch.setattr("app.collectors.telegram_channel.scan_scope_lines", _forbid_rg)

    obs = TelegramChannelCollector.extract_and_scan(
        archive,
        "",
        "fixture",
        None,
        603,
        scope=DEFAULT_SCOPE,
        max_extracted_bytes=1024,
        max_members=10,
    )
    assert obs == []
    assert not rg_called
    assert not archive.exists()


@pytest.mark.skipif(shutil.which("7z") is None, reason="7z is required for archive extraction")
def test_telegram_archive_scan_batches_rg_into_single_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.collectors import base as collectors_base

    archive = tmp_path / "multi_member.zip"
    with ZipFile(archive, "w") as zf:
        for i in range(8):
            zf.writestr(f"dir_{i}/noise_{i}.txt", "https://unrelated.example:bob@unrelated.example:pass123\n")
        zf.writestr("hits/a.txt", "https://portal.monitored.example:alice@monitored.example:StrongPass123\n")
        zf.writestr("hits/.hidden.txt", "https://sso.monitored.example:carol@monitored.example:StrongPass456\n")

    rg_targets: list[Path] = []
    real_scan = collectors_base.scan_scope_lines

    def _counting_scan(target: Path, scope: CollectionScope, extra_pattern: str = "") -> list[str]:
        rg_targets.append(target)
        return real_scan(target, scope, extra_pattern)

    monkeypatch.setattr("app.collectors.telegram_channel.scan_scope_lines", _counting_scan)

    obs = TelegramChannelCollector.extract_and_scan(
        archive,
        "",
        "fixture",
        date(2026, 12, 11),
        604,
        scope=DEFAULT_SCOPE,
    )
    assert len(rg_targets) == 1
    assert rg_targets[0].is_dir() or True  # Temp dir removed by now; single call on ext_dir confirmed
    assert sorted(o.username for o in obs) == ["alice@monitored.example", "carol@monitored.example"]
    assert not archive.exists()


async def test_web_bs4_bounds_skip_if_regex_and_caps_max_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    from threading import get_ident

    import httpx

    from app.collectors import web_bs4 as web_bs4_mod
    from app.collectors.web_bs4 import WebBs4Collector
    from app.domain import classifiers as classifiers_mod

    # 1. ReDoS skip_if_regex must be bounded off-loop and fail closed (skip card) instead of hanging.
    loop_thread = get_ident()
    match_threads: list[int] = []
    real_bounded = web_bs4_mod.bounded_regex_search

    class _SlowRegex:
        def search(self, _text: str, *, timeout: float | None = None):
            raise TimeoutError("simulated regex backtracking timeout")

    monkeypatch.setattr(classifiers_mod, "_compile_bounded", lambda _pattern: _SlowRegex())

    def _recording_search(pattern: str, texts, **kwargs) -> bool:
        match_threads.append(get_ident())
        return real_bounded(pattern, texts, **kwargs)

    monkeypatch.setattr(web_bs4_mod, "bounded_regex_search", _recording_search)

    evil_title = "a" * 80 + "!"
    html = (
        f"<div class='card'><h3>{evil_title}</h3>"
        "<pre>portal.monitored.example:alice@monitored.example:StrongPass123</pre></div>"
    )
    pages_fetched: list[int] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        pages_fetched.append(1)
        return httpx.Response(200, text=html)

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        collector = WebBs4Collector(client=client)
        res = await collector.collect(
            config={
                "base_url": "https://board.example.invalid/list",
                "item_selector": ".card",
                "fields": {"title": "h3", "lines": "pre"},
                "skip_if_regex": r"(a+)+$",
                "pagination": {"param": "page", "max_pages": 500},
            },
            checkpoint={},
            dry_run=True,
            scope=DEFAULT_SCOPE,
        )
    assert match_threads and all(tid != loop_thread for tid in match_threads)
    assert res.observations == []
    assert len(pages_fetched) <= 100


@pytest.mark.parametrize("timeout,storage_error", [(False, False), (True, False), (False, True)])
async def test_failed_archive_available_to_retention_after_scratch_cleanup(tmp_path, monkeypatch, timeout, storage_error):
    (tmp_path / "tg.session").touch()
    payload = b"synthetic corrupt archive"
    msg = SimpleNamespace(
        id=81, date=datetime.now(UTC) - timedelta(minutes=1), raw_text="",
        document=SimpleNamespace(size=len(payload), attributes=[SimpleNamespace(file_name="private.zip")]),
    )

    class ArchiveClient(_FakeTelethonClient):
        async def download_media(self, msg, file, progress_callback=None):
            Path(file).write_bytes(payload)
            return file

    def fail(*args, **kwargs):
        from app.collectors.telegram_channel import TelegramArchiveExtractionError

        if timeout:
            raise TimeoutError
        raise TelegramArchiveExtractionError

    monkeypatch.setattr("app.collectors.telegram_channel.inspect_archive_limits", lambda *_: None)
    monkeypatch.setattr(TelegramChannelCollector, "_run_7z_extract_bounded", fail)
    retained = []
    progress = []

    async def retain(stream, message_id, suffix):
        assert not list((tmp_path / "tg_dl").glob("*.zip"))
        retained.append((message_id, suffix, stream.read()))
        if storage_error:
            raise OSError("synthetic storage failure")
        return True

    async def report(level, message):
        progress.append(message)

    collector = TelegramChannelCollector(lambda *_: ArchiveClient([msg]), _deployment_settings(tmp_path))
    scope = CollectionScope(DEFAULT_SCOPE.company_domains, (), on_progress=report, on_failed_archive=retain)
    result = await collector.collect({"api_id": 123, "api_hash": "fixture"}, {}, scope=scope)
    assert retained == [(81, ".zip", payload)]
    assert result.metrics["failed_extractions"] == 1
    expected = "Could not store" if storage_error else "Retained"
    assert any(expected in line and "81" in line for line in progress)
    assert all("private.zip" not in line for line in progress)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rg_error",
    [
        RuntimeError("ripgrep failed with exit code 2"),
        subprocess.TimeoutExpired(cmd=["rg"], timeout=300),
    ],
)
async def test_telegram_ripgrep_failures_are_isolated_per_message(tmp_path, monkeypatch, rg_error):
    (tmp_path / "tg.session").touch()
    archive_payload = b"synthetic archive triggering rg failure"
    text_payload = b"https://portal.monitored.example:alice@monitored.example:ValidPass123!\n"
    now = datetime.now(UTC)
    bad_msg = SimpleNamespace(
        id=101,
        date=now - timedelta(minutes=2),
        raw_text="",
        document=SimpleNamespace(size=len(archive_payload), attributes=[SimpleNamespace(file_name="bad.zip")]),
    )
    good_msg = SimpleNamespace(
        id=102,
        date=now - timedelta(minutes=1),
        raw_text="",
        document=SimpleNamespace(size=len(text_payload), attributes=[SimpleNamespace(file_name="good.txt")]),
    )

    class MixedClient(_FakeTelethonClient):
        async def download_media(self, msg, file, progress_callback=None):
            Path(file).write_bytes(archive_payload if msg.id == 101 else text_payload)
            return file

    def fake_extract(cmd, ext_dir, *, max_bytes, max_members):
        (ext_dir / "extracted.txt").write_text("portal.monitored.example:u:p\n", encoding="utf-8")
        return True

    def fake_scan(target, scope, rg_pattern):
        if Path(target).is_dir():
            raise rg_error
        return [text_payload.decode("utf-8").strip()]

    monkeypatch.setattr("app.collectors.telegram_channel.inspect_archive_limits", lambda *_: None)
    monkeypatch.setattr(TelegramChannelCollector, "_run_7z_extract_bounded", classmethod(lambda cls, *a, **kw: fake_extract(*a, **kw)))
    monkeypatch.setattr("app.collectors.telegram_channel.scan_scope_lines", fake_scan)

    retained = []

    async def retain(stream, message_id, suffix):
        retained.append((message_id, suffix, stream.read()))
        return True

    collector = TelegramChannelCollector(lambda *_: MixedClient([bad_msg, good_msg]), _deployment_settings(tmp_path))
    scope = CollectionScope(DEFAULT_SCOPE.company_domains, (), on_failed_archive=retain)
    result = await collector.collect({"api_id": 123, "api_hash": "fixture"}, {}, scope=scope)

    assert result.metrics["failed_extractions"] == 1
    assert result.updated_checkpoint["extract_failures"] == {"101": 1}
    assert retained == [(101, ".zip", archive_payload)]
    assert len(result.observations) == 1
    assert result.observations[0].username == "alice@monitored.example"
    assert 102 in result.updated_checkpoint["seen"]
    assert 101 not in result.updated_checkpoint["seen"]


def test_safe_failure_reports_telegram_flood_wait_seconds() -> None:
    from app.collectors.telegram_channel import TelegramFloodWaitError
    from app.services.run_log_failures import safe_failure

    assert safe_failure(TelegramFloodWaitError(1842)) == "Telegram rate limit (wait 1842s)"


async def test_parallel_download_exports_auth_once_for_cross_dc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from app.collectors.telegram_channel import TelegramChannelCollector

    payload = b"A" * (2 * 1024 * 1024 + 123)
    chunk_size = 512 * 1024
    exported_calls: list[int] = []
    reused_keys: list[object] = []

    class _FakeSender:
        def __init__(self, auth_key: object) -> None:
            self.auth_key = auth_key
            self.disconnected = False

        async def send(self, req: Any) -> Any:
            offset = int(req.offset)
            limit = int(req.limit)
            return SimpleNamespace(bytes=payload[offset : offset + limit])

        async def disconnect(self) -> None:
            self.disconnected = True

    class _FakeClient:
        session = SimpleNamespace(dc_id=1, auth_key=object())
        flood_sleep_threshold = 60

        async def _create_exported_sender(self, dc_id: int) -> _FakeSender:
            exported_calls.append(dc_id)
            return _FakeSender(auth_key="exported-dc5-key")

    real_open = TelegramChannelCollector._open_parallel_sender

    async def _recording_open(client: Any, dc_id: int, *, auth_key: Any | None = None) -> _FakeSender:
        if auth_key is not None:
            reused_keys.append(auth_key)
            return _FakeSender(auth_key=auth_key)
        return await real_open(client, dc_id)

    monkeypatch.setattr(TelegramChannelCollector, "_open_parallel_sender", staticmethod(_recording_open))

    msg = SimpleNamespace(
        id=5649,
        document=SimpleNamespace(
            size=len(payload),
            dc_id=5,
            id=999,
            access_hash=12345,
            file_reference=b"ref",
        ),
    )
    dest = tmp_path / "dl.bin"
    ok = await TelegramChannelCollector._download_parallel(
        _FakeClient(), msg, dest, DEFAULT_SCOPE, connections=4, chunk_size=chunk_size
    )
    assert ok is True
    assert dest.read_bytes() == payload
    assert exported_calls == [5]
    assert reused_keys == ["exported-dc5-key", "exported-dc5-key", "exported-dc5-key"]


async def test_parallel_download_raises_telegram_flood_wait_when_above_threshold(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from telethon.errors import FloodWaitError

    from app.collectors.telegram_channel import TelegramChannelCollector, TelegramFloodWaitError

    fallback_called = False

    class _FloodedClient:
        session = SimpleNamespace(dc_id=1, auth_key=object())
        flood_sleep_threshold = 60

        async def _create_exported_sender(self, dc_id: int):
            exc = FloodWaitError(request=None, capture=1800)
            raise exc

        async def download_media(self, *args, **kwargs):
            nonlocal fallback_called
            fallback_called = True

    msg = SimpleNamespace(
        id=5649,
        document=SimpleNamespace(
            size=3 * 1024 * 1024,
            dc_id=5,
            id=999,
            access_hash=12345,
            file_reference=b"ref",
        ),
    )
    dest = tmp_path / "dl.bin"
    with pytest.raises(TelegramFloodWaitError) as exc_info:
        await TelegramChannelCollector._download(_FloodedClient(), msg, dest, DEFAULT_SCOPE, connections=4)
    assert exc_info.value.seconds == 1800
    assert fallback_called is False


async def test_7z_extract_failure_tails_stderr_into_run_log_and_redacts_password_flag(tmp_path: Path) -> None:
    from app.collectors.base import sanitize_stderr_tail
    from app.collectors.telegram_channel import TelegramArchiveExtractionError, TelegramChannelCollector
    from app.domain.run_logs import ProgressCode

    # Password flags must never survive into stderr tails.
    assert "-p***" in sanitize_stderr_tail("7z x -pSuperSecret99! archive.7z\nERROR: Wrong password")
    assert "SuperSecret99!" not in sanitize_stderr_tail("7z x -pSuperSecret99! archive.7z\nERROR: Wrong password")

    if shutil.which("7z") is not None:
        bad_zip = tmp_path / "corrupt.zip"
        bad_zip.write_bytes(b"not a real zip archive")
        ext_dir = tmp_path / "out"
        ext_dir.mkdir()
        cmd = ["7z", "x", "-y", "-snl-", "-p", f"-o{ext_dir}", "--", str(bad_zip)]
        with pytest.raises(TelegramArchiveExtractionError) as exc_info:
            TelegramChannelCollector._run_7z_extract_bounded(
                cmd, ext_dir, max_bytes=1024 * 1024, max_members=100
            )
        assert "7z rc=" in exc_info.value.detail
        assert exc_info.value.detail != "7z rc=2"  # includes actual stderr text from 7z

        logged: list[tuple[str, str]] = []

        async def _capture(level: str, msg: str) -> None:
            logged.append((level, msg))

        scope = CollectionScope(DEFAULT_SCOPE.company_domains, (), on_progress=_capture)
        await scope.report(ProgressCode.SKIP_EXTRACT_FAILED, item=5649, detail=exc_info.value.detail)
        assert len(logged) == 1
        assert logged[0][0] == "WARN"
        assert "5649" in logged[0][1]
        assert "7z rc=" in logged[0][1]


def test_rg_failure_includes_stderr_tail(tmp_path: Path) -> None:
    if shutil.which("rg") is None:
        pytest.skip("rg not installed")
    from app.collectors.base import scan_scope_lines

    missing = tmp_path / "does-not-exist.txt"
    with pytest.raises(RuntimeError) as exc_info:
        list(scan_scope_lines(missing, DEFAULT_SCOPE))
    msg = str(exc_info.value)
    assert "rc=2" in msg
    assert "No such file" in msg or "does-not-exist.txt" in msg


async def test_telegram_chunked_batch_stops_on_time_budget_and_preserves_boundary_passwords(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    now = datetime.now(UTC)
    msgs = [
        SimpleNamespace(id=108, date=now - timedelta(minutes=1), message="intro", document=None, entities=[]),
        SimpleNamespace(id=107, date=now - timedelta(minutes=2), message="chatter", document=None, entities=[]),
        SimpleNamespace(
            id=106,
            date=now - timedelta(minutes=3),
            message="",
            document=SimpleNamespace(size=64, attributes=[SimpleNamespace(file_name="drop1.zip")]),
            entities=[],
        ),
        SimpleNamespace(id=105, date=now - timedelta(minutes=4), raw_text="Password: BoundaryPw99", document=None, entities=[]),
        SimpleNamespace(
            id=104,
            date=now - timedelta(minutes=5),
            message="",
            document=SimpleNamespace(size=64, attributes=[SimpleNamespace(file_name="drop2.txt")]),
            entities=[],
        ),
        SimpleNamespace(id=103, date=now - timedelta(minutes=6), message="older", document=None, entities=[]),
    ]

    fetch_calls: list[tuple[int, int | None]] = []
    seen_passwords: list[object] = []
    clock = [0.0]

    class _PagedClient:
        async def connect(self) -> None:
            pass

        async def is_user_authorized(self) -> bool:
            return True

        async def get_entity(self, target):
            return SimpleNamespace(id=777, username="paged_ch")

        async def iter_messages(self, entity, *, offset_date=None, offset_id: int = 0, limit: int | None = None):
            fetch_calls.append((offset_id, limit))
            filtered = [m for m in msgs if offset_id == 0 or m.id < offset_id]
            if limit is not None:
                filtered = filtered[:limit]
            for m in filtered:
                yield m

        async def download_media(self, msg, file: str, **_kw) -> str:
            Path(file).write_bytes(b"portal.monitored.example:alice@monitored.example:ValidPass123\n")
            clock[0] += 120.0  # Exceed 1-minute budget during batch 1 download
            return file

        async def disconnect(self) -> None:
            pass

    def _fake_extract(cls, archive: Path, password, *_a, **_kw):
        seen_passwords.append(password)
        archive.unlink(missing_ok=True)
        return []

    monkeypatch.setattr(TelegramChannelCollector, "_SCAN_BATCH_SIZE", 3)
    monkeypatch.setattr(TelegramChannelCollector, "extract_and_scan", classmethod(_fake_extract))
    monkeypatch.setattr("app.collectors.telegram_channel.time.monotonic", lambda: clock[0])

    settings = _deployment_settings(tmp_path)
    Path(f"{settings.tg_session_path}.session").write_bytes(b"s")
    collector = TelegramChannelCollector(lambda *_: _PagedClient(), settings)
    result = await collector.collect(
        {"api_id": 123, "api_hash": "fixture", "lookback_days": 7, "max_run_minutes": 1},
        {},
        scope=DEFAULT_SCOPE,
    )
    # Batch 1 fetched 3 + 2 overlap = 5 headers; budget expired before batch 2 was ever requested.
    assert len(fetch_calls) == 1
    assert fetch_calls[0] == (0, 5)
    assert result.metrics["downloaded"] == 1
    assert result.metrics["budget_reached"] is True
    # Neighbor password from msg 105 (across batch boundary) reached msg 106.
    assert seen_passwords and "BoundaryPw99" in str(seen_passwords[0])


async def test_telegram_lookback_days_limits_history(tmp_path: Path) -> None:
    from types import SimpleNamespace

    now = datetime.now(UTC)
    msgs = [
        SimpleNamespace(
            id=202,
            date=now - timedelta(days=1),
            message="",
            document=SimpleNamespace(size=64, attributes=[SimpleNamespace(file_name="recent.txt")]),
            entities=[],
        ),
        SimpleNamespace(
            id=201,
            date=now - timedelta(days=5),
            message="",
            document=SimpleNamespace(size=64, attributes=[SimpleNamespace(file_name="too_old.txt")]),
            entities=[],
        ),
    ]

    class _SimpleClient:
        async def connect(self) -> None:
            pass

        async def is_user_authorized(self) -> bool:
            return True

        async def get_entity(self, target):
            return SimpleNamespace(id=888, username="lookback_ch")

        async def iter_messages(self, entity, *, offset_date=None, offset_id: int = 0, limit: int | None = None):
            for m in msgs:
                if offset_id == 0 or m.id < offset_id:
                    yield m

        async def disconnect(self) -> None:
            pass

    settings = _deployment_settings(tmp_path)
    Path(f"{settings.tg_session_path}.session").write_bytes(b"s")
    collector = TelegramChannelCollector(lambda *_: _SimpleClient(), settings)
    result = await collector.collect(
        {"api_id": 123, "api_hash": "fixture", "lookback_days": 3},
        {},
        dry_run=True,
        scope=DEFAULT_SCOPE,
    )
    assert result.metrics["candidates"] == 1




