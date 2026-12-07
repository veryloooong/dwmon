import os
from pathlib import Path

import pytest


def test_script_policy_separates_page_and_download_routes():
    from app.script_runtime.protocol import FetchPolicy

    assert FetchPolicy(pages={"listing.example.test": ["/public"]}, downloads={}).pages
    with pytest.raises(ValueError):
        FetchPolicy(pages={"listing.example.test": ["/public"]}, downloads={"listing.example.test": ["/public/files"]})


def test_broker_validates_the_origin_and_route_before_network():
    from app.script_runtime.broker import authorized_url

    policy = {"listing.example.test": ["/public"]}
    assert authorized_url("https://listing.example.test/public/page", policy).path == "/public/page"
    for url in (
        "http://listing.example.test/public/page", "https://other.example.test/public/page",
        "https://listing.example.test/publicity", "https://listing.example.test/public/%2e%2e/private",
    ):
        with pytest.raises(ValueError):
            authorized_url(url, policy)


def test_fetch_broker_checks_redirect_policy_before_opening_a_second_connection(monkeypatch):
    from app.script_runtime import broker as module
    from app.script_runtime.protocol import FetchPolicy

    contacts = []

    class Redirect:
        status = 302

        def getheader(self, _name):
            return "https://unapproved.example.test/private"

    class Connection:
        def __init__(self, host, _address, _timeout):
            contacts.append(host)

        def request(self, *_args, **_kwargs):
            return None

        def getresponse(self):
            return Redirect()

        def close(self):
            return None

    monkeypatch.setattr(module, "_public_addresses", lambda _host: ["192.0.2.1"])
    monkeypatch.setattr(module, "_PinnedHTTPS", Connection)
    broker = module.FetchBroker(FetchPolicy(pages={"listing.example.test": ["/"]}, downloads={}))
    with pytest.raises(ValueError, match="outside the approved policy"):
        broker.page("https://listing.example.test/")
    assert contacts == ["listing.example.test"]


@pytest.mark.skipif(not os.getenv("DWMON_TEST_SCRIPT_ROOT"), reason="requires an isolated Python root filesystem")
async def test_bubblewrap_hides_host_and_disables_direct_network(tmp_path, monkeypatch):
    from app.script_runtime.broker import FetchBroker
    from app.script_runtime.protocol import FetchPolicy
    from app.script_runtime.runner import HostRunner

    sentinel = tmp_path / "synthetic-host-file"
    sentinel.touch()
    monkeypatch.setenv("DWMON_SYNTHETIC_SENTINEL", "fixture")
    code = f"""
import json, os, socket
assert not os.path.exists({str(sentinel)!r})
assert 'DWMON_SYNTHETIC_SENTINEL' not in os.environ
assert set(name for _, name in socket.if_nameindex()) <= {{'lo'}}
assert json.loads(input()) == {{'seen_ids': []}}
print(json.dumps({{'op': 'done', 'skipped': 0}}), flush=True)
"""
    runner = HostRunner(Path(os.environ["DWMON_TEST_SCRIPT_ROOT"]), tmp_path)
    policy = FetchPolicy(pages={"listing.example.test": ["/"]}, downloads={})
    assert await runner.discover(code, [], FetchBroker(policy)) == ({}, [], 0)
    assert tuple(tmp_path.iterdir()) == (sentinel,)


@pytest.mark.skipif(not os.getenv("DWMON_TEST_SCRIPT_ROOT"), reason="requires an isolated Python root filesystem")
async def test_passive_secretline_fixture_matches_approved_legacy_discovery(tmp_path):
    from app.collectors.custom.secretline import SecretlineCollector
    from app.script_runtime.broker import FetchBroker
    from app.script_runtime.protocol import FetchPolicy
    from app.script_runtime.runner import HostRunner

    index = '<div class="file-item" data-file-id="item1">Free</div><div class="file-item file-item--vip" data-file-id="vip">VIP</div>'
    detail = '<a href="https://pixeldrain.com/u/test123">Public mirror</a>'
    pages = {"https://secretline.top/?page=1": index, "https://secretline.top/file/item1": detail}

    class FixtureBroker(FetchBroker):
        def page(self, url: str) -> str:
            return pages[url]

    runner = HostRunner(Path(os.environ["DWMON_TEST_SCRIPT_ROOT"]), tmp_path)
    policy = FetchPolicy(pages={"secretline.top": ["/", "/file"]}, downloads={"pixeldrain.com": ["/api/file"]})
    script = Path("examples/secretline_passive.py").read_text(encoding="utf-8")
    files, ignored, skipped = await runner.discover(script, [], FixtureBroker(policy))
    old_items, _ = SecretlineCollector.parse_index_page(index)
    expected = {
        item["file_id"]: SecretlineCollector.extract_mirrors(detail)["pixeldrain"]
        for item in old_items if not item["is_vip"]
    }
    assert files == expected
    assert ignored == []
    assert skipped == 1


async def test_sandbox_server_isolates_env_and_executes_secretline_passive(tmp_path, monkeypatch):
    from app.collectors.custom.secretline import SecretlineCollector
    from app.script_runtime.broker import FetchBroker
    from app.script_runtime.protocol import FetchPolicy
    from app.script_runtime.runner import HostRunner
    from app.script_runtime.sandbox import SandboxServer

    monkeypatch.setenv("DWMON_SYNTHETIC_SENTINEL", "must-not-leak")
    sandbox_sock = tmp_path / "sandbox.sock"
    sandbox_tmp = tmp_path / "sandbox-tmp"
    sandbox_tmp.mkdir()
    broker_scratch = tmp_path / "broker-scratch"
    broker_scratch.mkdir()

    server = SandboxServer(scratch=sandbox_tmp)
    srv = await server.start(sandbox_sock)
    try:
        runner = HostRunner(sandbox_socket=sandbox_sock, scratch=broker_scratch)
        policy = FetchPolicy(pages={"secretline.top": ["/", "/file"]}, downloads={"pixeldrain.com": ["/api/file"]})

        # 1. Environment variables must not leak into the sandboxed Python subprocess.
        env_check = (
            "import json, os\n"
            "assert 'DWMON_SYNTHETIC_SENTINEL' not in os.environ\n"
            "assert json.loads(input()) == {'seen_ids': []}\n"
            "print(json.dumps({'op': 'done', 'skipped': 0}), flush=True)\n"
        )
        assert await runner.discover(env_check, [], FetchBroker(policy)) == ({}, [], 0)
        assert list(sandbox_tmp.iterdir()) == []

        # 2. secretline_passive.py must produce exact parity over the socket sandbox.
        index = '<div class="file-item" data-file-id="item1">Free</div><div class="file-item file-item--vip" data-file-id="vip">VIP</div>'
        detail = '<a href="https://pixeldrain.com/u/test123">Public mirror</a>'
        pages = {"https://secretline.top/?page=1": index, "https://secretline.top/file/item1": detail}

        class FixtureBroker(FetchBroker):
            def page(self, url: str) -> str:
                return pages[url]

        script = Path("examples/secretline_passive.py").read_text(encoding="utf-8")
        files, ignored, skipped = await runner.discover(script, [], FixtureBroker(policy))
        old_items, _ = SecretlineCollector.parse_index_page(index)
        expected = {
            item["file_id"]: SecretlineCollector.extract_mirrors(detail)["pixeldrain"]
            for item in old_items if not item["is_vip"]
        }
        assert files == expected
        assert ignored == []
        assert skipped == 1
        assert list(sandbox_tmp.iterdir()) == []
    finally:
        srv.close()
        await srv.wait_closed()


async def test_sandbox_server_rejects_nonzero_exit_and_cleans_tmp(tmp_path):
    from app.script_runtime.broker import FetchBroker
    from app.script_runtime.protocol import FetchPolicy
    from app.script_runtime.runner import HostRunner
    from app.script_runtime.sandbox import SandboxServer

    sandbox_sock = tmp_path / "sandbox.sock"
    sandbox_tmp = tmp_path / "sandbox-tmp"
    sandbox_tmp.mkdir()
    broker_scratch = tmp_path / "broker-scratch"
    broker_scratch.mkdir()

    server = SandboxServer(scratch=sandbox_tmp)
    srv = await server.start(sandbox_sock)
    try:
        runner = HostRunner(sandbox_socket=sandbox_sock, scratch=broker_scratch)
        policy = FetchPolicy(pages={"listing.example.test": ["/"]}, downloads={})
        with pytest.raises(ValueError):
            await runner.discover("raise RuntimeError('boom')\n", [], FetchBroker(policy))
        assert list(sandbox_tmp.iterdir()) == []
    finally:
        srv.close()
        await srv.wait_closed()


def test_broker_loads_cookies_from_env_file_and_ignores_missing(tmp_path, monkeypatch):
    from app.script_runtime.runner import load_broker_cookies

    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv("DWMON_COOKIES_FILE", str(tmp_path / "missing.json"))
    assert load_broker_cookies() == {}

    valid = tmp_path / "cookies.json"
    valid.write_text('{"secretline.top": "sid=abc"}', encoding="utf-8")
    monkeypatch.setenv("DWMON_COOKIES_FILE", str(valid))
    assert load_broker_cookies() == {"secretline.top": "sid=abc"}

    bad = tmp_path / "bad.json"
    bad.write_text('["not-a-dict"]', encoding="utf-8")
    monkeypatch.setenv("DWMON_COOKIES_FILE", str(bad))
    with pytest.raises(SystemExit):
        load_broker_cookies()
