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


async def test_host_runner_stops_cleanly_on_download_budget_and_skips_oversized_first_file(
    tmp_path, monkeypatch
):
    import asyncio

    from app.script_runtime.broker import DownloadBudgetExhausted
    from app.script_runtime.protocol import CONTROL_LIMIT, FetchPolicy, script_digest
    from app.script_runtime.runner import HostRunner, read_frame, write_frame

    broker_scratch = tmp_path / "broker-scratch"
    broker_scratch.mkdir()
    runner_sock = tmp_path / "runner.sock"
    dummy_sandbox = tmp_path / "sandbox.sock"

    code = "# fixture\n"
    policy = FetchPolicy(
        pages={"listing.example.test": ["/"]},
        downloads={"files.example.test": ["/f"]},
        max_download_bytes=100,
    )

    # Case 1: item1 (60B) succeeds, item2 (60B) exceeds remaining 40B -> stop cleanly with items=1, item2 not ignored.
    class _BudgetBroker:
        def __init__(self, pol, _cookies):
            self.policy = pol
            self.remaining = 100

        def download(self, url, dest):
            if url.endswith("/oversized"):
                raise DownloadBudgetExhausted("single file > budget")
            if self.remaining < 60:
                raise DownloadBudgetExhausted("budget full")
            data = b"a" * 60
            dest.write(data)
            self.remaining -= len(data)
            return len(data)

    monkeypatch.setattr("app.script_runtime.runner.FetchBroker", _BudgetBroker)
    runner = HostRunner(sandbox_socket=dummy_sandbox, scratch=broker_scratch)

    async def _discover_two(_code, _seen, _broker):
        return (
            {"item1": "https://files.example.test/f/1", "item2": "https://files.example.test/f/2"},
            [],
            0,
        )

    monkeypatch.setattr(runner, "discover", _discover_two)
    srv = await asyncio.start_unix_server(runner.handle, path=str(runner_sock), limit=CONTROL_LIMIT)
    try:
        r, w = await asyncio.open_unix_connection(str(runner_sock), limit=CONTROL_LIMIT)
        await write_frame(w, {
            "code": code, "sha256": script_digest(code), "policy": policy.model_dump(),
            "seen_ids": [], "dry_run": False,
        })
        f1 = await read_frame(r)
        assert f1 == {"status": "file", "id": "item1", "size": 60}
        assert len(await r.readexactly(60)) == 60
        done = await read_frame(r)
        assert done == {"status": "done", "skipped": 0, "items": 1, "ignored": []}
        w.close()
        await w.wait_closed()

        # Case 2: first file itself exceeds entire budget -> skip to ignored, still download item2.
        async def _discover_oversized(_code, _seen, _broker):
            return (
                {"huge1": "https://files.example.test/f/oversized", "item2": "https://files.example.test/f/2"},
                [],
                0,
            )

        monkeypatch.setattr(runner, "discover", _discover_oversized)
        r2, w2 = await asyncio.open_unix_connection(str(runner_sock), limit=CONTROL_LIMIT)
        await write_frame(w2, {
            "code": code, "sha256": script_digest(code), "policy": policy.model_dump(),
            "seen_ids": [], "dry_run": False,
        })
        f2 = await read_frame(r2)
        assert f2 == {"status": "file", "id": "item2", "size": 60}
        assert len(await r2.readexactly(60)) == 60
        done2 = await read_frame(r2)
        assert done2 == {"status": "done", "skipped": 1, "items": 1, "ignored": ["huge1"]}
        w2.close()
        await w2.wait_closed()
    finally:
        srv.close()
        await srv.wait_closed()


def test_fetch_policy_accepts_max_download_mb_and_legacy_bytes():
    from app.script_runtime.protocol import FetchPolicy

    p_mb = FetchPolicy(pages={"example.com": ["/"]}, downloads={}, max_download_mb=4096)
    assert p_mb.max_download_mb == 4096
    assert p_mb.max_download_bytes == 4096 * 1024 * 1024

    p_legacy = FetchPolicy.model_validate(
        {"pages": {"example.com": ["/"]}, "downloads": {}, "max_download_bytes": 512 * 1024 * 1024}
    )
    assert p_legacy.max_download_mb == 512
    assert p_legacy.max_download_bytes == 512 * 1024 * 1024


def test_broker_detects_login_redirect_and_401_as_session_expired(monkeypatch):
    from app.script_runtime import broker as broker_mod
    from app.script_runtime.broker import FetchBroker, PageUnavailable, SessionExpiredError
    from app.script_runtime.protocol import FetchPolicy

    monkeypatch.setattr(broker_mod, "_public_addresses", lambda _host: ["93.184.216.34"])

    responses = [
        (302, {"Location": "/login?next=%2F"}),
        (401, {}),
        (404, {}),
        (403, {}),
        (302, {"Location": "/authors"}),
        (200, {}),
    ]

    class _FakeHeaders:
        def get_content_type(self):
            return "text/html"

    class _FakeResp:
        def __init__(self, status: int, hdrs: dict[str, str]):
            self.status = status
            self._hdrs = hdrs
            self.headers = _FakeHeaders()
            self._body = b"<html>authors</html>" if status == 200 else b""

        def getheader(self, name: str, default=None):
            return self._hdrs.get(name, default)

        def read1(self, _n: int) -> bytes:
            out, self._body = self._body, b""
            return out

    class _FakeConn:
        def __init__(self, *_a, **_kw):
            pass

        def request(self, *_a, **_kw):
            pass

        def getresponse(self):
            status, hdrs = responses.pop(0)
            return _FakeResp(status, hdrs)

        def close(self):
            pass

    monkeypatch.setattr(broker_mod, "_PinnedHTTPS", _FakeConn)
    pol = FetchPolicy(pages={"secretline.top": ["/"]}, downloads={}, session_hosts=["secretline.top"])
    brk = FetchBroker(pol, {"secretline.top": "sid=old"})
    brk.last_request.clear()

    with pytest.raises(SessionExpiredError):
        brk.page("https://secretline.top/?page=1")
    brk.last_request.clear()
    with pytest.raises(SessionExpiredError):
        brk.page("https://secretline.top/?page=1")
    brk.last_request.clear()
    with pytest.raises(PageUnavailable):
        brk.page("https://secretline.top/?page=1")

    # Public host (not in session_hosts): 403 remains skippable PageUnavailable, and /authors redirect is followed.
    pub_pol = FetchPolicy(pages={"public.example": ["/", "/authors"]}, downloads={})
    pub_brk = FetchBroker(pub_pol)
    with pytest.raises(PageUnavailable):
        pub_brk.page("https://public.example/")
    pub_brk.last_request.clear()
    assert pub_brk.page("https://public.example/") == "<html>authors</html>"


async def test_host_runner_reloads_cookies_per_job_and_signals_session_expired(tmp_path, monkeypatch):
    import asyncio

    from app.script_runtime.broker import SessionExpiredError
    from app.script_runtime.protocol import CONTROL_LIMIT, FetchPolicy, script_digest
    from app.script_runtime.runner import HostRunner, read_frame, write_frame

    broker_scratch = tmp_path / "broker-scratch"
    broker_scratch.mkdir()
    runner_sock = tmp_path / "runner.sock"
    dummy_sandbox = tmp_path / "sandbox.sock"

    cookie_state = {"secretline.top": "sid=v1"}
    seen_cookies: list[dict[str, str]] = []

    class _CaptureBroker:
        def __init__(self, pol, cookies):
            self.policy = pol
            seen_cookies.append(dict(cookies))

    monkeypatch.setattr("app.script_runtime.runner.FetchBroker", _CaptureBroker)
    runner = HostRunner(
        sandbox_socket=dummy_sandbox,
        scratch=broker_scratch,
        cookie_loader=lambda: dict(cookie_state),
    )

    fail_session = False

    async def _discover(_code, _seen, _broker):
        if fail_session:
            raise SessionExpiredError("Session cookie expired")
        return ({}, [], 0)

    monkeypatch.setattr(runner, "discover", _discover)
    code = "# fixture\n"
    policy = FetchPolicy(pages={"secretline.top": ["/"]}, downloads={}, session_hosts=["secretline.top"])
    srv = await asyncio.start_unix_server(runner.handle, path=str(runner_sock), limit=CONTROL_LIMIT)
    try:
        for expected_cookie in ("sid=v1", "sid=v2"):
            cookie_state["secretline.top"] = expected_cookie
            r, w = await asyncio.open_unix_connection(str(runner_sock), limit=CONTROL_LIMIT)
            await write_frame(w, {
                "code": code, "sha256": script_digest(code), "policy": policy.model_dump(),
                "seen_ids": [], "dry_run": True,
            })
            assert (await read_frame(r))["status"] == "done"
            w.close()
            await w.wait_closed()

        fail_session = True
        r3, w3 = await asyncio.open_unix_connection(str(runner_sock), limit=CONTROL_LIMIT)
        await write_frame(w3, {
            "code": code, "sha256": script_digest(code), "policy": policy.model_dump(),
            "seen_ids": [], "dry_run": True,
        })
        assert await read_frame(r3) == {"status": "session_expired"}
        w3.close()
        await w3.wait_closed()
    finally:
        srv.close()
        await srv.wait_closed()

    assert seen_cookies == [
        {"secretline.top": "sid=v1"},
        {"secretline.top": "sid=v2"},
        {"secretline.top": "sid=v2"},
    ]
