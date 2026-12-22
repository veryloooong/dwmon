"""Host-side sandbox supervisor. No access to application configuration or the database."""

import argparse
import asyncio
import json
import logging
import os
import tempfile
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

from app.script_runtime.broker import (
    DownloadBudgetExhausted,
    FetchBroker,
    PageUnavailable,
    SessionExpiredError,
    authorized_url,
)
from app.script_runtime.protocol import (
    CHUNK_SIZE,
    CONTROL_LIMIT,
    ITEM_ID,
    MAX_ITEMS,
    SCRIPT_LIMIT,
    FetchPolicy,
    script_digest,
)

_logger = logging.getLogger(__name__)


async def read_frame(reader: asyncio.StreamReader) -> dict:
    data = await reader.readline()
    if not data or len(data) > CONTROL_LIMIT:
        raise ValueError("Missing or oversized runner frame")
    frame = json.loads(data)
    if not isinstance(frame, dict):
        raise ValueError("Runner frame must be an object")
    return frame


async def write_frame(writer: asyncio.StreamWriter, frame: dict) -> None:
    encoded = json.dumps(frame, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > CONTROL_LIMIT:
        raise ValueError("Runner frame exceeded its size limit")
    writer.write(encoded)
    await writer.drain()


class HostRunner:
    def __init__(
        self,
        root: Path | None = None,
        scratch: Path | None = None,
        cookies: dict[str, str] | None = None,
        *,
        sandbox_socket: Path | None = None,
        cookie_loader: Callable[[], dict[str, str]] | None = None,
    ) -> None:
        if (root is None) == (sandbox_socket is None):
            raise ValueError("Specify exactly one of root or sandbox_socket")
        if scratch is None:
            raise ValueError("scratch directory is required")
        self.root = root
        self.sandbox_socket = sandbox_socket
        self.scratch = scratch
        self.slot = asyncio.Lock()
        self.cookies = cookies or {}
        self.cookie_loader = cookie_loader

    async def _run_discovery_loop(
        self,
        script_in: asyncio.StreamWriter,
        script_out: asyncio.StreamReader,
        seen: list[str],
        broker: FetchBroker,
        *,
        on_done=None,
    ) -> tuple[dict[str, str], list[str], int]:
        items: dict[str, str] = {}
        ignored: dict[str, None] = {}
        for _ in range(broker.policy.max_requests + MAX_ITEMS + 1):
            request = await read_frame(script_out)
            action = request.get("op")
            if action == "page" and isinstance(request.get("url"), str):
                try:
                    page = await asyncio.to_thread(broker.page, request["url"])
                except PageUnavailable:
                    await write_frame(script_in, {"unavailable": True})
                else:
                    await write_frame(script_in, {"html": page})
            elif action == "post" and isinstance(request.get("url"), str):
                try:
                    await asyncio.to_thread(broker.action, request["url"])
                except PageUnavailable:
                    await write_frame(script_in, {"unavailable": True})
                else:
                    await write_frame(script_in, {"ok": True})
            elif action in {"item", "skip"} and isinstance(request.get("id"), str):
                item_id = request["id"]
                if not ITEM_ID.fullmatch(item_id) or len(items) + len(ignored) >= MAX_ITEMS:
                    raise ValueError("Invalid item ID or item limit exceeded")
                if action == "item":
                    url = request.get("url")
                    if not isinstance(url, str):
                        raise ValueError("Expected a download URL")
                    authorized_url(url, broker.policy.downloads)
                    if item_id not in seen and item_id not in ignored:
                        items.setdefault(item_id, url)
                elif item_id not in seen and item_id not in items:
                    ignored[item_id] = None
                await write_frame(script_in, {"accepted": True})
            elif action == "done":
                skipped = request.get("skipped", 0)
                if type(skipped) is not int or not 0 <= skipped <= 100_000:
                    raise ValueError("Invalid skipped count")
                if on_done is not None:
                    await on_done()
                return items, list(ignored), skipped
            else:
                raise ValueError("Invalid script message")
        raise ValueError("Script message limit exceeded")

    async def _discover_via_sandbox_socket(
        self, code: str, seen: list[str], broker: FetchBroker
    ) -> tuple[dict[str, str], list[str], int]:
        assert self.sandbox_socket is not None
        timeout = min(600.0, broker.remaining_time())
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_unix_connection(str(self.sandbox_socket), limit=CONTROL_LIMIT)
            try:
                await write_frame(writer, {"code": code, "seen_ids": seen, "timeout_seconds": timeout})
                return await self._run_discovery_loop(writer, reader, seen, broker)
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()

    async def discover(self, code: str, seen: list[str], broker: FetchBroker) -> tuple[dict[str, str], list[str], int]:
        if self.sandbox_socket is not None:
            return await self._discover_via_sandbox_socket(code, seen, broker)
        assert self.root is not None
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory, tempfile.TemporaryFile(dir=directory) as stderr_file:
            script = Path(directory) / "collector.py"
            script.write_text(code, encoding="utf-8")
            process = await asyncio.create_subprocess_exec(
                "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
                "--cap-drop", "ALL", "--clearenv", "--ro-bind", str(self.root), "/",
                "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", str(script), "/collector.py",
                "--chdir", "/tmp", "/usr/local/bin/python3", "-I", "-S", "-B", "/collector.py",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=stderr_file,
                limit=CONTROL_LIMIT,
            )
            assert process.stdin is not None and process.stdout is not None

            async def _finish() -> None:
                assert process.stdin is not None and process.stdout is not None
                process.stdin.close()
                if await process.stdout.read(1) or await process.wait() != 0:
                    stderr_file.seek(0)
                    tail = stderr_file.read(4096).decode("utf-8", errors="replace").strip()
                    if tail:
                        _logger.warning("Scripted collector stderr: %s", tail[-800:])
                    raise ValueError("Script terminated incorrectly")

            async with asyncio.timeout(min(60, broker.remaining_time())):
                try:
                    await write_frame(process.stdin, {"seen_ids": seen})
                    return await self._run_discovery_loop(process.stdin, process.stdout, seen, broker, on_done=_finish)
                finally:
                    if process.returncode is None:
                        with suppress(ProcessLookupError):
                            process.kill()
                        await process.wait()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.slot.locked():
                await write_frame(writer, {"status": "busy"})
                return
            async with self.slot:
                request = await asyncio.wait_for(read_frame(reader), timeout=10)
                code = request["code"]
                if not isinstance(code, str) or len(code.encode()) > SCRIPT_LIMIT or script_digest(code) != request["sha256"]:
                    raise ValueError("Invalid script digest")
                seen = request["seen_ids"]
                if not isinstance(seen, list) or len(seen) > 2_000 or not all(
                    isinstance(item, str) and ITEM_ID.fullmatch(item) for item in seen
                ):
                    raise ValueError("Invalid run checkpoint")
                policy = FetchPolicy.model_validate(request["policy"])
                # The lock covers discovery and transfer, so disk use is capped by one download budget.
                async with asyncio.timeout(policy.timeout_seconds):
                    if self.cookie_loader is not None:
                        try:
                            active_cookies = self.cookie_loader()
                        except SystemExit as exc:
                            raise ValueError("Invalid broker credential file") from exc
                    else:
                        active_cookies = self.cookies
                    broker = FetchBroker(policy, active_cookies)
                    items, ignored, skipped = await self.discover(code, seen, broker)
                    delivered = 0
                    if request.get("dry_run") is not True:
                        for item_id, url in items.items():
                            with tempfile.TemporaryFile(dir=self.scratch) as destination:
                                try:
                                    size = await asyncio.to_thread(broker.download, url, destination)
                                except DownloadBudgetExhausted:
                                    if delivered > 0:
                                        break
                                    ignored.append(item_id)
                                    skipped += 1
                                    continue
                                await write_frame(writer, {"status": "file", "id": item_id, "size": size})
                                destination.seek(0)
                                while chunk := destination.read(CHUNK_SIZE):
                                    writer.write(chunk)
                                    await writer.drain()
                                delivered += 1
                    reported_items = len(items) if request.get("dry_run") is True else delivered
                    await write_frame(
                        writer, {"status": "done", "skipped": skipped, "items": reported_items, "ignored": ignored}
                    )
        except Exception as exc:
            _logger.warning("Script broker run failed (%s)", type(exc).__name__)
            with suppress(OSError, TimeoutError):
                async with asyncio.timeout(2):
                    if isinstance(exc, TimeoutError):
                        status = "timeout"
                    elif isinstance(exc, SessionExpiredError):
                        status = "session_expired"
                    else:
                        status = "failed"
                    await write_frame(writer, {"status": status})
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)


def load_broker_cookies() -> dict[str, str]:
    candidates: list[Path] = []
    if env_path := os.getenv("DWMON_COOKIES_FILE"):
        candidates.append(Path(env_path))
    if location := os.getenv("CREDENTIALS_DIRECTORY"):
        candidates.append(Path(location) / "readonly-cookies")
    for credential in candidates:
        if not credential.exists():
            continue
        try:
            with credential.open("rb") as content:
                data = json.loads(content.read(64 * 1024))
            if not isinstance(data, dict) or any(
                not isinstance(host, str) or not isinstance(value, str) or not value.isascii() or not value.isprintable()
                for host, value in data.items()
            ):
                raise ValueError
            return data
        except (ValueError, OSError):
            raise SystemExit("Invalid broker credential file") from None
    return {}


async def serve(
    *,
    root: Path | None,
    sandbox_socket: Path | None,
    scratch: Path,
    socket_path: Path,
    cookies: dict[str, str] | None = None,
    cookie_loader: Callable[[], dict[str, str]] | None = None,
) -> None:
    if os.geteuid() == 0:
        raise SystemExit("Use an unprivileged account")
    if not scratch.is_dir():
        raise SystemExit("Missing scratch directory")
    if not os.access(scratch, os.W_OK | os.X_OK):
        raise SystemExit(f"Scratch directory is not writable by uid {os.geteuid()}: {scratch}")
    if root is not None:
        if root.resolve() == Path("/") or os.access(root, os.W_OK):
            raise SystemExit("Use a read-only runtime root")
        if not (root / "usr/local/bin/python3").is_file() or not (root / "collector.py").is_file():
            raise SystemExit("Missing trusted runtime directory")
    supervisor = HostRunner(
        root=root, sandbox_socket=sandbox_socket, scratch=scratch, cookies=cookies, cookie_loader=cookie_loader
    )
    os.umask(0o077)
    socket_path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(supervisor.handle, path=str(socket_path), limit=CONTROL_LIMIT)
    socket_path.chmod(0o660)
    async with server:
        await server.serve_forever()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--root", type=Path)
    mode.add_argument("--sandbox-socket", type=Path)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    options = parser.parse_args()
    load_broker_cookies()  # Validate on startup; reload per job via cookie_loader for zero-restart refresh.
    asyncio.run(
        serve(
            root=options.root,
            sandbox_socket=options.sandbox_socket,
            scratch=options.scratch,
            socket_path=options.socket,
            cookie_loader=load_broker_cookies,
        )
    )


if __name__ == "__main__":
    main()
