"""Networkless, read-only script execution jail communicating over a Unix socket.

Uses Python standard library only so the sandbox container requires zero third-party packages.
"""

import argparse
import asyncio
import json
import os
import sys
import tempfile
from contextlib import suppress
from pathlib import Path

SCRIPT_LIMIT = 512 * 1024
CONTROL_LIMIT = 6 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 600.0


async def _read_frame(reader: asyncio.StreamReader) -> dict:
    data = await reader.readline()
    if not data or len(data) > CONTROL_LIMIT:
        raise ValueError("Missing or oversized sandbox frame")
    frame = json.loads(data)
    if not isinstance(frame, dict):
        raise ValueError("Sandbox frame must be an object")
    return frame


async def _write_frame(writer: asyncio.StreamWriter, frame: dict) -> None:
    encoded = json.dumps(frame, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > CONTROL_LIMIT:
        raise ValueError("Sandbox frame exceeded its size limit")
    writer.write(encoded)
    await writer.drain()


class SandboxServer:
    """Executes one untrusted Python collector at a time with an empty environment."""

    def __init__(self, scratch: Path = Path("/tmp"), python_bin: str = sys.executable) -> None:
        self.scratch = scratch
        self.python_bin = python_bin
        self.slot = asyncio.Lock()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.slot.locked():
                await _write_frame(writer, {"op": "sandbox_error", "reason": "busy"})
                return
            async with self.slot:
                init = await asyncio.wait_for(_read_frame(reader), timeout=10)
                code = init.get("code")
                seen_ids = init.get("seen_ids")
                raw_timeout = init.get("timeout_seconds", MAX_TIMEOUT_SECONDS)
                if (
                    not isinstance(code, str)
                    or len(code.encode("utf-8")) > SCRIPT_LIMIT
                    or "\0" in code
                    or not isinstance(seen_ids, list)
                    or len(seen_ids) > 2_000
                    or not isinstance(raw_timeout, (int, float))
                    or not (0 < float(raw_timeout) <= MAX_TIMEOUT_SECONDS)
                ):
                    raise ValueError("Invalid sandbox init frame")
                timeout = float(raw_timeout)

                with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
                    script_path = Path(directory) / "collector.py"
                    script_path.write_text(code, encoding="utf-8")
                    os.chmod(script_path, 0o400)
                    process = await asyncio.create_subprocess_exec(
                        self.python_bin,
                        "-I",
                        "-S",
                        "-B",
                        str(script_path),
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.DEVNULL,
                        cwd=directory,
                        env={},
                        limit=CONTROL_LIMIT,
                    )
                    assert process.stdin is not None and process.stdout is not None
                    async with asyncio.timeout(timeout):
                        try:
                            await _write_frame(process.stdin, {"seen_ids": seen_ids})
                            while True:
                                req = await _read_frame(process.stdout)
                                if req.get("op") == "done":
                                    process.stdin.close()
                                    if await process.stdout.read(1) or await process.wait() != 0:
                                        raise ValueError("Script terminated incorrectly")
                                    await _write_frame(writer, req)
                                    return
                                await _write_frame(writer, req)
                                reply = await _read_frame(reader)
                                await _write_frame(process.stdin, reply)
                        finally:
                            if process.returncode is None:
                                with suppress(ProcessLookupError):
                                    process.kill()
                                await process.wait()
        except Exception:
            with suppress(OSError, TimeoutError):
                async with asyncio.timeout(2):
                    await _write_frame(writer, {"op": "sandbox_error", "reason": "failed"})
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)

    async def start(self, socket_path: Path) -> asyncio.AbstractServer:
        os.umask(0o077)
        socket_path.unlink(missing_ok=True)
        server = await asyncio.start_unix_server(self.handle, path=str(socket_path), limit=CONTROL_LIMIT)
        socket_path.chmod(0o660)
        return server


async def serve(socket_path: Path, scratch: Path) -> None:
    if os.geteuid() == 0:
        raise SystemExit("Sandbox server must run as a non-root user")
    if not scratch.is_dir():
        raise SystemExit("Missing sandbox scratch directory")
    server = await SandboxServer(scratch=scratch).start(socket_path)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, default=Path("/tmp"))
    options = parser.parse_args()
    asyncio.run(serve(options.socket, options.scratch))


if __name__ == "__main__":
    main()
