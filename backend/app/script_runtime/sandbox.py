"""Networkless, read-only script execution jail communicating over a Unix socket.

Uses Python standard library only so the sandbox container requires zero third-party packages.
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import stat
import sys
import tempfile
from contextlib import suppress
from pathlib import Path

_logger = logging.getLogger(__name__)
SCRIPT_LIMIT = 512 * 1024
CONTROL_LIMIT = 6 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 600.0


def _kill_uid_processes(uid: int) -> None:
    """SIGKILL any surviving process owned by the dedicated untrusted script UID."""
    self_pid = os.getpid()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == self_pid:
            continue
        try:
            if entry.stat().st_uid == uid:
                os.kill(pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            continue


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

    def __init__(
        self,
        scratch: Path = Path("/tmp"),
        python_bin: str = sys.executable,
        *,
        child_uid: int | None = None,
        child_gid: int | None = None,
    ) -> None:
        if (child_uid is None) != (child_gid is None):
            raise ValueError("child_uid and child_gid must be provided together")
        if child_uid is not None and (child_uid <= 0 or (child_gid is not None and child_gid <= 0)):
            raise ValueError("Untrusted script child_uid/child_gid must be non-root (> 0)")
        self.scratch = scratch
        self.python_bin = python_bin
        self.child_uid = child_uid
        self.child_gid = child_gid
        self.slot = asyncio.Lock()
        self._socket_path: Path | None = None
        self._socket_identity: tuple[int, int, int, int] | None = None

    def _verify_socket_integrity(self) -> bool:
        if self._socket_path is None or self._socket_identity is None:
            return True
        try:
            st = self._socket_path.lstat()
        except OSError:
            return False
        if not stat.S_ISSOCK(st.st_mode):
            return False
        return (st.st_dev, st.st_ino, st.st_uid, st.st_mode) == self._socket_identity

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if not self._verify_socket_integrity():
                await _write_frame(writer, {"op": "sandbox_error", "reason": "socket_integrity"})
                return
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

                with tempfile.TemporaryDirectory(dir=self.scratch) as directory, tempfile.TemporaryFile(dir=directory) as stderr_file:
                    script_path = Path(directory) / "collector.py"
                    script_path.write_text(code, encoding="utf-8")
                    spawn_kwargs: dict = {
                        "stdin": asyncio.subprocess.PIPE,
                        "stdout": asyncio.subprocess.PIPE,
                        "stderr": stderr_file,
                        "cwd": directory,
                        "env": {},
                        "limit": CONTROL_LIMIT,
                        "start_new_session": True,
                    }
                    if self.child_uid is not None and self.child_gid is not None:
                        # Dir and script stay owned by supervisor; child uid can read/execute only.
                        os.chmod(directory, 0o755)
                        os.chmod(script_path, 0o444)
                        spawn_kwargs["user"] = self.child_uid
                        spawn_kwargs["group"] = self.child_gid
                        spawn_kwargs["extra_groups"] = []
                    else:
                        os.chmod(script_path, 0o400)
                    process = await asyncio.create_subprocess_exec(
                        self.python_bin,
                        "-I",
                        "-S",
                        "-B",
                        str(script_path),
                        **spawn_kwargs,
                    )
                    assert process.stdin is not None and process.stdout is not None
                    def _reap_tree() -> None:
                        with suppress(ProcessLookupError, PermissionError):
                            os.killpg(process.pid, signal.SIGKILL)
                        if self.child_uid is not None:
                            _kill_uid_processes(self.child_uid)

                    try:
                        async with asyncio.timeout(timeout):
                            await _write_frame(process.stdin, {"seen_ids": seen_ids})
                            while True:
                                req = await _read_frame(process.stdout)
                                if req.get("op") == "done":
                                    process.stdin.close()
                                    if await process.stdout.read(1) or await process.wait() != 0:
                                        raise ValueError("Script terminated incorrectly")
                                    _reap_tree()
                                    await _write_frame(writer, req)
                                    return
                                await _write_frame(writer, req)
                                reply = await _read_frame(reader)
                                await _write_frame(process.stdin, reply)
                    finally:
                        # Unconditionally terminate entire child process group + any setsid descendants under child_uid.
                        _reap_tree()
                        if process.returncode is None:
                            with suppress(ProcessLookupError):
                                process.kill()
                            await process.wait()
                        if process.returncode not in (0, None):
                            stderr_file.seek(0)
                            tail = stderr_file.read(4096).decode("utf-8", errors="replace").strip()
                            if tail:
                                _logger.warning("Sandbox script stderr (rc=%s): %s", process.returncode, tail[-800:])
        except Exception:
            with suppress(OSError, TimeoutError):
                async with asyncio.timeout(2):
                    await _write_frame(writer, {"op": "sandbox_error", "reason": "failed"})
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)

    async def start(self, socket_path: Path, *, socket_gid: int | None = None) -> asyncio.AbstractServer:
        os.umask(0o077)
        if socket_gid is not None and os.geteuid() == 0:
            os.chown(socket_path.parent, 0, socket_gid)
            os.chmod(socket_path.parent, 0o750)
        socket_path.unlink(missing_ok=True)
        server = await asyncio.start_unix_server(self.handle, path=str(socket_path), limit=CONTROL_LIMIT)
        if socket_gid is not None and os.geteuid() == 0:
            os.chown(socket_path, 0, socket_gid)
        socket_path.chmod(0o660)
        st = socket_path.lstat()
        self._socket_path = socket_path
        self._socket_identity = (st.st_dev, st.st_ino, st.st_uid, st.st_mode)
        return server


async def serve(
    socket_path: Path,
    scratch: Path,
    *,
    child_uid: int | None = None,
    child_gid: int | None = None,
    socket_gid: int | None = None,
) -> None:
    if os.geteuid() == 0 and (child_uid is None or child_uid <= 0 or child_gid is None or child_gid <= 0):
        raise SystemExit("Sandbox server running as root must configure a non-root --child-uid and --child-gid")
    if not scratch.is_dir():
        raise SystemExit("Missing sandbox scratch directory")
    server = await SandboxServer(scratch=scratch, child_uid=child_uid, child_gid=child_gid).start(
        socket_path, socket_gid=socket_gid
    )
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, default=Path("/tmp"))
    parser.add_argument("--child-uid", type=int, default=None)
    parser.add_argument("--child-gid", type=int, default=None)
    parser.add_argument("--socket-gid", type=int, default=None)
    options = parser.parse_args()
    asyncio.run(
        serve(
            options.socket,
            options.scratch,
            child_uid=options.child_uid,
            child_gid=options.child_gid,
            socket_gid=options.socket_gid,
        )
    )


if __name__ == "__main__":
    main()
