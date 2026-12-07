from collections.abc import Awaitable, Callable
from pathlib import Path
from tempfile import TemporaryFile

from fastapi import HTTPException, Request, Response
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool
from starlette.types import Message

MAX_UPLOAD_REQUEST_BYTES = 1024 * 1024
_CHUNK_BYTES = 64 * 1024


class BoundedUploadRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            too_large = HTTPException(413, "Upload request exceeds 1 MiB")
            declared_size = request.headers.get("content-length")
            if declared_size is not None:
                if not declared_size.isascii() or not declared_size.isdecimal() or len(declared_size) > 20:
                    raise HTTPException(400, "Invalid Content-Length")
                if int(declared_size) > MAX_UPLOAD_REQUEST_BYTES:
                    raise too_large

            scratch = Path(request.app.state.settings.scratch_dir)
            await run_in_threadpool(scratch.mkdir, parents=True, exist_ok=True, mode=0o700)
            with TemporaryFile(dir=scratch) as body:
                remaining = 0
                async for chunk in request.stream():
                    remaining += len(chunk)
                    if remaining > MAX_UPLOAD_REQUEST_BYTES:
                        raise too_large
                    if chunk:
                        await run_in_threadpool(body.write, chunk)
                await run_in_threadpool(body.seek, 0)

                async def receive() -> Message:
                    nonlocal remaining
                    chunk = await run_in_threadpool(body.read, min(remaining, _CHUNK_BYTES))
                    remaining -= len(chunk)
                    return {"type": "http.request", "body": chunk, "more_body": remaining > 0}

                return await handler(Request(request.scope, receive=receive))

        return handle
