import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import redis.asyncio as aioredis
from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.assistant import router as assistant_router
from app.api.pipeline_routers import pipeline_router
from app.api.routers import router
from app.api.run_logs import RunLogStreamLimiter
from app.api.script_routers import script_router
from app.config import Settings, get_settings
from app.db.session import create_engine_and_sessionmaker
from app.db.source_runs import create_source_run_factory
from app.mcp import create_mcp_endpoint
from app.security.auth import JwtTokenProvider
from app.security.crypto import FernetPasswordCipher
from app.services.export_service import SlidingWindowRateLimiter
from app.services.login_rate_limiter import LoginRateLimiter
from app.services.telegram_sessions import TelegramSessionManager
from app.workers.tasks import build_default_registry, reap_orphaned_api_runs

_logger = logging.getLogger(__name__)

_API_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
)


class _SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        path = scope.get("path", "")
        csp = (
            b"frame-ancestors 'none'"
            if path in ("/docs", "/redoc")
            else b"default-src 'none'; frame-ancestors 'none'"
        )

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in headers}
                for key, val in (*_API_SECURITY_HEADERS, (b"content-security-policy", csp)):
                    if key not in existing:
                        headers.append((key, val))
                message = {**message, "headers": headers}
            await send(message)

        await self._app(scope, receive, _send_with_headers)


def create_app(
    settings: Settings | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    redis_client: Any = None,
) -> FastAPI:
    cfg = settings or get_settings()
    if session_factory is None:
        _, session_factory = create_engine_and_sessionmaker(cfg.database_url)
    if redis_client is None:
        redis_client = aioredis.from_url(cfg.redis_url, decode_responses=True)

    tg_base = Path(cfg.tg_session_path or "/var/lib/dwmon/sessions/tg")
    if tg_base.suffix == ".session":
        tg_base = tg_base.with_suffix("")
    tg_manager = TelegramSessionManager(
        sessions_dir=tg_base.parent,
        default_session_name=tg_base.name,
        api_id=cfg.tg_api_id,
        api_hash=cfg.tg_api_hash,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            reaped = await reap_orphaned_api_runs(_app.state.session_factory)
            if reaped:
                _logger.warning("Reaped %d orphaned API pipeline run(s) on startup", reaped)
        except Exception as exc:
            _logger.warning("Skipping orphaned API run reap on startup (%s)", type(exc).__name__)
        started = asyncio.Event()
        stop = asyncio.Event()

        async def _run_mcp() -> None:
            async with _app.state.mcp_server.session_manager.run():
                started.set()
                await stop.wait()

        mcp_task = asyncio.create_task(_run_mcp())
        await started.wait()
        try:
            yield
        finally:
            if (jobs := getattr(_app.state, "assistant_jobs", None)) is not None:
                await jobs.cancel_all()
            stop.set()
            await mcp_task
            await _app.state.telegram_session_manager.shutdown()

    app = FastAPI(title="dwmon API", version="0.2.0", lifespan=_lifespan)
    app.add_middleware(_SecurityHeadersMiddleware)

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Strip submitted "input" values so secrets (cookies, passwords, API keys) are never echoed in 422 responses.
        sanitized = [{k: v for k, v in err.items() if k != "input"} for err in exc.errors()]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": jsonable_encoder(sanitized)},
        )
    app.state.settings = cfg
    app.state.session_factory = session_factory
    app.state.source_run_factory = create_source_run_factory(session_factory)
    app.state.redis_client = redis_client
    app.state.login_rate_limiter = LoginRateLimiter(redis_client)
    app.state.run_log_stream_limiter = RunLogStreamLimiter()
    app.state.assistant_stream_limiter = RunLogStreamLimiter(max_per_user=2, max_total=8)
    app.state.cipher = FernetPasswordCipher(cfg.resolved_encryption_key())
    app.state.jwt_provider = JwtTokenProvider(cfg.resolved_jwt_secret(), expire_minutes=cfg.jwt_expire_minutes)
    app.state.export_rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.export_rate_limit_per_minute,
        window_seconds=60,
    )
    app.state.mcp_ip_rate_limiter = SlidingWindowRateLimiter(
        max_requests=120,
        window_seconds=60,
    )
    app.state.mcp_rate_limiter = SlidingWindowRateLimiter(
        max_requests=60,
        window_seconds=60,
    )
    app.state.mcp_stream_limiter = RunLogStreamLimiter(max_per_user=2, max_total=8)
    app.state.collector_registry = build_default_registry(cfg, session_factory)
    app.state.telegram_session_manager = tg_manager
    app.state.active_manual_runs = {}
    app.include_router(router)
    app.include_router(pipeline_router)
    app.include_router(script_router)
    app.include_router(assistant_router)
    mcp_server, mcp_asgi = create_mcp_endpoint(app)
    app.state.mcp_server = mcp_server
    app.router.routes.append(Route("/mcp", endpoint=mcp_asgi, methods=["GET", "POST", "DELETE"]))
    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
