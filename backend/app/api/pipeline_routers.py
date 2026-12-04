import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryFile
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import Response, StreamingResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool
from starlette.types import Message

from app.api.deps import get_app_settings, get_cipher, get_session, require_roles
from app.collectors.base import CollectorRegistry
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.rest_api import RestSourceConfig
from app.config import Settings
from app.db.models import AuditEvent, Source, User
from app.domain.enums import Role, SourceKind
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher, WebhookPublisher
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyArtifactRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyNotificationRepository,
    SqlAlchemyRunRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemySourceRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.services.notification_service import NotificationService
from app.services.retention_service import ArtifactRetentionService

pipeline_router = APIRouter(prefix="/api/v1")

_MAX_UPLOAD_REQUEST_BYTES = 1024 * 1024
_UPLOAD_CHUNK_BYTES = 64 * 1024


class OathNetUploadRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            too_large = HTTPException(413, "Upload request exceeds 1 MiB")
            declared_size = request.headers.get("content-length")
            if declared_size is not None:
                if not declared_size.isascii() or not declared_size.isdecimal() or len(declared_size) > 20:
                    raise HTTPException(400, "Invalid Content-Length")
                if int(declared_size) > _MAX_UPLOAD_REQUEST_BYTES:
                    raise too_large

            # Enforce the limit before FastAPI parses multipart data, including streams without Content-Length.
            scratch = Path(request.app.state.settings.scratch_dir)
            await run_in_threadpool(scratch.mkdir, parents=True, exist_ok=True, mode=0o700)
            with TemporaryFile(dir=scratch) as body:
                remaining = 0
                async for chunk in request.stream():
                    remaining += len(chunk)
                    if remaining > _MAX_UPLOAD_REQUEST_BYTES:
                        raise too_large
                    if chunk:
                        await run_in_threadpool(body.write, chunk)
                await run_in_threadpool(body.seek, 0)

                async def receive() -> Message:
                    nonlocal remaining
                    chunk = await run_in_threadpool(body.read, min(remaining, _UPLOAD_CHUNK_BYTES))
                    remaining -= len(chunk)
                    return {"type": "http.request", "body": chunk, "more_body": remaining > 0}

                return await handler(Request(request.scope, receive=receive))

        return handle


oathnet_router = APIRouter(route_class=OathNetUploadRoute)


def _validate_source_config(v: dict[str, Any] | None) -> dict[str, Any] | None:
    if v is not None and "exclude_filename_keywords" in v and v["exclude_filename_keywords"] is not None:
        val = v["exclude_filename_keywords"]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError("config.exclude_filename_keywords must be a list of strings")
    return v


class SourceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: SourceKind
    queue: str = Field(default="fast", pattern="^(fast|heavy)$")
    enabled: bool = True
    cron_expr: str = "0 5 * * *"
    catch_up: bool = True
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("config")
    @classmethod
    def check_config(cls, v: dict[str, Any]) -> dict[str, Any]:
        validated = _validate_source_config(v)
        assert validated is not None
        return validated


class SourceUpdateRequest(BaseModel):
    queue: str | None = Field(default=None, pattern="^(fast|heavy)$")
    enabled: bool | None = None
    cron_expr: str | None = None
    catch_up: bool | None = None
    config: dict[str, Any] | None = None

    @field_validator("config")
    @classmethod
    def check_config(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_source_config(v)


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    kind: str
    queue: str
    enabled: bool
    cron_expr: str
    catch_up: bool
    config: dict[str, Any]
    checkpoint: dict[str, Any]
    quota_state: dict[str, Any]
    updated_at: datetime


class RunStageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    run_id: UUID
    stage: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    metrics: dict[str, Any]
    log_excerpt: str | None


class PipelineRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    source_id: UUID
    trigger: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    metrics: dict[str, Any]
    error_summary: str | None


class PaginatedRunsOut(BaseModel):
    items: list[PipelineRunOut]
    total: int
    limit: int
    offset: int


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    level: str
    title: str
    body: str
    run_id: UUID | None
    finding_id: UUID | None
    read: bool
    created_at: datetime


class PaginatedNotificationsOut(BaseModel):
    items: list[NotificationOut]
    total: int
    limit: int
    offset: int


def _build_runner(
    request: Request,
    session: AsyncSession,
    settings: Settings,
    cipher: FernetPasswordCipher,
) -> PipelineRunner:
    registry: CollectorRegistry = request.app.state.collector_registry
    redis_client = getattr(request.app.state, "redis_client", None)
    publisher = CompositePublisher(
        redis_publisher=RedisStreamPublisher(redis_client) if redis_client is not None else None,
        webhook_publisher=WebhookPublisher(),
    )
    return PipelineRunner(
        session=session,
        registry=registry,
        sources=SqlAlchemySourceRepository(session),
        runs=SqlAlchemyRunRepository(session),
        accounts=SqlAlchemyAccountRepository(session),
        findings=SqlAlchemyFindingRepository(session),
        scope_repo=SqlAlchemyScopeRepository(session),
        retention=ArtifactRetentionService(
            session, SqlAlchemyArtifactRepository(session), Path(settings.artifact_dir), cipher=cipher
        ),
        notifications=NotificationService(session, SqlAlchemyNotificationRepository(session)),
        publisher=publisher,
        cipher=cipher,
        hibp=HibpRangeEnricher(),
    )


_SENSITIVE_CONFIG_EXACT_KEYS = frozenset(
    {"api_id", "api_hash", "session_path", "headers", "cookies", "authorization"}
)
_SENSITIVE_CONFIG_SUBSTRINGS = ("secret", "password", "api_key", "token")
_REDACTED_CONFIG_VALUE = "***REDACTED***"


def _has_admin_config_access(request: Request, user: User) -> bool:
    if user.role != Role.ADMIN.value:
        return False
    api_key_scopes = getattr(request.state, "api_key_scopes", None)
    if api_key_scopes is not None and "admin" not in api_key_scopes:
        return False
    return True


def _redact_sensitive_config(cfg: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in cfg.items():
        if _sensitive_config_key(k):
            out[k] = _REDACTED_CONFIG_VALUE
        elif isinstance(v, dict):
            out[k] = _redact_sensitive_config(v)
        else:
            out[k] = v
    return out


def _sensitive_config_key(key: str) -> bool:
    lower = key.lower()
    return lower in _SENSITIVE_CONFIG_EXACT_KEYS or any(part in lower for part in _SENSITIVE_CONFIG_SUBSTRINGS)


def _restore_redacted_config(proposed: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    restored: dict[str, Any] = {}
    for key, value in proposed.items():
        if value == _REDACTED_CONFIG_VALUE and _sensitive_config_key(key):
            if key in previous:
                restored[key] = previous[key]
        elif isinstance(value, dict) and isinstance(old := previous.get(key), dict):
            restored[key] = _restore_redacted_config(value, old)
        else:
            restored[key] = value
    return restored


def _serialize_source(src: Source, include_config: bool) -> SourceOut:
    model = SourceOut.model_validate(src)
    if not include_config:
        return model.model_copy(update={"config": {}, "checkpoint": {}, "quota_state": {}})
    config = _redact_sensitive_config(model.config)
    if src.kind == SourceKind.REST_API.value:
        try:
            config["fields"] = RestSourceConfig.model_validate(src.config).fields
        except ValueError:
            pass
    return model.model_copy(update={"config": config})


def _validate_rest_source(kind: str, config: dict[str, Any]) -> None:
    if kind != SourceKind.REST_API.value:
        return
    try:
        RestSourceConfig.model_validate(config)
    except ValueError as exc:
        raise HTTPException(422, "REST source requires an HTTP(S) URL, records path, and valid field mappings") from exc


@pipeline_router.get("/sources", response_model=list[SourceOut])
async def list_sources(
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> list[SourceOut]:
    rows = await SqlAlchemySourceRepository(session).list_sources()
    include_config = _has_admin_config_access(request, user)
    return [_serialize_source(r, include_config=include_config) for r in rows]


@pipeline_router.post("/sources", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
async def create_source(
    body: SourceCreateRequest,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> SourceOut:
    _validate_rest_source(body.kind.value, body.config)
    repo = SqlAlchemySourceRepository(session)
    if await repo.get_by_name(body.name) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Source name already exists")
    src = Source(
        name=body.name,
        kind=body.kind.value,
        queue=body.queue,
        enabled=body.enabled,
        cron_expr=body.cron_expr,
        catch_up=body.catch_up,
        config=body.config,
        checkpoint={},
        quota_state={},
    )
    created = await repo.create(src)
    await session.commit()
    return _serialize_source(created, include_config=True)


@pipeline_router.patch("/sources/{source_id}", response_model=SourceOut)
async def update_source(
    source_id: UUID,
    body: SourceUpdateRequest,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> SourceOut:
    repo = SqlAlchemySourceRepository(session)
    src = await repo.get_by_id(source_id)
    if src is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")
    if body.queue is not None:
        src.queue = body.queue
    if body.enabled is not None:
        src.enabled = body.enabled
    if body.cron_expr is not None:
        src.cron_expr = body.cron_expr
    if body.catch_up is not None:
        src.catch_up = body.catch_up
    if body.config is not None:
        config = _restore_redacted_config(body.config, src.config)
        _validate_rest_source(src.kind, config)
        src.config = config
    saved = await repo.save(src)
    await session.commit()
    return _serialize_source(saved, include_config=True)


@pipeline_router.post("/sources/{source_id}/test", response_model=PipelineRunOut)
async def dry_run_source(
    source_id: UUID,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> PipelineRunOut:
    runner = _build_runner(request, session, settings, cipher)
    try:
        run = await runner.run_source(source_id, trigger="dry_run", dry_run=True)
        await session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return PipelineRunOut.model_validate(run)


@pipeline_router.post("/sources/{source_id}/run", response_model=PipelineRunOut)
async def trigger_source_run(
    source_id: UUID,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> PipelineRunOut:
    runner = _build_runner(request, session, settings, cipher)
    try:
        run = await runner.run_source(source_id, trigger="manual", report_progress=True)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return PipelineRunOut.model_validate(run)


@pipeline_router.get("/runs", response_model=PaginatedRunsOut)
async def list_runs(
    source_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> PaginatedRunsOut:
    items, total = await SqlAlchemyRunRepository(session).list_runs(source_id=source_id, limit=limit, offset=offset)
    return PaginatedRunsOut(
        items=[PipelineRunOut.model_validate(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@pipeline_router.get("/runs/{run_id}/stages", response_model=list[RunStageOut])
async def list_run_stages(
    run_id: UUID,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> list[RunStageOut]:
    stages = await SqlAlchemyRunRepository(session).list_stages(run_id)
    return [RunStageOut.model_validate(s) for s in stages]


@pipeline_router.get("/runs/{run_id}/logs")
async def stream_run_logs(
    run_id: UUID,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    run_repo = SqlAlchemyRunRepository(session)
    run = await run_repo.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    stages = await run_repo.list_stages(run_id)

    async def _gen():
        for st in stages:
            line = f"[{st.stage}] status={st.status} {st.log_excerpt or ''}".strip()
            yield f"data: {line}\n\n"
            await asyncio.sleep(0)

    return StreamingResponse(_gen(), media_type="text/event-stream")


@pipeline_router.get("/notifications", response_model=PaginatedNotificationsOut)
async def list_notifications(
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> PaginatedNotificationsOut:
    items, total = await SqlAlchemyNotificationRepository(session).list_notifications(
        unread_only=unread_only, limit=limit, offset=offset
    )
    return PaginatedNotificationsOut(
        items=[NotificationOut.model_validate(n) for n in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
async def mark_notification_read(
    notification_id: UUID,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:write", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> NotificationOut:
    row = await SqlAlchemyNotificationRepository(session).mark_read(notification_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    await session.commit()
    return NotificationOut.model_validate(row)


@oathnet_router.post("/uploads/oathnet-html", response_model=PipelineRunOut)
async def upload_oathnet_html(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> PipelineRunOut:
    filename = Path((file.filename or "").replace("\\", "/")).name
    if Path(filename).suffix.lower() not in {".html", ".htm"}:
        raise HTTPException(422, "Expected an OathNet HTML file")
    filename = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in filename)
    if len(filename) > 255:
        raise HTTPException(422, "Upload filename is too long")

    content = await file.read(_MAX_UPLOAD_REQUEST_BYTES)
    try:
        upload = ManualUploadCollector.prepare_upload(content, filename, user.username)
    except ValueError as exc:
        raise HTTPException(422, "Expected an OathNet HTML results page") from exc

    src_repo = SqlAlchemySourceRepository(session)
    src = await src_repo.get_by_name("manual-upload")
    if src is None:
        src = await src_repo.create(
            Source(
                name="manual-upload",
                kind=SourceKind.MANUAL_UPLOAD.value,
                queue="fast",
                enabled=True,
                cron_expr="0 0 31 2 *",
                catch_up=False,
                config={},
                checkpoint={},
                quota_state={},
            )
        )
    if src.kind != SourceKind.MANUAL_UPLOAD.value:
        raise HTTPException(409, "Manual upload source has the wrong kind")

    runner = _build_runner(request, session, settings, cipher)
    run = await runner.run_source(
        src.id,
        trigger="manual",
        dry_run=False,
        config_override={"upload": upload},
    )
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="manual_upload",
            target_type="pipeline_run",
            target_id=run.id,
            diff={"filename": filename, "sha256": sha256(content).hexdigest(), "size_bytes": len(content)},
        )
    )
    await session.commit()
    return PipelineRunOut.model_validate(run)


pipeline_router.include_router(oathnet_router)
