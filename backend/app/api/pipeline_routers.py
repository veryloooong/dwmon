import time
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any
from uuid import UUID

from arq.constants import abort_jobs_ss
from croniter import croniter
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.bounded_upload import MAX_UPLOAD_REQUEST_BYTES, BoundedUploadRoute
from app.api.deps import get_app_settings, get_cipher, get_session, require_roles
from app.api.run_logs import run_log_events
from app.collectors.base import CollectorRegistry, validate_rg_pattern
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.rest_api import RestSourceConfig
from app.config import Settings
from app.db.models import AuditEvent, Source, User
from app.domain.enums import Role, RunStatus, SourceKind, StageStatus
from app.domain.run_logs import redact_stage_excerpt
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher, WebhookPublisher
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyArtifactRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyNotificationRepository,
    SqlAlchemyRunLogRepository,
    SqlAlchemyRunRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemySourceRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.security.ssrf import validate_outbound_url_syntax
from app.services.collector_scripts import ScriptBinding, approved_script
from app.services.notification_service import NotificationService
from app.services.retention_service import ArtifactRetentionService

pipeline_router = APIRouter(prefix="/api/v1")

oathnet_router = APIRouter(route_class=BoundedUploadRoute)


def _validate_source_config(v: dict[str, Any] | None) -> dict[str, Any] | None:
    if v is None:
        return None
    if "exclude_filename_keywords" in v and v["exclude_filename_keywords"] is not None:
        val = v["exclude_filename_keywords"]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError("config.exclude_filename_keywords must be a list of strings")
    if "rg_pattern" in v and v["rg_pattern"] is not None:
        validate_rg_pattern(v["rg_pattern"])
    if "base_url" in v and v["base_url"] is not None and str(v["base_url"]).strip():
        validate_outbound_url_syntax(str(v["base_url"]))
    return v


def _validate_cron_expr(v: str | None) -> str | None:
    if v is None:
        return None
    stripped = v.strip()
    if not stripped or not croniter.is_valid(stripped):
        raise ValueError(f"Invalid cron expression: {v!r}")
    return stripped


class SourceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: SourceKind
    enabled: bool = True
    cron_expr: str = "0 5 * * *"
    catch_up: bool = True
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("cron_expr")
    @classmethod
    def check_cron_expr(cls, v: str) -> str:
        validated = _validate_cron_expr(v)
        assert validated is not None
        return validated

    @field_validator("config")
    @classmethod
    def check_config(cls, v: dict[str, Any]) -> dict[str, Any]:
        validated = _validate_source_config(v)
        assert validated is not None
        return validated


class SourceUpdateRequest(BaseModel):
    enabled: bool | None = None
    cron_expr: str | None = None
    catch_up: bool | None = None
    config: dict[str, Any] | None = None

    @field_validator("cron_expr")
    @classmethod
    def check_cron_expr(cls, v: str | None) -> str | None:
        return _validate_cron_expr(v)

    @field_validator("config")
    @classmethod
    def check_config(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_source_config(v)


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    kind: str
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

    @field_validator("log_excerpt")
    @classmethod
    def redact_excerpt(cls, value: str | None) -> str | None:
        return redact_stage_excerpt(value) if value is not None else None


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

    @field_validator("error_summary")
    @classmethod
    def redact_error_summary(cls, value: str | None) -> str | None:
        return redact_stage_excerpt(value) if value is not None else None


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
        run_logs=SqlAlchemyRunLogRepository(request.app.state.session_factory),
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


async def _validate_script_binding(
    session: AsyncSession, kind: str, config: dict[str, Any], actor: User, source_id: UUID,
) -> None:
    if kind != SourceKind.SCRIPTED.value:
        return
    try:
        binding = ScriptBinding.model_validate(config)
    except ValueError as exc:
        raise HTTPException(422, "Scripted source requires an approved version ID") from exc
    try:
        version = await approved_script(session, binding)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    await SqlAlchemyAuditRepository(session).add(AuditEvent(
        actor=actor.username, action="collector_script.bind", target_type="source", target_id=source_id,
        diff={"version_id": str(version.id), "sha256": version.sha256},
    ))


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
        enabled=body.enabled,
        cron_expr=body.cron_expr,
        catch_up=body.catch_up,
        config=body.config,
        checkpoint={},
        quota_state={},
    )
    created = await repo.create(src)
    await _validate_script_binding(session, src.kind, src.config, _user, src.id)
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=_user.username,
            action="source.create",
            target_type="source",
            target_id=created.id,
            diff={
                "name": created.name,
                "kind": created.kind,
                "enabled": created.enabled,
                "cron_expr": created.cron_expr,
                "catch_up": created.catch_up,
                "config": _redact_sensitive_config(created.config),
            },
        )
    )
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
    diff: dict[str, Any] = {}
    if body.enabled is not None and body.enabled != src.enabled:
        diff["enabled"] = {"from": src.enabled, "to": body.enabled}
        src.enabled = body.enabled
    if body.cron_expr is not None and body.cron_expr != src.cron_expr:
        diff["cron_expr"] = {"from": src.cron_expr, "to": body.cron_expr}
        src.cron_expr = body.cron_expr
    if body.catch_up is not None and body.catch_up != src.catch_up:
        diff["catch_up"] = {"from": src.catch_up, "to": body.catch_up}
        src.catch_up = body.catch_up
    if body.config is not None:
        config = _restore_redacted_config(body.config, src.config)
        _validate_rest_source(src.kind, config)
        if config != src.config:
            await _validate_script_binding(session, src.kind, config, _user, src.id)
            diff["config"] = {
                "from": _redact_sensitive_config(src.config),
                "to": _redact_sensitive_config(config),
            }
            src.config = config
    if body.enabled is True and src.kind == SourceKind.SCRIPTED.value:
        try:
            await approved_script(session, ScriptBinding.model_validate(src.config))
        except ValueError as exc:
            raise HTTPException(409, "Enable requires an approved script version") from exc
    saved = await repo.save(src)
    if diff:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=_user.username,
                action="source.update",
                target_type="source",
                target_id=saved.id,
                diff=diff,
            )
        )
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
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=_user.username,
            action="run.trigger",
            target_type="pipeline_run",
            target_id=run.id,
            diff={"source_id": str(source_id), "status": run.status},
        )
    )
    await session.commit()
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


@pipeline_router.get("/runs/{run_id}", response_model=PipelineRunOut)
async def get_run(
    run_id: UUID,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> PipelineRunOut:
    run = await SqlAlchemyRunRepository(session).get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    return PipelineRunOut.model_validate(run)


@pipeline_router.post("/runs/{run_id}/cancel", response_model=PipelineRunOut)
async def cancel_run(
    run_id: UUID,
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> PipelineRunOut:
    run_repo = SqlAlchemyRunRepository(session)
    run = await run_repo.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    if run.status not in {RunStatus.RUNNING.value, RunStatus.QUEUED.value}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel run in status '{run.status}'",
        )
    now = datetime.now(UTC)
    prev_status = run.status
    run.status = RunStatus.CANCELLED.value
    run.finished_at = now
    run.error_summary = "Cancelled by operator"
    for stage in await run_repo.list_stages(run_id):
        if stage.status in {StageStatus.RUNNING.value, StageStatus.PENDING.value}:
            stage.status = StageStatus.CANCELLED.value
            stage.finished_at = now
            excerpt = redact_stage_excerpt(stage.log_excerpt or "")
            stage.log_excerpt = f"{excerpt}\nCancelled by operator" if excerpt else "Cancelled by operator"
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="run.cancel",
            target_type="pipeline_run",
            target_id=run.id,
            diff={"source_id": str(run.source_id), "previous_status": prev_status},
        )
    )
    await session.commit()
    await session.refresh(run)
    redis_client = getattr(request.app.state, "redis_client", None)
    if redis_client is not None and hasattr(redis_client, "get") and hasattr(redis_client, "zadd"):
        try:
            job_id = await redis_client.get(f"dwmon:run:job:{run_id}")
            if job_id:
                await redis_client.zadd(abort_jobs_ss, {str(job_id): int(time.time() * 1000)})
        except Exception:
            pass
    return PipelineRunOut.model_validate(run)


@pipeline_router.get("/runs/{run_id}/stages", response_model=list[RunStageOut])
async def list_run_stages(
    run_id: UUID,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> list[RunStageOut]:
    stages = await SqlAlchemyRunRepository(session).list_stages(run_id)
    return [RunStageOut.model_validate(s) for s in stages]


@pipeline_router.get(
    "/runs/{run_id}/logs",
    response_class=StreamingResponse,
    responses={200: {
        "description": "Timestamped run events with JSON data frames containing stage, level, and message.",
        "content": {"text/event-stream": {"schema": {"type": "string"}}},
    }},
)
async def stream_run_logs(
    run_id: UUID,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    if await SqlAlchemyRunRepository(session).get_run(run_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    await session.rollback()
    return StreamingResponse(
        run_log_events(request.app.state.session_factory, run_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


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

    content = await file.read(MAX_UPLOAD_REQUEST_BYTES)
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
            action="oathnet_html.upload",
            target_type="pipeline_run",
            target_id=run.id,
            diff={"filename": filename, "sha256": sha256(content).hexdigest(), "size_bytes": len(content)},
        )
    )
    await session.commit()
    return PipelineRunOut.model_validate(run)


pipeline_router.include_router(oathnet_router)
