import asyncio
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from arq.constants import abort_jobs_ss
from croniter import croniter
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from telethon.errors import RPCError

from app.api.bounded_upload import MAX_UPLOAD_REQUEST_BYTES, BoundedUploadRoute
from app.api.deps import get_app_settings, get_cipher, get_session, require_roles
from app.api.run_logs import RUN_LOG_ROLES, RUN_LOG_SCOPES, RunLogResponse, run_log_events
from app.collectors.base import CollectorRegistry, CollectorSessionError, validate_rg_pattern
from app.collectors.manual_upload import ManualUploadCollector
from app.collectors.rest_api import RestSourceConfig
from app.collectors.telegram_channel import (
    TelegramChannelCollector,
    TelegramChannelUnavailable,
    TelegramSessionBusy,
)
from app.config import Settings
from app.db.models import AuditEvent, Source, User
from app.db.source_runs import SourceAlreadyRunning, SourceRunSession, source_run_session
from app.domain.classifiers import validate_bounded_regex
from app.domain.enums import Role, RunStatus, SourceKind, StageStatus
from app.enrichers.hibp import HibpRangeEnricher
from app.pipeline.runner import PipelineRunner, UnsupportedSourceKind
from app.publishers.sinks import CompositePublisher, RedisStreamPublisher, WebhookPublisher
from app.repositories.quota import SqlAlchemySourceQuotaRepository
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
from app.services.script_cookies import ScriptCookieStore
from app.services.telegram_sessions import (
    TelegramLoginError,
    TelegramSessionConfigError,
    TelegramSessionConflictError,
    TelegramSessionManager,
    TelegramSessionNotFoundError,
    TelegramSessionRateLimitError,
    validate_session_name,
)

pipeline_router = APIRouter(prefix="/api/v1")

oathnet_router = APIRouter(route_class=BoundedUploadRoute)
HibpDailyLimit = Annotated[int, Field(strict=True, ge=1)]
_MANUAL_UPLOAD_SOURCE = "manual-upload"
_NOTIFICATION_READ_BATCH_SIZE = 500
_TELEGRAM_BINDING_KEYS = ("channel", "session_name", "api_id", "api_hash")
_SOURCE_CONFIG_KEYS: dict[str, frozenset[str]] = {
    SourceKind.TELEGRAM_CHANNEL: frozenset({
        "api_hash", "api_id", "archive_passwords", "catch_up", "channel", "download_connections",
        "exclude_filename_keywords", "hours", "lookback_days", "max_catchup_days", "max_gb",
        "max_run_minutes", "rg_pattern", "session_name",
    }),
    SourceKind.WEB_BS4: frozenset({
        "base_url", "fields", "headers", "item_selector", "pagination", "skip_if_regex", "source_label",
    }),
    SourceKind.REST_API: frozenset(RestSourceConfig.model_fields),
    SourceKind.SCRIPTED: frozenset(ScriptBinding.model_fields),
    SourceKind.MANUAL_UPLOAD: frozenset(),
}
_WEB_CONFIG_OBJECT_KEYS = {
    "fields": frozenset({"domain", "id", "lines", "password", "title", "url", "username"}),
    "pagination": frozenset({"max_pages", "param"}),
}
_SOURCE_CONFIG_DESCRIPTION = " ".join(
    f"{kind} accepts {', '.join(sorted(keys))}." if keys else f"{kind} uses an empty config."
    for kind, keys in _SOURCE_CONFIG_KEYS.items()
)


def _validate_source_config(v: dict[str, Any] | None) -> dict[str, Any] | None:
    if v is None:
        return None
    if "exclude_filename_keywords" in v and v["exclude_filename_keywords"] is not None:
        val = v["exclude_filename_keywords"]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError("config.exclude_filename_keywords must be a list of strings")
    if "archive_passwords" in v and v["archive_passwords"] is not None:
        pws = v["archive_passwords"]
        if pws != _REDACTED_CONFIG_VALUE:
            if not isinstance(pws, list) or not all(isinstance(x, str) for x in pws):
                raise ValueError("config.archive_passwords must be a list of strings")
            if len(pws) > 32 or any(len(x.strip()) > 128 for x in pws):
                raise ValueError("config.archive_passwords accepts at most 32 entries of up to 128 characters")
    if "max_run_minutes" in v and v["max_run_minutes"] is not None:
        budget = v["max_run_minutes"]
        if isinstance(budget, bool) or not isinstance(budget, (int, float)) or budget < 0:
            raise ValueError("config.max_run_minutes must be a non-negative number")
    if "lookback_days" in v and v["lookback_days"] is not None:
        lb = v["lookback_days"]
        if isinstance(lb, bool) or not isinstance(lb, (int, float)) or not (0 < lb <= 365):
            raise ValueError("config.lookback_days must be a number between 1 and 365")
    if "download_connections" in v and v["download_connections"] is not None:
        conns = v["download_connections"]
        if isinstance(conns, bool) or not isinstance(conns, int) or not (1 <= conns <= 4):
            raise ValueError("config.download_connections must be an integer between 1 and 4")
    if "session_name" in v and v["session_name"] is not None:
        sname = v["session_name"]
        if not isinstance(sname, str):
            raise ValueError("config.session_name must be a string")
        cleaned_sname = sname.strip()
        if cleaned_sname and cleaned_sname != "auto":
            validate_session_name(cleaned_sname)
    if "rg_pattern" in v and v["rg_pattern"] is not None:
        validate_rg_pattern(v["rg_pattern"])
    if "skip_if_regex" in v and v["skip_if_regex"] is not None:
        raw_skip = v["skip_if_regex"]
        if not isinstance(raw_skip, str):
            raise ValueError("config.skip_if_regex must be a string")
        if raw_skip.strip():
            validate_bounded_regex(raw_skip, field_name="config.skip_if_regex")
    if "pagination" in v and isinstance(v["pagination"], dict):
        max_pages = v["pagination"].get("max_pages")
        if max_pages is not None and (isinstance(max_pages, bool) or not isinstance(max_pages, int) or not (1 <= max_pages <= 100)):
            raise ValueError("config.pagination.max_pages must be an integer between 1 and 100")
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
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    kind: SourceKind
    enabled: bool = True
    cron_expr: str = "0 5 * * *"
    catch_up: bool = True
    hibp_daily_limit: HibpDailyLimit | None = None
    config: dict[str, Any] = Field(default_factory=dict, description=_SOURCE_CONFIG_DESCRIPTION)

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
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    cron_expr: str | None = None
    catch_up: bool | None = None
    hibp_daily_limit: HibpDailyLimit | None = None
    config: dict[str, Any] | None = Field(default=None, description=_SOURCE_CONFIG_DESCRIPTION)

    @field_validator("cron_expr")
    @classmethod
    def check_cron_expr(cls, v: str | None) -> str | None:
        return _validate_cron_expr(v)

    @field_validator("config")
    @classmethod
    def check_config(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_source_config(v)


class ResetCheckpointRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    clear_last_run: bool = False


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    kind: str
    enabled: bool
    cron_expr: str
    catch_up: bool
    hibp_daily_limit: int | None = None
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


class NotificationsMarkedOut(BaseModel):
    marked: int
    has_more: bool


async def _get_source_run_session(
    request: Request,
    auth_session: AsyncSession = Depends(get_session),
) -> AsyncIterator[SourceRunSession]:
    existing = None
    if auth_session.get_bind().dialect.name == "sqlite":
        existing = auth_session
    else:
        # Authentication is read-only. Release its connection before collecting.
        await auth_session.close()
    try:
        async with source_run_session(request.app.state.source_run_factory, existing) as locked:
            yield locked
    except SourceAlreadyRunning as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except UnsupportedSourceKind as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


def _build_runner(
    request: Request,
    locked: SourceRunSession,
    settings: Settings,
    cipher: FernetPasswordCipher,
    *, new_source: bool = False,
) -> PipelineRunner:
    session = locked.session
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
        hibp_quota=SqlAlchemySourceQuotaRepository(session, None if new_source else request.app.state.session_factory),
        acquire_run_lock=locked.acquire,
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
    # Legacy rows may contain retired settings. Keep the returned config suitable for editing.
    allowed = _SOURCE_CONFIG_KEYS.get(src.kind, frozenset())
    editable = {key: value for key, value in model.config.items() if key in allowed}
    if src.kind == SourceKind.WEB_BS4.value:
        for name, keys in _WEB_CONFIG_OBJECT_KEYS.items():
            if isinstance(value := editable.get(name), dict):
                editable[name] = {key: val for key, val in value.items() if key in keys}
    config = _redact_sensitive_config(editable)
    if src.kind == SourceKind.REST_API.value:
        try:
            config["fields"] = RestSourceConfig.model_validate(src.config).fields
        except ValueError:
            pass
    return model.model_copy(update={"config": config, "hibp_daily_limit": src.quota_state.get("limit")})


def _reject_unknown_keys(config: dict[str, Any], allowed: frozenset[str], field: str) -> None:
    unknown = config.keys() - allowed
    if unknown:
        raise HTTPException(422, f"Unknown keys in {field}: {', '.join(sorted(unknown))}")


def _validate_collector_keys(kind: str, config: dict[str, Any]) -> None:
    _reject_unknown_keys(config, _SOURCE_CONFIG_KEYS.get(kind, frozenset()), "config")
    if kind == SourceKind.WEB_BS4.value:
        for name, keys in _WEB_CONFIG_OBJECT_KEYS.items():
            if (value := config.get(name)) is None:
                continue
            if not isinstance(value, dict):
                raise HTTPException(422, f"config.{name} must be an object")
            _reject_unknown_keys(value, keys, f"config.{name}")


def _validate_collector_config(kind: str, config: dict[str, Any]) -> None:
    if kind != SourceKind.REST_API.value:
        return
    try:
        RestSourceConfig.model_validate(config)
    except ValueError as exc:
        raise HTTPException(422, "REST source requires an HTTP(S) URL, records path, and valid field mappings") from exc


async def _verify_telegram_binding(request: Request, config: dict[str, Any]) -> None:
    collector = request.app.state.collector_registry.get(SourceKind.TELEGRAM_CHANNEL.value)
    if not isinstance(collector, TelegramChannelCollector):
        raise HTTPException(503, "Telegram channel validation is unavailable.")
    try:
        await collector.verify_channel(config)
    except TelegramChannelUnavailable as exc:
        raise HTTPException(422, "The selected Telegram session cannot access the channel. Check its ID and membership.") from exc
    except TelegramSessionBusy as exc:
        raise HTTPException(503, "Telegram session is busy. Try again shortly.") from exc
    except (CollectorSessionError, ValueError) as exc:
        raise HTTPException(422, "Telegram session unavailable. Check its sign-in and API settings.") from exc
    except (OSError, RPCError) as exc:
        raise HTTPException(503, "Telegram channel validation could not finish. Try again shortly.") from exc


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


async def _audit_source_creation(session: AsyncSession, source: Source, actor: User) -> None:
    limit = source.quota_state.get("limit")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=actor.username,
            action="source.create",
            target_type="source",
            target_id=source.id,
            diff={
                "name": source.name,
                "kind": source.kind,
                "enabled": source.enabled,
                "cron_expr": source.cron_expr,
                "catch_up": source.catch_up,
                "config": _redact_sensitive_config(source.config),
                **({"hibp_daily_limit": limit} if limit is not None else {}),
            },
        )
    )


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
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> SourceOut:
    _validate_collector_keys(body.kind.value, body.config)
    _validate_collector_config(body.kind.value, body.config)
    repo = SqlAlchemySourceRepository(session)
    if await repo.get_by_name(body.name) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Source name already exists")
    if body.kind == SourceKind.TELEGRAM_CHANNEL and body.enabled and body.config.get("channel"):
        await _verify_telegram_binding(request, body.config)
    src = Source(
        name=body.name,
        kind=body.kind.value,
        enabled=body.enabled,
        cron_expr=body.cron_expr,
        catch_up=body.catch_up,
        config=body.config,
        checkpoint={},
        quota_state={"limit": body.hibp_daily_limit} if body.hibp_daily_limit is not None else {},
    )
    created = await repo.create(src)
    await _validate_script_binding(session, src.kind, src.config, _user, src.id)
    await _audit_source_creation(session, created, _user)
    await session.commit()
    return _serialize_source(created, include_config=True)


@pipeline_router.patch("/sources/{source_id}", response_model=SourceOut)
async def update_source(
    source_id: UUID,
    body: SourceUpdateRequest,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> SourceOut:
    repo = SqlAlchemySourceRepository(session)
    editing_limit = "hibp_daily_limit" in body.model_fields_set
    src = await repo.get_by_id(source_id, for_update=editing_limit or body.config is not None or body.enabled is not None)
    if src is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")
    if src.kind == "secretline":
        raise HTTPException(422, "Legacy Secretline sources are retired")
    if body.enabled is True and src.kind not in SourceKind:
        raise HTTPException(422, f"No collector is registered for {src.kind!r}")
    config = src.config
    if body.config is not None:
        _validate_collector_keys(src.kind, body.config)
        config = _restore_redacted_config(body.config, src.config)
        _validate_collector_config(src.kind, config)
    enabled = src.enabled if body.enabled is None else body.enabled
    if src.kind == SourceKind.TELEGRAM_CHANNEL and enabled and config.get("channel"):
        if not src.enabled or any(config.get(key) != src.config.get(key) for key in _TELEGRAM_BINDING_KEYS):
            await _verify_telegram_binding(request, config)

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
    if editing_limit and body.hibp_daily_limit != src.quota_state.get("limit"):
        diff["hibp_daily_limit"] = {"from": src.quota_state.get("limit"), "to": body.hibp_daily_limit}
        quota_state = dict(src.quota_state)
        if body.hibp_daily_limit is None:
            quota_state.pop("limit", None)
        else:
            quota_state["limit"] = body.hibp_daily_limit
        src.quota_state = quota_state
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


_CHECKPOINT_SEEN_KEYS = frozenset({"seen", "seen_ids", "extract_failures"})


@pipeline_router.post("/sources/{source_id}/reset-checkpoint", response_model=SourceOut)
async def reset_source_checkpoint(
    source_id: UUID,
    body: ResetCheckpointRequest,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    locked: SourceRunSession = Depends(_get_source_run_session),
) -> SourceOut:
    actor_username = _user.username
    await locked.acquire(source_id)
    session = locked.session
    repo = SqlAlchemySourceRepository(session)
    src = await repo.get_by_id(source_id, for_update=True)
    if src is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")

    cp = src.checkpoint if isinstance(src.checkpoint, dict) else {}
    cleared_seen_count = sum(
        len(cp[key]) for key in ("seen", "seen_ids") if isinstance(cp.get(key), list)
    )
    src.checkpoint = (
        {}
        if body.clear_last_run
        else {key: value for key, value in cp.items() if key not in _CHECKPOINT_SEEN_KEYS}
    )
    src.updated_at = datetime.now(UTC)
    saved = await repo.save(src)
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=actor_username,
            action="source.reset_checkpoint",
            target_type="source",
            target_id=saved.id,
            diff={
                "name": saved.name,
                "clear_last_run": body.clear_last_run,
                "cleared_seen_count": cleared_seen_count,
            },
        )
    )
    await session.commit()
    return _serialize_source(saved, include_config=True)


@pipeline_router.post("/sources/{source_id}/test", response_model=PipelineRunOut)
async def dry_run_source(
    source_id: UUID,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    locked: SourceRunSession = Depends(_get_source_run_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> PipelineRunOut:
    runner = _build_runner(request, locked, settings, cipher)
    try:
        run = await runner.run_source(source_id, trigger="dry_run", dry_run=True)
        await locked.session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return PipelineRunOut.model_validate(run)


@pipeline_router.post("/sources/{source_id}/run", response_model=PipelineRunOut)
async def trigger_source_run(
    source_id: UUID,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    locked: SourceRunSession = Depends(_get_source_run_session),
    settings: Settings = Depends(get_app_settings),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> PipelineRunOut:
    session = locked.session
    actor_username = _user.username
    runner = _build_runner(request, locked, settings, cipher)
    active_runs: dict[UUID, asyncio.Task[Any]] = getattr(request.app.state, "active_manual_runs", {})
    tracked_run_id: UUID | None = None
    run_task: asyncio.Task[Any] | None = None

    async def _register_manual_run(run_id: UUID) -> None:
        nonlocal tracked_run_id
        if run_task is not None:
            tracked_run_id = run_id
            active_runs[run_id] = run_task

    run_task = asyncio.create_task(
        runner.run_source(
            source_id, trigger="manual", report_progress=True, on_run_started=_register_manual_run
        )
    )
    try:
        try:
            run = await run_task
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except asyncio.CancelledError:
            if tracked_run_id is not None:
                await session.rollback()
                session.expire_all()
                cancelled = await SqlAlchemyRunRepository(session).get_run(tracked_run_id)
                if cancelled is not None and cancelled.status == RunStatus.CANCELLED.value:
                    run = cancelled
                else:
                    raise
            else:
                raise
    finally:
        if not run_task.done():
            run_task.cancel()
            try:
                await run_task
            except BaseException:
                pass
        if tracked_run_id is not None:
            active_runs.pop(tracked_run_id, None)

    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=actor_username,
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
    run.error_summary = f"Cancelled by {user.username}"
    for stage in await run_repo.list_stages(run_id):
        if stage.status in {StageStatus.RUNNING.value, StageStatus.PENDING.value}:
            stage.status = StageStatus.CANCELLED.value
            stage.finished_at = now
            stage.log_excerpt = (
                f"{stage.log_excerpt}\nCancelled by {user.username}"
                if stage.log_excerpt
                else f"Cancelled by {user.username}"
            )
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
    manual_task = getattr(request.app.state, "active_manual_runs", {}).get(run_id)
    if manual_task is not None and not manual_task.done():
        manual_task.cancel()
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
    responses={
        200: {
            "description": "Timestamped run events with JSON data frames containing stage, level, and message.",
            "content": {"text/event-stream": {"schema": {"type": "string"}}},
        },
        429: {"description": "Too many concurrent log streams"},
    },
)
async def stream_run_logs(
    run_id: UUID,
    request: Request,
    user: User = Depends(require_roles(*RUN_LOG_ROLES, scope=RUN_LOG_SCOPES)),
    session: AsyncSession = Depends(get_session),
    after_id: Annotated[int, Query(ge=0)] = 0,
) -> StreamingResponse:
    if await SqlAlchemyRunRepository(session).get_run(run_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    resume_after_id = after_id if isinstance(after_id, int) else 0
    if resume_after_id == 0 and request.scope.get("headers"):
        raw_last_id = request.headers.get("last-event-id", "").strip()
        if raw_last_id.isdigit():
            resume_after_id = int(raw_last_id)
    user_id = user.id
    api_key_id = getattr(request.state, "api_key_id", None)
    await session.rollback()
    return RunLogResponse(
        run_log_events(
            request.app.state.session_factory,
            run_id,
            jwt_claims=getattr(request.state, "jwt_claims", None),
            api_key_identity=(api_key_id, user_id) if api_key_id is not None else None,
            after_id=resume_after_id,
        ),
        request.app.state.run_log_stream_limiter,
        user_id,
    )


@pipeline_router.get("/notifications", response_model=PaginatedNotificationsOut)
async def list_notifications(
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_roles(
        Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "notifications:write", "admin"),
    )),
    session: AsyncSession = Depends(get_session),
) -> PaginatedNotificationsOut:
    items, total = await SqlAlchemyNotificationRepository(session).list_notifications(
        user.id, unread_only=unread_only, limit=limit, offset=offset
    )
    return PaginatedNotificationsOut(
        items=[NotificationOut.model_validate(n).model_copy(update={"read": read}) for n, read in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@pipeline_router.patch("/notifications/read-all", response_model=NotificationsMarkedOut)
async def mark_all_notifications_read(
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")),
    session: AsyncSession = Depends(get_session),
) -> NotificationsMarkedOut:
    marked, has_more = await SqlAlchemyNotificationRepository(session).mark_all_read(
        user.id, limit=_NOTIFICATION_READ_BATCH_SIZE,
    )
    if marked:
        await SqlAlchemyAuditRepository(session).add(AuditEvent(
            actor=user.username, action="notification.read_all", target_type="notification", diff={"marked": marked},
        ))
    await session.commit()
    return NotificationsMarkedOut(marked=marked, has_more=has_more)


@pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
async def mark_notification_read(
    notification_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")),
    session: AsyncSession = Depends(get_session),
) -> NotificationOut:
    result = await SqlAlchemyNotificationRepository(session).mark_read(notification_id, user.id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    notification, recorded = result
    if recorded:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(actor=user.username, action="notification.read", target_type="notification", target_id=notification_id)
        )
    await session.commit()
    return NotificationOut.model_validate(notification).model_copy(update={"read": True})


@oathnet_router.post("/uploads/oathnet-html", response_model=PipelineRunOut)
async def upload_oathnet_html(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
    locked: SourceRunSession = Depends(_get_source_run_session),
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

    # Serialize creation of the reserved source before it has a database ID.
    await locked.acquire(_MANUAL_UPLOAD_SOURCE)
    session = locked.session
    src_repo = SqlAlchemySourceRepository(session)
    src = await src_repo.get_by_name(_MANUAL_UPLOAD_SOURCE)
    new_source = src is None
    if src is None:
        if not _has_admin_config_access(request, user):
            raise HTTPException(403, "An administrator must initialize OathNet uploads")
        src = await src_repo.create(
            Source(
                name=_MANUAL_UPLOAD_SOURCE,
                kind=SourceKind.MANUAL_UPLOAD.value,
                enabled=True,
                cron_expr="0 0 31 2 *",
                catch_up=False,
                config={},
                checkpoint={},
                quota_state={},
            )
        )
        await _audit_source_creation(session, src, user)
    if src.kind != SourceKind.MANUAL_UPLOAD.value:
        raise HTTPException(409, "Manual upload source has the wrong kind")

    runner = _build_runner(request, locked, settings, cipher, new_source=new_source)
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


class ScriptCookieUpdateRequest(BaseModel):
    cookie: str = Field(min_length=1, max_length=16_384)


class ScriptCookieOut(BaseModel):
    host: str
    cookie_length: int
    updated_at: datetime | None = None


def _cookie_store(settings: Settings) -> ScriptCookieStore:
    return ScriptCookieStore(
        Path(settings.dwmon_cookies_file),
        owner_uid=settings.script_broker_uid,
        owner_gid=settings.script_broker_gid,
    )


@pipeline_router.get("/script-cookies", response_model=list[ScriptCookieOut])
async def list_script_cookies(
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    settings: Settings = Depends(get_app_settings),
) -> list[ScriptCookieOut]:
    try:
        items = _cookie_store(settings).list_hosts()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    return [
        ScriptCookieOut(host=item.host, cookie_length=item.cookie_length, updated_at=item.updated_at)
        for item in items
    ]


@pipeline_router.put("/script-cookies/{host}", response_model=ScriptCookieOut)
async def upsert_script_cookie(
    host: str,
    body: ScriptCookieUpdateRequest,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
) -> ScriptCookieOut:
    try:
        saved = _cookie_store(settings).set_cookie(host, body.cookie)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="script_cookie.update",
            target_type="script_cookie",
            diff={"host": saved.host, "cookie_length": saved.cookie_length},
        )
    )
    await session.commit()
    return ScriptCookieOut(host=saved.host, cookie_length=saved.cookie_length, updated_at=saved.updated_at)


@pipeline_router.delete("/script-cookies/{host}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_script_cookie(
    host: str,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    try:
        removed = _cookie_store(settings).delete_cookie(host)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cookie host not found")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="script_cookie.delete",
            target_type="script_cookie",
            diff={"host": host.strip().lower()},
        )
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class TelegramSessionOut(BaseModel):
    name: str
    is_default: bool
    in_use: bool
    updated_at: datetime | None = None


class TelegramLoginStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=48)
    phone: str = Field(min_length=8, max_length=32)


class TelegramLoginVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str | None = Field(default=None, max_length=32)
    password: str | None = Field(default=None, max_length=256)


class TelegramLoginStepOut(BaseModel):
    login_id: str
    status: Literal["code_required", "password_required", "completed"]
    session: TelegramSessionOut | None = None


def _tg_session_manager(request: Request) -> TelegramSessionManager:
    return request.app.state.telegram_session_manager


@pipeline_router.get("/telegram-sessions", response_model=list[TelegramSessionOut])
async def list_telegram_sessions(
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> list[TelegramSessionOut]:
    items = _tg_session_manager(request).list_sessions()
    return [
        TelegramSessionOut(
            name=item.name,
            is_default=item.is_default,
            in_use=item.in_use,
            updated_at=item.updated_at,
        )
        for item in items
    ]


@pipeline_router.post("/telegram-sessions/login/start", response_model=TelegramLoginStepOut)
async def start_telegram_session_login(
    body: TelegramLoginStartRequest,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> TelegramLoginStepOut:
    try:
        res = await _tg_session_manager(request).start_login(name=body.name, phone=body.phone)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TelegramSessionRateLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except (TelegramSessionConfigError, TelegramLoginError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return TelegramLoginStepOut(login_id=res.login_id, status=res.status)


@pipeline_router.post("/telegram-sessions/login/{login_id}/verify", response_model=TelegramLoginStepOut)
async def verify_telegram_session_login(
    login_id: str,
    body: TelegramLoginVerifyRequest,
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> TelegramLoginStepOut:
    try:
        res = await _tg_session_manager(request).verify_login(
            login_id,
            code=body.code,
            password=body.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TelegramSessionRateLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except TelegramLoginError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    session_out = None
    if res.session is not None:
        session_out = TelegramSessionOut(
            name=res.session.name,
            is_default=res.session.is_default,
            in_use=res.session.in_use,
            updated_at=res.session.updated_at,
        )
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=user.username,
                action="telegram_session.create",
                target_type="telegram_session",
                diff={"name": res.session.name},
            )
        )
        await session.commit()
    return TelegramLoginStepOut(login_id=res.login_id, status=res.status, session=session_out)


@pipeline_router.delete("/telegram-sessions/login/{login_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_telegram_session_login(
    login_id: str,
    request: Request,
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
) -> Response:
    await _tg_session_manager(request).cancel_login(login_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@pipeline_router.delete("/telegram-sessions/{name}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_telegram_session(
    name: str,
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    try:
        clean_name = validate_session_name(name)
        removed = _tg_session_manager(request).delete_session(clean_name)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except TelegramSessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Telegram session not found")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="telegram_session.delete",
            target_type="telegram_session",
            diff={"name": clean_name},
        )
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
