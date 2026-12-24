import asyncio
import json
import logging
import re
from collections.abc import AsyncGenerator
from contextlib import aclosing, suppress
from enum import Enum
from time import monotonic
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from openai import APIError, APIStatusError, APITimeoutError
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.types import Receive, Scope, Send

from app.api.deps import get_active_jwt_user, get_session, require_roles
from app.api.pipeline_routers import SourceCreateRequest, _validate_collector_config, _validate_collector_keys
from app.api.run_logs import RunLogStreamLimiter
from app.collectors.base import CollectionScope
from app.db.models import AssistantSettings, AuditEvent, User
from app.domain.enums import Role
from app.repositories.assistant import Conversations, SqlAlchemyAssistantReads
from app.repositories.sqlalchemy import SqlAlchemyScopeRepository
from app.security.secret_filter import contains_secret, extract_secret_hash_candidates
from app.security.ssrf import validate_outbound_url_syntax
from app.services.assistant import AssistantDraft, complete, context, read_tool
from app.services.assistant_jobs import AssistantJobManager
from app.services.run_log_failures import safe_failure

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/assistant", tags=["assistant"])
Admin = Annotated[User, Depends(require_roles(Role.ADMIN))]
Member = Annotated[User, Depends(require_roles(Role.ADMIN, Role.ANALYST))]
Session = Annotated[AsyncSession, Depends(get_session)]


_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "accept-encoding",
})


class ProviderInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    endpoint_url: str = Field(
        max_length=529,
        description="Full public HTTPS URL that accepts OpenAI-compatible Chat Completions requests.",
    )
    model: str = Field(min_length=1, max_length=128)
    api_key: SecretStr | None = Field(default=None, max_length=1024)
    extra_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("extra_headers")
    @classmethod
    def check_extra_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 10:
            raise ValueError("At most 10 extra headers are allowed")
        cleaned: dict[str, str] = {}
        seen_lower: set[str] = set()
        for raw_key, raw_val in value.items():
            key = raw_key.strip()
            val = raw_val.strip()
            if not (1 <= len(key) <= 64) or not _HEADER_NAME_RE.fullmatch(key):
                raise ValueError("Invalid header name")
            low = key.lower()
            if low in _FORBIDDEN_HEADERS:
                raise ValueError(f"Header {key!r} is not allowed")
            if low in seen_lower:
                raise ValueError(f"Duplicate header name {key!r}")
            if not (1 <= len(val) <= 256) or any(ord(c) < 32 or ord(c) > 126 for c in val):
                raise ValueError("Invalid header value")
            if contains_secret(val):
                raise ValueError("Header values must not contain credentials")
            seen_lower.add(low)
            cleaned[key] = val
        return cleaned

    @field_validator("endpoint_url")
    @classmethod
    def check_url(cls, value: str) -> str:
        try:
            endpoint = validate_outbound_url_syntax(value, require_https=True)
            parsed = urlsplit(endpoint)
            if (
                "?" in endpoint
                or "#" in endpoint
                or "@" in parsed.netloc
                or "\\" in endpoint
                or any(char.isspace() for char in endpoint)
                or parsed.port == 0
            ):
                raise ValueError
        except ValueError:
            raise ValueError("Enter a public HTTPS endpoint without credentials, query, or fragment") from None
        return endpoint

    @field_validator("api_key")
    @classmethod
    def check_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        key = value.get_secret_value().strip()
        if not key:
            return None
        if not key.isascii() or not key.isprintable():
            raise ValueError("Invalid provider key")
        return SecretStr(key)


class ProviderView(BaseModel):
    endpoint_url: str = Field(default="", description="Full Chat Completions URL, or empty if unconfigured.")
    model: str = ""
    key_configured: bool = False
    extra_headers: dict[str, str] = Field(default_factory=dict)


class ProviderTestResult(BaseModel):
    status: Literal["ok"] = "ok"


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    message: str = Field(min_length=1, max_length=4000)


class Exchange(BaseModel):
    message: str
    reply: str


class Preview(BaseModel):
    status: str
    metrics: dict[str, int]


class ActiveChatView(BaseModel):
    active: bool
    job_id: UUID | None = None
    message: str | None = None


def _get_jobs(request: Request) -> AssistantJobManager:
    jobs = getattr(request.app.state, "assistant_jobs", None)
    if jobs is None:
        jobs = AssistantJobManager()
        request.app.state.assistant_jobs = jobs
    return jobs


def _provider_host(endpoint_url: str) -> str:
    return (urlsplit(endpoint_url).hostname or "").lower()


_SAFE_VALUE_ERRORS: frozenset[str] = frozenset({
    "Token budget exceeded",
    "Response limit",
    "Unsafe provider output",
    "Tool limit",
    "Incomplete answer",
    "Tool unavailable",
    "Invalid tool arguments",
    "Round limit",
})


def _assistant_failure(exc: Exception) -> str:
    """Return a fixed safe failure label without leaking exception messages or secrets."""
    if isinstance(exc, APITimeoutError):
        return "operation timed out"
    if isinstance(exc, APIStatusError):
        return f"upstream HTTP {exc.status_code}"
    if isinstance(exc, APIError):
        return "provider request failed"
    if isinstance(exc, PermissionError):
        return "session or settings changed"
    if isinstance(exc, HTTPException):
        return f"validation failed ({exc.status_code})"
    if isinstance(exc, ValueError):
        label = str(exc)
        if label in _SAFE_VALUE_ERRORS:
            return label.lower()
        return "invalid tool call or response"
    return safe_failure(exc)


def _summarize_tool_args(args: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for k, v in args.items():
        if v is None or k == "config":
            continue
        if isinstance(v, Enum):
            summary[k] = v.value
        elif isinstance(v, UUID):
            summary[k] = str(v)
        elif isinstance(v, (bool, int)):
            summary[k] = v
        elif isinstance(v, str):
            summary[k] = v[:128]
    return summary


def _result_count(result: dict[str, Any]) -> int | None:
    for key in (
        "findings",
        "accounts",
        "sources",
        "runs",
        "stages",
        "quotas",
        "notifications",
        "events",
        "scripts",
        "series",
    ):
        val = result.get(key)
        if isinstance(val, list):
            return len(val)
    for key in ("total_matching", "total", "findings_total"):
        val = result.get(key)
        if isinstance(val, int):
            return val
    return None


def audit(session: AsyncSession, user: User, action: str, **diff) -> None:
    session.add(
        AuditEvent(
            actor=user.username,
            action=f"assistant.{action}",
            target_type="assistant",
            target_id=user.id,
            diff=diff,
        )
    )


@router.get("/settings")
async def settings(session: Session, user: Admin) -> ProviderView:
    row = await session.get(AssistantSettings, 1)
    if not row:
        return ProviderView()
    return ProviderView(
        endpoint_url=row.endpoint_url,
        model=row.model,
        key_configured=True,
        extra_headers=dict(row.extra_headers or {}),
    )


async def _resolve_provider_key(
    session: AsyncSession, body: ProviderInput, cipher: Any
) -> tuple[str | None, bytes]:
    if body.api_key is not None:
        raw = body.api_key.get_secret_value()
        return raw, cipher.encrypt_bytes(raw.encode())
    existing = await session.get(AssistantSettings, 1)
    if existing is None:
        raise HTTPException(422, "Enter a provider API key.")
    if existing.endpoint_url != body.endpoint_url:
        raise HTTPException(422, "Re-enter the API key when changing the endpoint URL.")
    return None, existing.key_encrypted


@router.put("/settings")
async def configure(body: ProviderInput, request: Request, session: Session, user: Admin) -> ProviderView:
    _, key_encrypted = await _resolve_provider_key(session, body, request.app.state.cipher)
    await session.merge(
        AssistantSettings(
            id=1,
            endpoint_url=body.endpoint_url,
            model=body.model,
            key_encrypted=key_encrypted,
            revision=uuid4(),
            extra_headers=body.extra_headers,
        )
    )
    audit(
        session,
        user,
        "settings",
        provider_host=_provider_host(body.endpoint_url),
        model=body.model,
        extra_header_names=sorted(body.extra_headers),
    )
    await session.commit()
    await _get_jobs(request).cancel_all()
    return ProviderView(
        endpoint_url=body.endpoint_url,
        model=body.model,
        key_configured=True,
        extra_headers=body.extra_headers,
    )


@router.delete("/settings", status_code=204)
async def remove_settings(request: Request, session: Session, user: Admin) -> None:
    row = await session.get(AssistantSettings, 1)
    if row is not None:
        diff: dict[str, Any] = {
            "provider_host": _provider_host(row.endpoint_url),
            "model": row.model,
            "removed": True,
        }
        await session.delete(row)
    else:
        diff = {"removed": False}
    audit(session, user, "settings_delete", **diff)
    await session.commit()
    await _get_jobs(request).cancel_all()


@router.get("/history")
async def history(request: Request, session: Session, user: Member) -> list[Exchange]:
    rows = await Conversations(session, request.app.state.cipher, user.id).load()
    return [Exchange.model_validate(row) for row in rows]


@router.delete("/history", status_code=204)
async def clear_history(request: Request, session: Session, user: Member) -> None:
    await _get_jobs(request).cancel_user(user.id)
    await Conversations(session, request.app.state.cipher, user.id).clear()
    audit(session, user, "clear")
    await session.commit()


def validate_draft(draft: AssistantDraft) -> None:
    cfg = draft.config
    try:
        SourceCreateRequest.model_validate(draft.model_dump())
        _validate_collector_keys(draft.kind, cfg)
        _validate_collector_config(draft.kind, cfg)
        if draft.kind == "telegram_channel":
            if set(cfg) != {"channel"} or not isinstance(cfg["channel"], str) or not cfg["channel"].strip():
                raise ValueError
        if draft.kind == "web_bs4":
            if set(cfg) != {"base_url", "item_selector", "fields"} or set(cfg["fields"]) != {"lines"}:
                raise ValueError
            if not all(
                isinstance(s, str) and s.strip()
                for s in (
                    cfg["base_url"],
                    cfg["item_selector"],
                    cfg["fields"]["lines"],
                )
            ):
                raise ValueError
    except (ValueError, TypeError, HTTPException):
        raise HTTPException(422, "Invalid source draft") from None


class _BoundedChatStreamResponse(StreamingResponse):
    def __init__(
        self,
        events: AsyncGenerator[str, None],
        limiter: RunLogStreamLimiter | None,
        user_id: UUID,
        *,
        job_id: UUID | None = None,
    ) -> None:
        headers = {"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
        if job_id is not None:
            headers["X-Assistant-Job-Id"] = str(job_id)
        super().__init__(
            events,
            media_type="text/event-stream",
            headers=headers,
        )
        self._events = events
        self._limiter = limiter
        self._user_id = user_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            async with aclosing(self._events):
                await super().__call__(scope, receive, send)
        finally:
            if self._limiter is not None:
                self._limiter.release(self._user_id)


async def admit(
    request: Request,
    session: AsyncSession,
    user: User,
    action: str,
    *,
    daily_token_budget: int | None = None,
    **diff,
) -> Conversations:
    store = Conversations(session, request.app.state.cipher, user.id)
    if not await store.admit(f"assistant.{action}", daily_token_budget=daily_token_budget):
        raise HTTPException(429, "Assistant rate limit or daily token budget reached")
    audit(session, user, action, **diff)
    await session.commit()
    return store


@router.post("/settings/test")
async def test_provider(body: ProviderInput, request: Request, session: Session, user: Admin) -> ProviderTestResult:
    raw_key, key_encrypted = await _resolve_provider_key(session, body, request.app.state.cipher)
    active_key = raw_key if raw_key is not None else request.app.state.cipher.decrypt_bytes(key_encrypted).decode()
    await admit(
        request,
        session,
        user,
        "test_provider",
        provider_host=_provider_host(body.endpoint_url),
        model=body.model,
        extra_header_names=sorted(body.extra_headers),
    )

    async def reject_tool_call(_name: str, _args: dict) -> dict:
        raise ValueError("Unexpected tool call in provider test")

    try:
        async with asyncio.timeout(15):
            received_text = False
            async for event, data in complete(
                body.endpoint_url,
                body.model,
                active_key,
                [{"role": "user", "content": "Reply with OK."}],
                True,
                reject_tool_call,
                max_tokens=64,
                session_id=str(uuid4()),
                extra_headers=body.extra_headers,
            ):
                if event == "delta" and data["text"].strip():
                    received_text = True
            if not received_text:
                raise ValueError("Empty test completion")
    except Exception:
        raise HTTPException(502, "Provider did not return a valid streaming Chat Completions reply") from None
    return ProviderTestResult()


@router.post("/drafts/dry-run")
async def preview(body: AssistantDraft, request: Request, session: Session, user: Admin) -> Preview:
    validate_draft(body)
    await admit(request, session, user, "dry_run", kind=body.kind, name=body.name)
    rule = await SqlAlchemyScopeRepository(session).get_or_create_default()
    scope = CollectionScope(tuple(rule.company_domains), tuple(rule.exclusion_patterns))
    await session.commit()
    try:
        collector = request.app.state.collector_registry.get(body.kind)
        async with asyncio.timeout(60):
            result = await collector.collect(body.config, {}, dry_run=True, scope=scope)
    except Exception:
        raise HTTPException(502, "Draft preview failed") from None
    metrics = {"fetched": len(result.observations), "new_rows": 0}
    if isinstance(result.metrics.get("candidates"), int):
        metrics["candidates"] = result.metrics["candidates"]
    return Preview(status="succeeded", metrics=metrics)


@router.post("/chat", response_class=StreamingResponse)
async def chat(body: Question, request: Request, session: Session, user: Member):
    state = request.app.state
    cfg = await session.get(AssistantSettings, 1)
    if not cfg:
        raise HTTPException(409, "An administrator must configure the assistant in Settings")
    key = state.cipher.decrypt_bytes(cfg.key_encrypted).decode()
    if contains_secret(body.message, provider_key=key):
        raise HTTPException(422, "Remove credentials before sending a message")
    hash_candidates = extract_secret_hash_candidates(body.message)
    if hash_candidates and await SqlAlchemyAssistantReads(session, user.id).has_matching_password_prefix(hash_candidates):
        raise HTTPException(422, "Remove credentials before sending a message")

    jobs = _get_jobs(request)
    if jobs.get_active(user.id) is not None:
        raise HTTPException(409, "An assistant request is already in progress")

    stream_limiter: RunLogStreamLimiter | None = getattr(state, "assistant_stream_limiter", None)
    if stream_limiter is not None and not stream_limiter.acquire(user.id):
        raise HTTPException(429, "Too many concurrent assistant chats")

    try:
        provider_host = _provider_host(cfg.endpoint_url)
        daily_budget = getattr(getattr(state, "settings", None), "assistant_daily_token_budget", 2_000_000)
        store = await admit(
            request,
            session,
            user,
            "chat",
            daily_token_budget=daily_budget,
            provider_host=provider_host,
            model=cfg.model,
        )
        max_total_tokens = (
            min(131_072, store.last_remaining_tokens)
            if getattr(store, "last_remaining_tokens", None) is not None
            else 131_072
        )
        history_rows, session_id = await store.load_with_session(cfg.revision)
        messages = context(history_rows, cfg.revision, body.message)
        extra_headers = dict(cfg.extra_headers or {})
        await session.commit()
        job = jobs.create(user.id, body.message)
    except ValueError:
        if stream_limiter is not None:
            stream_limiter.release(user.id)
        raise HTTPException(409, "An assistant request is already in progress") from None
    except BaseException:
        if stream_limiter is not None:
            stream_limiter.release(user.id)
        raise

    claims = request.state.jwt_claims

    async def authorize(db):
        current = await get_active_jwt_user(db, user.id, claims)
        provider = await db.get(AssistantSettings, 1)
        if not current or current.role != user.role or not provider or provider.revision != cfg.revision:
            raise PermissionError

    async def invoke(name, args):
        async with state.session_factory() as db:
            tool_diff: dict[str, Any] = {
                "tool": name,
                "provider_host": provider_host,
                "model": cfg.model,
                "args": _summarize_tool_args(args),
            }
            try:
                await authorize(db)
                if name == "draft_source_config":
                    validate_draft(AssistantDraft.model_validate(args))
                    result = {"preview": True}
                else:
                    result = await read_tool(SqlAlchemyAssistantReads(db, user.id), name, args)
            except Exception as exc:
                tool_diff["status"] = "failed"
                tool_diff["error"] = _assistant_failure(exc)
                audit(db, user, "tool", **tool_diff)
                await db.commit()
                raise
            count = _result_count(result)
            if count is not None:
                tool_diff["result_count"] = count
            audit(db, user, "tool", **tool_diff)
            await db.commit()
            return result

    async def on_tool_error(name: str, raw_args: str, reason: str) -> None:
        tool_diff: dict[str, Any] = {
            "tool": (name or "")[:64],
            "provider_host": provider_host,
            "model": cfg.model,
            "status": "rejected",
            "error": reason,
            "args_chars": len(raw_args),
        }
        if raw_args and len(raw_args) <= 8192:
            with suppress(Exception):
                parsed = json.loads(raw_args)
                if isinstance(parsed, dict):
                    tool_diff["args"] = _summarize_tool_args(parsed)
        with suppress(Exception):
            async with state.session_factory() as db:
                audit(db, user, "tool", **tool_diff)
                await db.commit()

    async def _run_job() -> None:
        usage_sink: dict[str, int] = {"tokens": 0}
        failure_class: str | None = None
        terminal_event: tuple[str, dict[str, Any]] = ("done", {})
        try:
            async with asyncio.timeout(180):
                reply: list[str] = []
                check_at = 0.0
                async for event, data in complete(
                    cfg.endpoint_url,
                    cfg.model,
                    key,
                    messages,
                    user.role == Role.ADMIN,
                    invoke,
                    max_total_tokens=max_total_tokens,
                    usage_sink=usage_sink,
                    on_tool_error=on_tool_error,
                    session_id=session_id,
                    extra_headers=extra_headers,
                ):
                    if monotonic() >= check_at:
                        async with state.session_factory() as db:
                            await authorize(db)
                        check_at = monotonic() + 1
                    if event == "delta":
                        reply.append(data["text"])
                    await job.publish(event, data)
                async with state.session_factory() as db:
                    await authorize(db)
                    await Conversations(db, state.cipher, user.id).append(
                        cfg.revision, body.message, "".join(reply), session_id=session_id
                    )
                    await db.commit()
        except asyncio.CancelledError:
            failure_class = "cancelled"
            terminal_event = ("error", {"message": "Assistant request cancelled"})
        except Exception as exc:
            failure_class = _assistant_failure(exc)
            _logger.warning(
                "Assistant chat stream failed (%s, exc=%s, host=%s)",
                failure_class,
                type(exc).__name__,
                provider_host,
            )
            terminal_event = ("error", {"message": "Assistant request failed"})
        finally:
            if usage_sink["tokens"] > 0 or failure_class is not None:
                with suppress(Exception):
                    async with state.session_factory() as db:
                        usage_diff: dict[str, Any] = {
                            "tokens": usage_sink["tokens"],
                            "provider_host": provider_host,
                            "model": cfg.model,
                        }
                        if failure_class is not None:
                            usage_diff["error"] = failure_class
                        audit(db, user, "usage", **usage_diff)
                        await db.commit()
            await job.finish(*terminal_event)

    job.task = asyncio.create_task(_run_job())
    return _BoundedChatStreamResponse(
        jobs.subscribe(job),
        limiter=stream_limiter,
        user_id=user.id,
        job_id=job.job_id,
    )


@router.get("/chat/active", response_model=ActiveChatView)
async def active_chat(request: Request, user: Member) -> ActiveChatView:
    job = _get_jobs(request).get_active(user.id)
    if job is None:
        return ActiveChatView(active=False)
    return ActiveChatView(active=True, job_id=job.job_id, message=job.message)


@router.get("/chat/{job_id}/stream", response_class=StreamingResponse)
async def stream_active_chat(job_id: UUID, request: Request, user: Member):
    jobs = _get_jobs(request)
    job = jobs.get_for_user(job_id, user.id)
    if job is None:
        raise HTTPException(404, "Assistant job not found")
    stream_limiter: RunLogStreamLimiter | None = getattr(request.app.state, "assistant_stream_limiter", None)
    if stream_limiter is not None and not stream_limiter.acquire(user.id):
        raise HTTPException(429, "Too many concurrent assistant chats")
    return _BoundedChatStreamResponse(
        jobs.subscribe(job),
        limiter=stream_limiter,
        user_id=user.id,
        job_id=job.job_id,
    )


@router.delete("/chat/{job_id}", status_code=204)
async def cancel_chat(job_id: UUID, request: Request, user: Member) -> None:
    if not await _get_jobs(request).cancel_job(job_id, user.id):
        raise HTTPException(404, "Assistant job not found")
