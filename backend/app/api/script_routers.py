from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.bounded_upload import BoundedUploadRoute
from app.api.deps import get_optional_user, get_session, require_roles
from app.db.models import AuditEvent, CollectorScript, PipelineRun, Source, User
from app.domain.enums import Role, RunStatus, SourceKind
from app.script_runtime.protocol import SCRIPT_LIMIT, FetchPolicy, script_digest
from app.services.collector_scripts import ScriptBinding, approved_script

script_router = APIRouter(prefix="/api/v1/collector-scripts")
_admin = require_roles(Role.ADMIN, scope="admin")


class ScriptUploadRoute(BoundedUploadRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request: Request):
            try:
                return await handler(request)
            except RequestValidationError:
                raise HTTPException(422, "Invalid script name, Python file, or fetch policy") from None

        return handle


async def session_admin(request: Request, user: User = Depends(_admin)) -> User:
    if request.state.api_key_scopes is not None:
        raise HTTPException(403, "Script review requires an administrator session")
    return user


class Draft(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=1, max_length=SCRIPT_LIMIT)
    policy: FetchPolicy

    @field_validator("code")
    @classmethod
    def validate_code(cls, code: str) -> str:
        if len(code.encode("utf-8")) > SCRIPT_LIMIT or "\0" in code:
            raise ValueError("Script exceeds the UTF-8 size limit or contains NUL bytes")
        return code


class Review(BaseModel):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class Version(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    sha256: str
    status: str
    policy: FetchPolicy
    uploader_id: UUID
    reviewer_id: UUID | None
    created_at: datetime


class VersionDetail(Version):
    code: str


def _audit(session: AsyncSession, actor: User, action: str, version_id: UUID, **diff: str) -> None:
    session.add(AuditEvent(actor=actor.username, action=action, target_type="collector_script", target_id=version_id, diff=diff))


@script_router.get("", response_model=list[Version])
async def list_versions(_user: User = Depends(session_admin), session: AsyncSession = Depends(get_session)):
    return (await session.scalars(select(CollectorScript).order_by(CollectorScript.created_at.desc()))).all()


async def create_draft(body: Draft, user: User = Depends(session_admin), session: AsyncSession = Depends(get_session)):
    version = CollectorScript(
        name=body.name, code=body.code, sha256=script_digest(body.code),
        policy=body.policy.model_dump(), uploader_id=user.id,
    )
    session.add(version)
    await session.flush()
    _audit(session, user, "collector_script.upload", version.id, sha256=version.sha256)
    await session.commit()
    return version


@script_router.get("/{version_id}", response_model=VersionDetail)
async def get_version(version_id: UUID, _user: User = Depends(session_admin), session: AsyncSession = Depends(get_session)):
    version = await session.get(CollectorScript, version_id)
    if version is None:
        raise HTTPException(404, "Script version not found")
    return version


async def _deny_approve(
    session: AsyncSession, actor: str, version_id: UUID, status_code: int, detail: str
) -> None:
    session.add(
        AuditEvent(
            actor=actor,
            action="collector_script.approve_denied",
            target_type="collector_script",
            target_id=version_id,
            diff={"status_code": status_code},
        )
    )
    await session.commit()
    raise HTTPException(status_code, detail)


@script_router.post("/{version_id}/approve", response_model=Version)
async def approve(
    version_id: UUID,
    body: Review,
    request: Request,
    user: User | None = Depends(get_optional_user),
    session: AsyncSession = Depends(get_session),
):
    if user is None:
        await _deny_approve(session, "anonymous", version_id, 401, "Missing or invalid credentials")
    if Role(user.role) != Role.ADMIN or getattr(request.state, "api_key_scopes", None) is not None:
        await _deny_approve(session, user.username, version_id, 403, "Script review requires an administrator session")
    version = await get_version(version_id, user, session)
    if version.uploader_id == user.id or script_digest(version.code) != body.sha256:
        await _deny_approve(
            session, user.username, version_id, 409, "Approval requires a different administrator and the reviewed digest"
        )
    result = await session.execute(
        update(CollectorScript).where(
            CollectorScript.id == version_id, CollectorScript.status == "draft", CollectorScript.sha256 == body.sha256,
        ).values(status="approved", reviewer_id=user.id).returning(CollectorScript.id)
    )
    if result.scalar_one_or_none() is None:
        await _deny_approve(session, user.username, version_id, 409, "Script is no longer a reviewable draft")
    _audit(session, user, "collector_script.approve", version_id, sha256=body.sha256)
    await session.commit()
    await session.refresh(version)
    return version


@script_router.post("/{version_id}/revoke", response_model=Version)
async def revoke(version_id: UUID, user: User = Depends(session_admin), session: AsyncSession = Depends(get_session)):
    version = await get_version(version_id, user, session)
    result = await session.execute(
        update(CollectorScript).where(CollectorScript.id == version_id, CollectorScript.status != "revoked")
        .values(status="revoked").returning(CollectorScript.id)
    )
    if result.scalar_one_or_none() is not None:
        _audit(session, user, "collector_script.revoke", version_id, sha256=version.sha256)
    await session.commit()
    await session.refresh(version)
    return version


@script_router.post("/sources/{source_id}/switch")
async def switch_secretline(
    source_id: UUID, body: ScriptBinding, user: User = Depends(session_admin), session: AsyncSession = Depends(get_session),
) -> dict[str, str]:
    source = await session.get(Source, source_id, with_for_update=True)
    if source is None or source.kind != "secretline" or source.enabled:
        raise HTTPException(409, "Switch requires a paused Secretline source")
    await _require_idle_source(session, source_id)
    try:
        version = await approved_script(session, body)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    source.script_rollback = {"config": source.config, "checkpoint": source.checkpoint}
    source.kind = SourceKind.SCRIPTED.value
    source.config = {"version_id": str(version.id)}
    session.add(
        AuditEvent(
            actor=user.username,
            action="collector_script.bind",
            target_type="source",
            target_id=source_id,
            diff={"version_id": str(version.id), "sha256": version.sha256},
        )
    )
    await session.commit()
    return {"kind": source.kind}


@script_router.post("/sources/{source_id}/rollback")
async def rollback_secretline(
    source_id: UUID, user: User = Depends(session_admin), session: AsyncSession = Depends(get_session),
) -> dict[str, str]:
    source = await session.get(Source, source_id, with_for_update=True)
    if source is None or source.kind != SourceKind.SCRIPTED.value or source.enabled or not source.script_rollback:
        raise HTTPException(409, "Rollback requires a paused migrated source")
    await _require_idle_source(session, source_id)
    session.add(
        AuditEvent(
            actor=user.username,
            action="collector_script.rollback",
            target_type="source",
            target_id=source_id,
            diff={"version_id": str(source.config["version_id"])},
        )
    )
    source.kind = "secretline"
    source.config = source.script_rollback["config"]
    source.checkpoint = source.script_rollback["checkpoint"]
    source.script_rollback = None
    await session.commit()
    return {"kind": source.kind}


async def _require_idle_source(session: AsyncSession, source_id: UUID) -> None:
    active = await session.scalar(select(PipelineRun.id).where(
        PipelineRun.source_id == source_id, PipelineRun.status == RunStatus.RUNNING.value,
    ).limit(1))
    if active is not None:
        raise HTTPException(409, "Wait for the active run to finish before changing collector type")


script_router.add_api_route(
    "", create_draft, methods=["POST"], response_model=Version, status_code=201, route_class_override=ScriptUploadRoute,
)
