from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_auth_service,
    get_cipher,
    get_current_user,
    get_jwt_repository,
    get_optional_user,
    get_session,
    require_roles,
)
from app.api.schemas import (
    AccountDetailOut,
    AccountOut,
    ApiKeyCreatedOut,
    ApiKeyOut,
    AuditEventOut,
    CreateApiKeyRequest,
    CreateUserRequest,
    DayCountOut,
    FindingOut,
    FindingUpdateRequest,
    LoginRequest,
    OverviewStatsOut,
    PaginatedAccountsOut,
    PaginatedAuditOut,
    PaginatedFindingsOut,
    ReclassifyOut,
    RevealResponse,
    ScopeSettingsOut,
    ScopeSettingsUpdateRequest,
    SoftDeleteRequest,
    SourceCountOut,
    TokenResponse,
    UpdateUserRequest,
    UserOut,
)
from app.db.models import AuditEvent, Finding, PipelineRun, Source, User
from app.domain.enums import Role
from app.enrichers.quota import QuotaGuard
from app.repositories.protocols import FindingFilter, JwtRepository
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyApiKeyRepository,
    SqlAlchemyArtifactRepository,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemyUserRepository,
)
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService
from app.services.export_service import ExportRowLimitExceededError, ExportService
from app.services.reclassify_service import ReclassifyService
from app.services.triage_service import TriageService

router = APIRouter(prefix="/api/v1")


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/overview/stats", response_model=OverviewStatsOut)
async def get_overview_stats(
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
    session: AsyncSession = Depends(get_session),
) -> OverviewStatsOut:
    now = datetime.now(UTC)
    active_filter = Finding.deleted_at.is_(None)
    findings_total = int(
        (await session.scalar(select(func.count(Finding.id)).where(active_filter))) or 0
    )
    new_24h = int(
        (
            await session.scalar(
                select(func.count(Finding.id)).where(
                    active_filter, Finding.retrieved_at >= now - timedelta(hours=24)
                )
            )
        )
        or 0
    )
    new_7d = int(
        (
            await session.scalar(
                select(func.count(Finding.id)).where(
                    active_filter, Finding.retrieved_at >= now - timedelta(days=7)
                )
            )
        )
        or 0
    )
    running_jobs = int(
        (
            await session.scalar(
                select(func.count(PipelineRun.id)).where(PipelineRun.status == "running")
            )
        )
        or 0
    )

    enabled_sources = (
        await session.execute(select(Source).where(Source.enabled.is_(True)))
    ).scalars().all()
    quota_alerts = sum(QuotaGuard(src.quota_state or {}).is_blocked(now) for src in enabled_sources)

    by_source_rows = (
        await session.execute(
            select(Finding.source_label, func.count(Finding.id))
            .where(active_filter)
            .group_by(Finding.source_label)
            .order_by(func.count(Finding.id).desc())
        )
    ).all()
    by_day_rows = (
        await session.execute(
            select(func.date(Finding.retrieved_at), func.count(Finding.id))
            .where(active_filter)
            .group_by(func.date(Finding.retrieved_at))
            .order_by(func.date(Finding.retrieved_at).asc())
        )
    ).all()

    return OverviewStatsOut(
        findings_total=findings_total,
        new_findings_24h=new_24h,
        new_findings_7d=new_7d,
        quota_alerts=quota_alerts,
        running_jobs=running_jobs,
        findings_by_source=[
            SourceCountOut(source_label=str(label), count=int(cnt))
            for label, cnt in by_source_rows
        ],
        findings_by_day=[
            DayCountOut(date=str(day_val)[:10], count=int(cnt))
            for day_val, cnt in by_day_rows
            if day_val is not None
        ],
    )


@router.post("/auth/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    client_ip = request.client.host if request.client is not None else "unknown"
    try:
        retry_after = await request.app.state.login_rate_limiter.retry_after(client_ip, body.username)
    except (RedisError, TimeoutError):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Sign-in temporarily unavailable") from None
    if retry_after:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many sign-in attempts. Try again shortly.",
            headers={"Retry-After": str(retry_after)},
        )
    token = await auth_svc.authenticate(body.username, body.password)
    if token is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    user = await SqlAlchemyUserRepository(session).get_by_username(body.username)
    if user is not None:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=user.username,
                action="auth.login",
                target_type="user",
                target_id=user.id,
                diff={},
            )
        )
        await session.commit()
    return TokenResponse(access_token=token)


@router.get("/auth/me", response_model=UserOut)
async def me(user: User = Depends(get_current_user)) -> User:
    return user


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
    jwt_repository: JwtRepository = Depends(get_jwt_repository),
) -> Response:
    claims = getattr(request.state, "jwt_claims", None)
    if claims is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="A browser session is required")
    if await jwt_repository.revoke(claims.token_digest, datetime.fromtimestamp(claims.exp, tz=UTC)):
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(actor=user.username, action="auth.logout", target_type="user", target_id=user.id, diff={})
        )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/auth/api-keys", response_model=list[ApiKeyOut])
async def list_api_keys(
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> list:
    return await SqlAlchemyApiKeyRepository(session).list_for_user(user.id)


@router.post("/auth/api-keys", response_model=ApiKeyCreatedOut, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    body: CreateApiKeyRequest,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> ApiKeyCreatedOut:
    raw, row = await auth_svc.create_api_key(user.id, body.name, body.scopes, expires_at=body.expires_at)
    out = ApiKeyCreatedOut(id=row.id, name=row.name, scopes=row.scopes, api_key=raw, expires_at=row.expires_at)
    serialized = out.model_dump(mode="json")
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="api_key.create",
            target_type="api_key",
            target_id=row.id,
            diff={
                "name": row.name,
                "scopes": list(row.scopes),
                "expires_at": serialized["expires_at"],
            },
        )
    )
    await session.commit()
    return out


@router.delete("/auth/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    repo = SqlAlchemyApiKeyRepository(session)
    row = await repo.get_by_id(key_id)
    if row is None or row.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    await repo.delete(row)
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=user.username,
            action="api_key.revoke",
            target_type="api_key",
            target_id=key_id,
            diff={"name": row.name},
        )
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/users", response_model=list[UserOut])
async def list_users(
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> list[UserOut]:
    rows = await SqlAlchemyUserRepository(session).list_users()
    return [UserOut.model_validate(row) for row in rows]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user_route(
    body: CreateUserRequest,
    admin: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserOut:
    username = body.username.strip()
    if not username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Username is required"
        )
    if body.role == Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin accounts must be created via the host CLI (dwmon create-admin)",
        )
    try:
        created = await auth_svc.create_user(username, body.password, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=admin.username,
            action="user.create",
            target_type="user",
            target_id=created.id,
            diff={"username": created.username, "role": created.role},
        )
    )
    await session.commit()
    return UserOut.model_validate(created)


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user_route(
    user_id: UUID,
    body: UpdateUserRequest,
    admin: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
    auth_svc: AuthService = Depends(get_auth_service),
) -> UserOut:
    repo = SqlAlchemyUserRepository(session)
    await repo.lock_updates()
    # Authentication already loaded the caller before the lock was acquired.
    actor = await repo.get_by_id(admin.id, refresh=True)
    if actor is None or not actor.active or actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    target = actor if user_id == actor.id else await repo.get_by_id(user_id, refresh=True)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if target.id == actor.id:
        if body.active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot deactivate your own account"
            )
        if body.role is not None and body.role != Role.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote your own account"
            )
    if body.role == Role.ADMIN and target.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Promoting a user to admin requires the host CLI (dwmon create-admin)",
        )
    if target.role == Role.ADMIN.value and target.id != actor.id and body.password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Resetting another admin's password requires the host CLI (dwmon reset-password)",
        )
    if target.role == Role.ADMIN.value and target.active and (
        body.active is False or (body.role is not None and body.role != Role.ADMIN)
    ):
        active_admins = [u for u in await repo.list_users() if u.role == Role.ADMIN.value and u.active]
        if len(active_admins) <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot deactivate or demote the last active admin"
            )
    diff: dict[str, str | bool] = {}
    if body.role is not None and body.role.value != target.role:
        diff["role"] = body.role.value
    if body.active is not None and body.active != target.active:
        diff["active"] = body.active
    if body.password:
        diff["password_reset"] = True
    updated = await auth_svc.update_user(
        target, role=body.role, active=body.active, password=body.password
    )
    await SqlAlchemyAuditRepository(session).add(
        AuditEvent(
            actor=actor.username,
            action="user.update",
            target_type="user",
            target_id=updated.id,
            diff=diff,
        )
    )
    await session.commit()
    return UserOut.model_validate(updated)


@router.get("/findings", response_model=PaginatedFindingsOut)
async def list_findings(
    domain: str | None = None,
    username: str | None = None,
    identity_class: str | None = None,
    password_status: str | None = None,
    verification_status: str | None = None,
    severity: str | None = None,
    source_label: str | None = None,
    run_id: UUID | None = None,
    include_deleted: bool = False,
    sort_by: Literal[
        "retrieved_at", "severity", "username", "domain", "verification_status", "source_label"
    ] = "retrieved_at",
    sort_dir: Literal["asc", "desc"] = "desc",
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(
        require_roles(
            Role.ADMIN,
            Role.ANALYST,
            Role.READ_ONLY,
            scope=("findings:read", "findings:reveal", "findings:write", "admin"),
        )
    ),
    session: AsyncSession = Depends(get_session),
) -> PaginatedFindingsOut:
    if include_deleted and user.role == Role.READ_ONLY.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only users cannot view soft-deleted findings",
        )
    flt = FindingFilter(
        domain=domain,
        username=username,
        identity_class=identity_class,
        password_status=password_status,
        verification_status=verification_status,
        severity=severity,
        source_label=source_label,
        run_id=run_id,
        include_deleted=include_deleted,
        sort_by=sort_by,
        sort_dir=sort_dir,
        limit=limit,
        offset=offset,
    )
    items, total = await SqlAlchemyFindingRepository(session).list_findings(flt)
    return PaginatedFindingsOut(
        items=[FindingOut.model_validate(x) for x in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingOut)
async def get_finding(
    finding_id: UUID,
    user: User = Depends(
        require_roles(
            Role.ADMIN,
            Role.ANALYST,
            Role.READ_ONLY,
            scope=("findings:read", "findings:reveal", "findings:write", "admin"),
        )
    ),
    session: AsyncSession = Depends(get_session),
) -> FindingOut:
    row = await SqlAlchemyFindingRepository(session).get_by_id(finding_id)
    if row is None or (row.deleted_at is not None and user.role == Role.READ_ONLY.value):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return FindingOut.model_validate(row)


@router.post("/findings/{finding_id}/reveal", response_model=RevealResponse)
async def reveal_finding_password(
    finding_id: UUID,
    request: Request,
    user: User | None = Depends(get_optional_user),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> RevealResponse:
    if user is None:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor="anonymous",
                action="password.reveal_denied",
                target_type="finding",
                target_id=finding_id,
                diff={"status_code": status.HTTP_401_UNAUTHORIZED},
            )
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing or invalid credentials")
    api_key_scopes = getattr(request.state, "api_key_scopes", None)
    if Role(user.role) not in (Role.ADMIN, Role.ANALYST) or (
        api_key_scopes is not None and "findings:reveal" not in api_key_scopes
    ):
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=user.username,
                action="password.reveal_denied",
                target_type="finding",
                target_id=finding_id,
                diff={"status_code": status.HTTP_403_FORBIDDEN},
            )
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    svc = TriageService(
        session=session,
        findings=SqlAlchemyFindingRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        cipher=cipher,
    )
    try:
        plaintext = await svc.reveal_password(finding_id, actor=user.username)
        await session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        await SqlAlchemyAuditRepository(session).add(
            AuditEvent(
                actor=user.username,
                action="password.reveal_denied",
                target_type="finding",
                target_id=finding_id,
                diff={"status_code": status.HTTP_409_CONFLICT, "reason": "soft_deleted"},
            )
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return RevealResponse(id=finding_id, password=plaintext)


@router.patch("/findings/{finding_id}", response_model=FindingOut)
async def update_finding(
    finding_id: UUID,
    body: FindingUpdateRequest,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> FindingOut:
    svc = TriageService(
        session=session,
        findings=SqlAlchemyFindingRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        cipher=cipher,
    )
    try:
        updated = await svc.update_finding(
            finding_id,
            actor=user.username,
            verification_status=body.verification_status,
            severity=body.severity,
            admin_notes=body.admin_notes,
        )
        await session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FindingOut.model_validate(updated)


@router.delete("/findings/{finding_id}", response_model=FindingOut)
async def delete_finding(
    finding_id: UUID,
    body: SoftDeleteRequest,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> FindingOut:
    svc = TriageService(
        session=session,
        findings=SqlAlchemyFindingRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        cipher=cipher,
    )
    try:
        deleted = await svc.soft_delete_finding(finding_id, actor=user.username, reason=body.reason)
        await session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return FindingOut.model_validate(deleted)


@router.post("/findings/{finding_id}/restore", response_model=FindingOut)
async def restore_finding(
    finding_id: UUID,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> FindingOut:
    svc = TriageService(
        session=session,
        findings=SqlAlchemyFindingRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        cipher=cipher,
    )
    try:
        restored = await svc.restore_finding(finding_id, actor=user.username)
        await session.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FindingOut.model_validate(restored)


@router.get("/accounts", response_model=PaginatedAccountsOut)
async def list_accounts(
    search: str | None = None,
    sort_by: Literal[
        "finding_count", "username", "email_domain", "highest_severity", "last_seen_at"
    ] = "finding_count",
    sort_dir: Literal["asc", "desc"] = "desc",
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(
        require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("accounts:read", "findings:read", "admin"))
    ),
    session: AsyncSession = Depends(get_session),
) -> PaginatedAccountsOut:
    items, total = await SqlAlchemyAccountRepository(session).list_accounts(
        search, limit, offset, sort_by=sort_by, sort_dir=sort_dir
    )
    return PaginatedAccountsOut(
        items=[AccountOut.model_validate(x) for x in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/accounts/{account_id}", response_model=AccountDetailOut)
async def get_account(
    account_id: UUID,
    _user: User = Depends(
        require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("accounts:read", "findings:read", "admin"))
    ),
    session: AsyncSession = Depends(get_session),
) -> AccountDetailOut:
    acc = await SqlAlchemyAccountRepository(session).get_by_id(account_id)
    if acc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    findings = await SqlAlchemyFindingRepository(session).list_by_account(account_id)
    return AccountDetailOut(
        account=AccountOut.model_validate(acc),
        findings=[FindingOut.model_validate(x) for x in findings],
    )


@router.get("/settings", response_model=ScopeSettingsOut)
async def get_settings_route(
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> ScopeSettingsOut:
    rule = await SqlAlchemyScopeRepository(session).get_or_create_default()
    await session.commit()
    return ScopeSettingsOut.model_validate(rule)


@router.patch("/settings", response_model=ScopeSettingsOut)
async def patch_settings_route(
    body: ScopeSettingsUpdateRequest,
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> ScopeSettingsOut:
    svc = ReclassifyService(
        session=session,
        scope_repo=SqlAlchemyScopeRepository(session),
        findings=SqlAlchemyFindingRepository(session),
        accounts=SqlAlchemyAccountRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        artifacts=SqlAlchemyArtifactRepository(session),
    )
    rule = await svc.update_settings(
        actor=user.username,
        company_domains=body.company_domains,
        exclusion_patterns=body.exclusion_patterns,
        artifact_retention_max_mb=body.artifact_retention_max_mb,
        artifact_retention_ttl_days=body.artifact_retention_ttl_days,
        output_settings=body.output_settings,
    )
    await session.commit()
    return ScopeSettingsOut.model_validate(rule)


@router.post("/settings/reclassify", response_model=ReclassifyOut)
async def reclassify_route(
    user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> ReclassifyOut:
    svc = ReclassifyService(
        session=session,
        scope_repo=SqlAlchemyScopeRepository(session),
        findings=SqlAlchemyFindingRepository(session),
        accounts=SqlAlchemyAccountRepository(session),
        audit=SqlAlchemyAuditRepository(session),
        artifacts=SqlAlchemyArtifactRepository(session),
    )
    changed = await svc.reclassify_all(actor=user.username)
    await session.commit()
    return ReclassifyOut(updated_findings=changed)


@router.get("/audit", response_model=PaginatedAuditOut)
async def list_audit_events(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
    session: AsyncSession = Depends(get_session),
) -> PaginatedAuditOut:
    items, total = await SqlAlchemyAuditRepository(session).list_events(limit, offset)
    return PaginatedAuditOut(
        items=[AuditEventOut.model_validate(x) for x in items],
        total=total,
        limit=limit,
        offset=offset,
    )


def _enforce_export_rate_limit(request: Request, user: User) -> None:
    limiter = getattr(request.app.state, "export_rate_limiter", None)
    if limiter is None:
        return
    allowed, retry_after = limiter.check(str(user.id))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Export rate limit exceeded; retry later",
            headers={"Retry-After": str(retry_after)},
        )


def _build_export_service(request: Request, session: AsyncSession, cipher: FernetPasswordCipher) -> ExportService:
    max_rows = getattr(getattr(request.app.state, "settings", None), "export_max_rows", 50_000)
    return ExportService(
        findings=SqlAlchemyFindingRepository(session),
        scope_repo=SqlAlchemyScopeRepository(session),
        cipher=cipher,
        audit=SqlAlchemyAuditRepository(session),
        max_rows=max_rows,
    )


def _require_plaintext_export_scope(request: Request) -> None:
    api_key_scopes = getattr(request.state, "api_key_scopes", None)
    if api_key_scopes is not None and "admin" not in api_key_scopes:
        if not {"exports:read", "findings:reveal"}.issubset(api_key_scopes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Plaintext exports require both exports:read and findings:reveal scopes",
            )


@router.get("/exports/csv")
async def export_csv(
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("exports:read", "admin"))),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _require_plaintext_export_scope(request)
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_csv(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials.csv"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/exports/xlsx")
async def export_xlsx_full(
    request: Request,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("exports:read", "admin"))),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _require_plaintext_export_scope(request)
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_xlsx_full(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials.xlsx"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/exports/xlsx-redacted")
async def export_xlsx_redacted(
    request: Request,
    user: User = Depends(
        require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("exports:read", "findings:read", "admin"))
    ),
    session: AsyncSession = Depends(get_session),
    cipher: FernetPasswordCipher = Depends(get_cipher),
) -> Response:
    _enforce_export_rate_limit(request, user)
    svc = _build_export_service(request, session, cipher)
    try:
        data = await svc.export_xlsx_redacted(actor=user.username)
    except ExportRowLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    await session.commit()
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": 'attachment; filename="leaked-credentials-redacted.xlsx"',
            "Cache-Control": "no-store",
        },
    )
