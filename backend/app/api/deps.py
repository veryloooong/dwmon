from collections.abc import AsyncGenerator, Callable
from time import time
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import User
from app.domain.enums import Role
from app.enrichers.hibp import EnricherPlugin, HibpRangeEnricher
from app.repositories.jwt import SqlAlchemyJwtRepository
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher, TokenClaims
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService

_bearer = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_cipher(request: Request) -> FernetPasswordCipher:
    return request.app.state.cipher


def get_hibp_enricher(request: Request) -> EnricherPlugin:
    enricher = getattr(request.app.state, "hibp_enricher", None)
    return enricher if enricher is not None else HibpRangeEnricher()


def get_jwt_provider(request: Request) -> JwtTokenProvider:
    return request.app.state.jwt_provider


async def get_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    factory = request.app.state.session_factory
    async with factory() as session:
        yield session


def get_jwt_repository(session: AsyncSession = Depends(get_session)) -> SqlAlchemyJwtRepository:
    return SqlAlchemyJwtRepository(session)


async def get_active_jwt_user(session: AsyncSession, user_id: UUID, claims: TokenClaims) -> User | None:
    if claims.exp <= time():
        return None
    return await get_jwt_repository(session).get_active_user(user_id, claims.jwt_version, claims.token_digest)


def get_auth_service(
    session: AsyncSession = Depends(get_session),
    jwt_provider: JwtTokenProvider = Depends(get_jwt_provider),
) -> AuthService:
    return AuthService(
        users=SqlAlchemyUserRepository(session),
        api_keys=SqlAlchemyApiKeyRepository(session),
        hasher=PasswordHasher(),
        jwt_provider=jwt_provider,
    )


async def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: AsyncSession = Depends(get_session),
    jwt_provider: JwtTokenProvider = Depends(get_jwt_provider),
    auth_svc: AuthService = Depends(get_auth_service),
) -> User:
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing credentials")

    token = creds.credentials
    if token.startswith("dwmon_"):
        resolved = await auth_svc.authenticate_api_key(token)
        if resolved is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        user, key = resolved
        request.state.api_key_id = key.id
        request.state.api_key_scopes = set(key.scopes or ())
        return user

    request.state.api_key_scopes = None
    try:
        claims = jwt_provider.decode_token(token)
        user_id = UUID(claims.sub)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    user = await get_active_jwt_user(session, user_id, claims)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked session")
    request.state.jwt_claims = claims
    return user


async def get_optional_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: AsyncSession = Depends(get_session),
    jwt_provider: JwtTokenProvider = Depends(get_jwt_provider),
    auth_svc: AuthService = Depends(get_auth_service),
) -> User | None:
    try:
        return await get_current_user(request, creds, session, jwt_provider, auth_svc)
    except HTTPException:
        return None


def require_roles(*allowed: Role, scope: str | tuple[str, ...] | None = None) -> Callable:
    allowed_scopes = (scope,) if isinstance(scope, str) else tuple(scope or ())

    async def _guard(request: Request, user: User = Depends(get_current_user)) -> User:
        if Role(user.role) not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        api_key_scopes = getattr(request.state, "api_key_scopes", None)
        if api_key_scopes is not None:
            if not allowed_scopes or not any(s in api_key_scopes for s in allowed_scopes):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient API key scope")
        return user

    return _guard
