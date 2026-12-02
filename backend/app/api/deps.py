from collections.abc import AsyncGenerator, Callable
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService

_bearer = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_cipher(request: Request) -> FernetPasswordCipher:
    return request.app.state.cipher


def get_jwt_provider(request: Request) -> JwtTokenProvider:
    return request.app.state.jwt_provider


async def get_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    factory = request.app.state.session_factory
    async with factory() as session:
        yield session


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
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: AsyncSession = Depends(get_session),
    jwt_provider: JwtTokenProvider = Depends(get_jwt_provider),
    auth_svc: AuthService = Depends(get_auth_service),
) -> User:
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing credentials")

    token = creds.credentials
    if token.startswith("dwmon_"):
        user = await auth_svc.verify_api_key(token)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        return user

    try:
        claims = jwt_provider.decode_token(token)
        user_id = UUID(claims.sub)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    user = await SqlAlchemyUserRepository(session).get_by_id(user_id)
    if user is None or not user.active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive or missing user")
    return user


def require_roles(*allowed: Role) -> Callable:
    async def _guard(user: User = Depends(get_current_user)) -> User:
        if Role(user.role) not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user

    return _guard
