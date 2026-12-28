from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.db.models import ApiKey, User
from app.domain.enums import Role
from app.repositories.sqlalchemy import SqlAlchemyApiKeyRepository, SqlAlchemyUserRepository
from app.security.auth import ApiKeyService, JwtTokenProvider, PasswordHasher

ALLOWED_API_KEY_SCOPES = frozenset(
    {
        "findings:read",
        "accounts:read",
        "findings:reveal",
        "findings:write",
        "exports:read",
        "notifications:write",
        "admin",
    }
)

# Precomputed Argon2id digest evaluated for unknown/inactive accounts to suppress login timing side channels.
_DUMMY_PASSWORD_HASH = PasswordHasher().hash("dwmon-dummy-timing-guard")
_MIN_PASSWORD_LENGTH = 8


def _validate_password(password: str) -> None:
    if len(password) < _MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {_MIN_PASSWORD_LENGTH} characters")


async def resolve_active_api_key(key: ApiKey | None, users: SqlAlchemyUserRepository) -> tuple[User, ApiKey] | None:
    if key is None:
        return None
    if key.expires_at is not None:
        expires_at = key.expires_at if key.expires_at.tzinfo is not None else key.expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            return None
    user = await users.get_by_id(key.user_id)
    if user is None or not user.active:
        return None
    return user, key


class AuthService:
    """Manage local users, JWT login, and scoped API keys."""

    def __init__(
        self,
        users: SqlAlchemyUserRepository,
        api_keys: SqlAlchemyApiKeyRepository,
        hasher: PasswordHasher,
        jwt_provider: JwtTokenProvider,
    ) -> None:
        self._users = users
        self._api_keys = api_keys
        self._hasher = hasher
        self._jwt = jwt_provider

    async def create_user(self, username: str, password: str, role: Role = Role.ANALYST) -> User:
        _validate_password(password)
        existing = await self._users.get_by_username(username)
        if existing is not None:
            raise ValueError(f"User {username!r} already exists")
        user = User(
            username=username,
            password_hash=self._hasher.hash(password),
            role=role.value,
            active=True,
        )
        return await self._users.create(user)

    async def update_user(
        self,
        user: User,
        *,
        role: Role | None = None,
        active: bool | None = None,
        password: str | None = None,
    ) -> User:
        role_changed = role is not None and role.value != user.role
        active_changed = active is not None and active != user.active
        if role is not None:
            user.role = role.value
        if active is not None:
            user.active = active
        if password is not None:
            _validate_password(password)
            user.password_hash = self._hasher.hash(password)
        if password is not None or role_changed or active_changed:
            user.jwt_version = uuid4()
        return await self._users.save(user)

    async def authenticate(self, username: str, password: str) -> str | None:
        user = await self._users.get_by_username(username)
        if user is None or not user.active:
            self._hasher.verify(password, _DUMMY_PASSWORD_HASH)
            return None
        if not self._hasher.verify(password, user.password_hash):
            return None
        return self._jwt.create_access_token(str(user.id), user.username, Role(user.role), jwt_version=user.jwt_version)

    async def create_api_key(
        self,
        user_id: UUID,
        name: str,
        scopes: list[str] | None = None,
        expires_at: datetime | None = None,
    ) -> tuple[str, ApiKey]:
        resolved_scopes = ["findings:read"] if scopes is None else list(dict.fromkeys(scopes))
        if not resolved_scopes or any(s not in ALLOWED_API_KEY_SCOPES for s in resolved_scopes):
            raise ValueError(f"API key scopes must be a non-empty subset of {sorted(ALLOWED_API_KEY_SCOPES)}")
        raw_key, key_hash = ApiKeyService.generate_key()
        row = ApiKey(
            user_id=user_id,
            name=name,
            key_hash=key_hash,
            scopes=resolved_scopes,
            expires_at=expires_at,
        )
        created = await self._api_keys.create(row)
        return raw_key, created

    async def authenticate_api_key(self, raw_key: str) -> tuple[User, ApiKey] | None:
        key_hash = ApiKeyService.hash_key(raw_key)
        key = await self._api_keys.get_by_hash(key_hash)
        return await resolve_active_api_key(key, self._users)

    async def verify_api_key(self, raw_key: str) -> User | None:
        resolved = await self.authenticate_api_key(raw_key)
        return resolved[0] if resolved is not None else None
