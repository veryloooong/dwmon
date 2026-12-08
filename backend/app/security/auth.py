import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher as Argon2Hasher
from argon2.exceptions import VerifyMismatchError

from app.domain.enums import Role


@dataclass(slots=True, frozen=True)
class TokenClaims:
    sub: str
    username: str
    role: Role
    exp: int
    jwt_version: UUID | None
    token_digest: str


class PasswordHasher:
    """Argon2id password hashing for local dwmon user accounts."""

    def __init__(self) -> None:
        self._hasher = Argon2Hasher()

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password: str, password_hash: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except VerifyMismatchError:
            return False


MIN_JWT_SECRET_LENGTH = 32
DISALLOWED_JWT_SECRETS = frozenset(
    {
        "dev-insecure-jwt-secret-change-in-prod-32b",
        "change_me_random_hex_secret_at_least_32_bytes",
    }
)


class JwtTokenProvider:
    """HS256 JWT issuer and validator."""

    def __init__(self, secret: str, expire_minutes: int = 480, algorithm: str = "HS256") -> None:
        cleaned = secret.strip()
        if len(cleaned) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(f"JWT secret must be at least {MIN_JWT_SECRET_LENGTH} characters")
        if cleaned in DISALLOWED_JWT_SECRETS:
            raise ValueError("JWT secret must not use a known default or placeholder value")
        self._secret = cleaned
        self._expire_minutes = expire_minutes
        self._algorithm = algorithm

    def create_access_token(
        self, user_id: str, username: str, role: Role, *, jwt_version: UUID | None = None,
    ) -> str:
        now = datetime.now(UTC)
        payload = {
            "sub": user_id,
            "username": username,
            "role": role.value,
            "jti": str(uuid4()),
            "ver": str(jwt_version) if jwt_version is not None else None,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=self._expire_minutes)).timestamp()),
        }
        return jwt.encode(payload, self._secret, algorithm=self._algorithm)

    def decode_token(self, token: str) -> TokenClaims:
        data = jwt.decode(token, self._secret, algorithms=[self._algorithm])
        version = data.get("ver")
        # Derive the revocation key from the signed input, including for older tokens without a jti.
        signed_input = token.rsplit(".", 1)[0]
        return TokenClaims(
            sub=str(data["sub"]),
            username=str(data["username"]),
            role=Role(data["role"]),
            exp=int(data["exp"]),
            jwt_version=UUID(version) if version is not None else None,
            token_digest=hashlib.sha256(signed_input.encode("ascii")).hexdigest(),
        )


class ApiKeyService:
    """Generate and verify `dwmon_` bearer API keys via SHA-256 digests."""

    @staticmethod
    def generate_key() -> tuple[str, str]:
        raw = f"dwmon_{secrets.token_urlsafe(32)}"
        return raw, ApiKeyService.hash_key(raw)

    @staticmethod
    def hash_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    @staticmethod
    def verify_key(raw_key: str, expected_hash: str) -> bool:
        return hmac.compare_digest(ApiKeyService.hash_key(raw_key), expected_hash)
