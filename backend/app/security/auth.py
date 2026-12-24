import hashlib
import hmac
import re
import secrets
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from math import log2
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


MIN_JWT_SECRET_BYTES = 32
_JWT_SECRET_FORMAT = re.compile(rf"(?:[0-9A-Fa-f]{{2}}){{{MIN_JWT_SECRET_BYTES},}}")


def validate_jwt_secret(secret: str) -> str:
    cleaned = secret.strip()
    guidance = f"JWT secret must be generated from at least {MIN_JWT_SECRET_BYTES} random bytes encoded as hex"
    if not _JWT_SECRET_FORMAT.fullmatch(cleaned):
        raise ValueError(guidance)

    key = bytes.fromhex(cleaned)
    empirical_bits = sum(count * log2(len(key) / count) for count in Counter(key).values())
    repeated = key in (key + key)[1:-1]
    sequential = len({(right - left) % 256 for left, right in pairwise(key)}) == 1
    if empirical_bits < 128 or repeated or sequential:
        raise ValueError(guidance)
    return cleaned


class JwtTokenProvider:
    """HS256 JWT issuer and validator."""

    ISSUER = "dwmon"
    AUDIENCE = "dwmon-api"

    def __init__(
        self,
        secret: str,
        expire_minutes: int = 480,
        algorithm: str = "HS256",
        *,
        issuer: str = ISSUER,
        audience: str = AUDIENCE,
    ) -> None:
        self._secret = validate_jwt_secret(secret)
        self._expire_minutes = expire_minutes
        self._algorithm = algorithm
        self._issuer = issuer
        self._audience = audience

    def create_access_token(
        self, user_id: str, username: str, role: Role, *, jwt_version: UUID | None = None,
    ) -> str:
        now = datetime.now(UTC)
        issued_at = int(now.timestamp())
        payload = {
            "sub": user_id,
            "username": username,
            "role": role.value,
            "jti": str(uuid4()),
            "ver": str(jwt_version) if jwt_version is not None else None,
            "iss": self._issuer,
            "aud": self._audience,
            "iat": issued_at,
            "nbf": issued_at,
            "exp": int((now + timedelta(minutes=self._expire_minutes)).timestamp()),
        }
        return jwt.encode(payload, self._secret, algorithm=self._algorithm)

    def decode_token(self, token: str) -> TokenClaims:
        data = jwt.decode(
            token,
            self._secret,
            algorithms=[self._algorithm],
            issuer=self._issuer,
            audience=self._audience,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
        )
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
