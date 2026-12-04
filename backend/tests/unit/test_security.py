import pytest
from cryptography.fernet import Fernet

from app.config import Settings
from app.domain.enums import Role
from app.security.auth import ApiKeyService, JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher


def test_fernet_cipher_roundtrip_and_empty() -> None:
    key = Fernet.generate_key().decode()
    cipher = FernetPasswordCipher(key)

    # The storage convention for an empty password is a null ciphertext.
    assert cipher.encrypt("") is None
    assert cipher.decrypt(None) == ""

    token = cipher.encrypt("S3cr3t!Pass#2026")
    assert token is not None
    assert b"S3cr3t" not in token
    assert cipher.decrypt(token) == "S3cr3t!Pass#2026"


def test_fernet_cipher_rejects_invalid_key() -> None:
    with pytest.raises(ValueError):
        FernetPasswordCipher("not-a-valid-fernet-key")


def test_argon2_password_hasher() -> None:
    hasher = PasswordHasher()
    hashed = hasher.hash("StrongAdminPass123!")
    assert hashed != "StrongAdminPass123!"
    assert hasher.verify("StrongAdminPass123!", hashed) is True
    assert hasher.verify("WrongPass", hashed) is False


def test_jwt_token_provider() -> None:
    provider = JwtTokenProvider(secret="test-secret-key-at-least-32-bytes-long", expire_minutes=30)
    token = provider.create_access_token(user_id="user-123", username="alice", role=Role.ANALYST)
    claims = provider.decode_token(token)
    assert claims.sub == "user-123"
    assert claims.username == "alice"
    assert claims.role == Role.ANALYST


@pytest.mark.parametrize(
    "bad_secret",
    [
        "",
        "short-secret-16b",
        "a" * 31,
        "dev-insecure-jwt-secret-change-in-prod-32b",
        "change_me_random_hex_secret_at_least_32_bytes",
    ],
)
def test_jwt_token_provider_rejects_short_and_default_secrets(bad_secret: str) -> None:
    with pytest.raises(ValueError):
        JwtTokenProvider(secret=bad_secret)


def test_settings_resolved_jwt_secret_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DWMON_JWT_SECRET", raising=False)
    with pytest.raises(ValueError, match="DWMON_JWT_SECRET"):
        Settings(_env_file=None).resolved_jwt_secret()
    with pytest.raises(ValueError, match="DWMON_JWT_SECRET"):
        Settings(_env_file=None, dwmon_jwt_secret="dev-insecure-jwt-secret-change-in-prod-32b").resolved_jwt_secret()
    with pytest.raises(ValueError, match="DWMON_JWT_SECRET"):
        Settings(_env_file=None, dwmon_jwt_secret="a" * 31).resolved_jwt_secret()
    valid = "x" * 32
    assert Settings(_env_file=None, dwmon_jwt_secret=valid).resolved_jwt_secret() == valid


def test_api_key_service_hashes_and_verifies() -> None:
    raw, key_hash = ApiKeyService.generate_key()
    assert raw.startswith("dwmon_")
    assert raw not in key_hash
    assert ApiKeyService.hash_key(raw) == key_hash
    assert ApiKeyService.verify_key(raw, key_hash) is True
    assert ApiKeyService.verify_key("dwmon_wrong", key_hash) is False
