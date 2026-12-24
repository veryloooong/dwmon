import json
import subprocess
import sys
from pathlib import Path
from secrets import token_hex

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
    provider = JwtTokenProvider(secret=token_hex(32), expire_minutes=30)
    token = provider.create_access_token(user_id="user-123", username="alice", role=Role.ANALYST)
    claims = provider.decode_token(token)
    assert claims.sub == "user-123"
    assert claims.username == "alice"
    assert claims.role == Role.ANALYST


def test_jwt_token_provider_enforces_iss_aud_nbf_and_required_exp() -> None:
    import time

    import jwt as pyjwt

    secret = token_hex(32)
    provider = JwtTokenProvider(secret=secret, expire_minutes=30)
    token = provider.create_access_token(user_id="user-123", username="alice", role=Role.ANALYST)
    raw = pyjwt.decode(token, secret, algorithms=["HS256"], options={"verify_aud": False})
    assert raw["iss"] == "dwmon"
    assert raw["aud"] == "dwmon-api"
    assert isinstance(raw["nbf"], int)

    now = int(time.time())
    base = {
        "sub": "user-123",
        "username": "alice",
        "role": Role.ANALYST.value,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "iss": "dwmon",
        "aud": "dwmon-api",
    }

    no_exp = {k: v for k, v in base.items() if k != "exp"}
    wrong_iss = {**base, "iss": "other-service"}
    wrong_aud = {**base, "aud": "other-api"}
    future_nbf = {**base, "nbf": now + 3600}

    for payload in (no_exp, wrong_iss, wrong_aud, future_nbf):
        forged = pyjwt.encode(payload, secret, algorithm="HS256")
        with pytest.raises(pyjwt.InvalidTokenError):
            provider.decode_token(forged)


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
    valid = token_hex(32)
    assert Settings(_env_file=None, dwmon_jwt_secret=valid).resolved_jwt_secret() == valid


@pytest.mark.parametrize(
    "bad_secret",
    [
        "correct-horse-battery-staple-2026!",
        "a5" * 32,
        bytes(range(16)).hex() * 2,
        bytes(range(32)).hex(),
    ],
    ids=["passphrase", "repetition", "repeated-block", "sequence"],
)
def test_jwt_secret_rejects_predictable_values(bad_secret: str) -> None:
    with pytest.raises(ValueError, match="generated"):
        JwtTokenProvider(secret=bad_secret)
    with pytest.raises(ValueError, match="DWMON_JWT_SECRET"):
        Settings(_env_file=None, dwmon_jwt_secret=bad_secret).resolved_jwt_secret()


def test_uvicorn_entrypoint_requires_jwt_secret(tmp_path: Path) -> None:
    # A fresh process exercises the same import as Uvicorn without starting a listener.
    command = [
        sys.executable,
        "-c",
        "from uvicorn.importer import import_from_string; import_from_string('app.main:app')",
    ]
    env = {
        "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
        "DWMON_ENCRYPTION_KEY": Fernet.generate_key().decode("utf-8"),
    }
    missing = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15)
    assert missing.returncode != 0
    assert "DWMON_JWT_SECRET must be set" in missing.stderr

    env["DWMON_JWT_SECRET"] = token_hex(32)
    configured = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15)
    assert configured.returncode == 0, configured.stderr


def test_settings_resolved_encryption_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DWMON_ENCRYPTION_KEY", raising=False)
    with pytest.raises(ValueError, match="DWMON_ENCRYPTION_KEY"):
        Settings(_env_file=None).resolved_encryption_key()
    with pytest.raises(ValueError, match="DWMON_ENCRYPTION_KEY"):
        Settings(_env_file=None, dwmon_encryption_key="   ").resolved_encryption_key()
    with pytest.raises(ValueError, match="DWMON_ENCRYPTION_KEY"):
        Settings(_env_file=None, dwmon_encryption_key="not-a-valid-fernet-key").resolved_encryption_key()
    valid = Fernet.generate_key().decode("utf-8")
    assert Settings(_env_file=None, dwmon_encryption_key=valid).resolved_encryption_key() == valid


def test_uvicorn_entrypoint_requires_encryption_key(tmp_path: Path) -> None:
    command = [
        sys.executable,
        "-c",
        "from uvicorn.importer import import_from_string; import_from_string('app.main:app')",
    ]
    env = {
        "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
        "DWMON_JWT_SECRET": token_hex(32),
    }
    missing = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15)
    assert missing.returncode != 0
    assert "DWMON_ENCRYPTION_KEY" in missing.stderr


def test_export_openapi_does_not_require_runtime_jwt_secret(tmp_path: Path) -> None:
    # Schema generation must work from a checkout without a deployment .env file.
    output = tmp_path / "openapi.json"
    result = subprocess.run(
        [sys.executable, "-c", "from app.cli import app; app()", "export-openapi", "--out", str(output)],
        cwd=tmp_path,
        env={"PYTHONPATH": str(Path(__file__).resolve().parents[2])},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert "/api/v1/auth/login" in json.loads(output.read_text(encoding="utf-8"))["paths"]


def test_api_key_service_hashes_and_verifies() -> None:
    raw, key_hash = ApiKeyService.generate_key()
    assert raw.startswith("dwmon_")
    assert raw not in key_hash
    assert ApiKeyService.hash_key(raw) == key_hash
    assert ApiKeyService.verify_key(raw, key_hash) is True
    assert ApiKeyService.verify_key("dwmon_wrong", key_hash) is False
