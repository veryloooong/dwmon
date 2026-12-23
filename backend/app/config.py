from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.security.auth import MIN_JWT_SECRET_BYTES, validate_jwt_secret


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+asyncpg://dwmon:dwmon_dev_password@localhost:5432/dwmon"
    redis_url: str = "redis://localhost:6379/0"
    dwmon_encryption_key: str = ""
    dwmon_jwt_secret: str = ""
    jwt_expire_minutes: int = 480
    export_max_rows: int = 50_000
    export_rate_limit_per_minute: int = 10
    assistant_daily_token_budget: int = 2_000_000
    artifact_dir: str = "/var/lib/dwmon/artifacts"
    scratch_dir: str = "/var/lib/dwmon/scratch"
    script_runner_socket: str = "/run/dwmon-script-runner/runner.sock"
    dwmon_cookies_file: str = "/run/dwmon-secrets/readonly-cookies.json"
    script_broker_uid: int = 10001
    script_broker_gid: int = 10001
    tg_api_id: int | None = None
    tg_api_hash: str = ""
    tg_session_path: str = "/var/lib/dwmon/sessions/tg"
    worker_queue_name: str = "dwmon:jobs"
    worker_max_jobs: int = 1
    worker_lease_ttl_seconds: int = 120
    worker_lease_renew_seconds: float = 30.0
    dwmon_debug: str = ""

    def resolved_encryption_key(self) -> str:
        key = self.dwmon_encryption_key.strip()
        if not key:
            raise ValueError("DWMON_ENCRYPTION_KEY must be set to a valid Fernet key")
        try:
            Fernet(key.encode("utf-8"))
        except (ValueError, TypeError) as exc:
            raise ValueError("DWMON_ENCRYPTION_KEY must be a valid URL-safe base64 32-byte Fernet key") from exc
        return key

    def resolved_jwt_secret(self) -> str:
        try:
            return validate_jwt_secret(self.dwmon_jwt_secret)
        except ValueError:
            raise ValueError(
                f"DWMON_JWT_SECRET must be set to at least {MIN_JWT_SECRET_BYTES} generated random bytes encoded as hex"
            ) from None


@lru_cache
def get_settings() -> Settings:
    return Settings()
