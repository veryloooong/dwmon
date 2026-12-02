from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+asyncpg://dwmon:dwmon_dev_password@localhost:5432/dwmon"
    redis_url: str = "redis://localhost:6379/0"
    dwmon_encryption_key: str = ""
    dwmon_jwt_secret: str = "dev-insecure-jwt-secret-change-in-prod-32b"
    jwt_expire_minutes: int = 480
    artifact_dir: str = "/var/lib/dwmon/artifacts"
    scratch_dir: str = "/var/lib/dwmon/scratch"
    tg_api_id: int | None = None
    tg_api_hash: str = ""
    tg_session_path: str = "/var/lib/dwmon/sessions/tg"

    def resolved_encryption_key(self) -> str:
        if self.dwmon_encryption_key.strip():
            return self.dwmon_encryption_key.strip()
        # Fallback ephemeral dev key if unset in non-prod; prod must set DWMON_ENCRYPTION_KEY
        return Fernet.generate_key().decode("utf-8")


@lru_cache
def get_settings() -> Settings:
    return Settings()
