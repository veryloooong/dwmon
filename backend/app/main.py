from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.routers import router
from app.config import Settings, get_settings
from app.db.session import create_engine_and_sessionmaker
from app.security.auth import JwtTokenProvider
from app.security.crypto import FernetPasswordCipher


def create_app(
    settings: Settings | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    if session_factory is None:
        _, session_factory = create_engine_and_sessionmaker(cfg.database_url)

    app = FastAPI(title="dwmon API", version="0.1.0")
    app.state.settings = cfg
    app.state.session_factory = session_factory
    app.state.cipher = FernetPasswordCipher(cfg.resolved_encryption_key())
    app.state.jwt_provider = JwtTokenProvider(cfg.dwmon_jwt_secret, expire_minutes=cfg.jwt_expire_minutes)
    app.include_router(router)
    return app


app = create_app()
