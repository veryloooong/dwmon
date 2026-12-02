import asyncio
from pathlib import Path

import typer

from app.config import get_settings
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyApiKeyRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemyUserRepository,
)
from app.security.auth import JwtTokenProvider, PasswordHasher
from app.security.crypto import FernetPasswordCipher
from app.services.auth_service import AuthService
from app.services.migration_service import MigrationService

app = typer.Typer(help="dwmon administrative CLI")


@app.command("create-admin")
def create_admin(
    username: str = typer.Option(..., "--username", "-u"),
    password: str = typer.Option(..., "--password", "-p", prompt=True, hide_input=True),
    role: Role = typer.Option(Role.ADMIN, "--role"),
) -> None:
    """Create a local user account."""
    cfg = get_settings()

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        async with factory() as session:
            svc = AuthService(
                users=SqlAlchemyUserRepository(session),
                api_keys=SqlAlchemyApiKeyRepository(session),
                hasher=PasswordHasher(),
                jwt_provider=JwtTokenProvider(cfg.dwmon_jwt_secret),
            )
            user = await svc.create_user(username, password, role)
            await session.commit()
            typer.echo(f"Created user {user.username} ({user.role}) id={user.id}")
        await engine.dispose()

    asyncio.run(_run())


@app.command("migrate-csv")
def migrate_csv(
    csv_path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and report without committing to DB"),
) -> None:
    """Import legacy leaked-credentials.csv rows into dwmon PostgreSQL."""
    cfg = get_settings()

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        cipher = FernetPasswordCipher(cfg.resolved_encryption_key())
        async with factory() as session:
            svc = MigrationService(
                session=session,
                accounts=SqlAlchemyAccountRepository(session),
                findings=SqlAlchemyFindingRepository(session),
                scope_repo=SqlAlchemyScopeRepository(session),
                cipher=cipher,
            )
            rep = await svc.migrate_csv(csv_path, dry_run=dry_run)
            if not dry_run:
                await session.commit()
            typer.echo(
                f"dry_run={dry_run} read={rep.rows_read} inserted={rep.inserted} "
                f"skipped={rep.skipped_duplicates} unparsed_token_rows={rep.unparsed_token_rows} "
                f"sheets={rep.sheet_counts}"
            )
        await engine.dispose()

    asyncio.run(_run())
