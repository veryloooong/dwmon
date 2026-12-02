import asyncio
import json
from pathlib import Path

import typer

from app.config import get_settings
from app.db.models import Source
from app.db.session import create_engine_and_sessionmaker
from app.domain.enums import Role, SourceKind
from app.repositories.sqlalchemy import (
    SqlAlchemyAccountRepository,
    SqlAlchemyApiKeyRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
    SqlAlchemySourceRepository,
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


@app.command("import-checkpoints")
def import_checkpoints(
    secretline_json: Path | None = typer.Option(None, "--secretline", exists=True, dir_okay=False),
    tg_daily_json: Path | None = typer.Option(None, "--tg-daily", exists=True, dir_okay=False),
) -> None:
    """Seed dwmon sources with checkpoints from legacy secretline-dumps.json / tg-daily-progress.json."""
    cfg = get_settings()

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        async with factory() as session:
            repo = SqlAlchemySourceRepository(session)
            if secretline_json is not None:
                dumps = json.loads(secretline_json.read_text(encoding="utf-8"))
                seen_ids = [d["file_id"] for d in dumps if "file_id" in d]
                src = await repo.get_by_name("secretline-free")
                if src is None:
                    src = Source(
                        name="secretline-free",
                        kind="secretline",
                        queue="fast",
                        enabled=True,
                        cron_expr="0 5 * * *",
                        catch_up=True,
                        config={"base_url": "https://secretline.top"},
                        checkpoint={"seen_ids": seen_ids},
                        quota_state={},
                    )
                    await repo.create(src)
                else:
                    src.checkpoint = {"seen_ids": seen_ids}
                    await repo.save(src)
                typer.echo(f"Imported secretline checkpoint: {len(seen_ids)} file_ids")

            if tg_daily_json is not None:
                prog = json.loads(tg_daily_json.read_text(encoding="utf-8"))
                channels = prog.get("channels", {})
                for ch_id, ch_state in channels.items():
                    name = f"telegram-{ch_id}"
                    queue = "heavy" if str(ch_id) == "1000000003" else "fast"
                    src = await repo.get_by_name(name)
                    if src is None:
                        src = Source(
                            name=name,
                            kind=SourceKind.TELEGRAM_CHANNEL.value,
                            queue=queue,
                            enabled=True,
                            cron_expr="0 5 * * *",
                            catch_up=True,
                            config={"channel": str(ch_id), "max_gb": 4, "catch_up": True},
                            checkpoint=ch_state,
                            quota_state={},
                        )
                        await repo.create(src)
                    else:
                        src.checkpoint = ch_state
                        await repo.save(src)
                typer.echo(f"Imported telegram checkpoints: {len(channels)} channels")

            await session.commit()
        await engine.dispose()

    asyncio.run(_run())
