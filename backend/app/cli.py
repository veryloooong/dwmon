import asyncio
import json
import secrets
from datetime import UTC, datetime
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
        try:
            async with factory() as session:
                svc = AuthService(
                    users=SqlAlchemyUserRepository(session),
                    api_keys=SqlAlchemyApiKeyRepository(session),
                    hasher=PasswordHasher(),
                    jwt_provider=JwtTokenProvider(cfg.resolved_jwt_secret()),
                )
                try:
                    user = await svc.create_user(username, password, role)
                except ValueError as exc:
                    raise typer.BadParameter(str(exc), param_hint="'--password' / '-p'") from exc
                await session.commit()
                typer.echo(f"Created user {user.username} ({user.role}) id={user.id}")
        finally:
            await engine.dispose()

    asyncio.run(_run())


@app.command("reset-password")
def reset_password(
    username: str = typer.Option(..., "--username", "-u"),
    password: str = typer.Option(..., "--password", "-p", prompt=True, confirmation_prompt=True, hide_input=True),
) -> None:
    """Reset a local user's password via host CLI and revoke existing JWT sessions."""
    cfg = get_settings()

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        try:
            async with factory() as session:
                users = SqlAlchemyUserRepository(session)
                svc = AuthService(
                    users=users,
                    api_keys=SqlAlchemyApiKeyRepository(session),
                    hasher=PasswordHasher(),
                    jwt_provider=JwtTokenProvider(cfg.resolved_jwt_secret()),
                )
                target = await users.get_by_username(username.strip())
                if target is None:
                    typer.echo(f"User not found: {username}", err=True)
                    raise typer.Exit(code=1)
                try:
                    await svc.update_user(target, password=password)
                except ValueError as exc:
                    raise typer.BadParameter(str(exc), param_hint="'--password' / '-p'") from exc
                await session.commit()
                typer.echo(f"Reset password for {target.username} ({target.role}) and revoked active JWT sessions")
        finally:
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


_ACTIVE_TG_CHANNELS: dict[str, dict[str, object]] = {
    "1000000001": {
        "name": "telegram-example_channel_1",
        "channel": "@example_channel_1",
        "cron_expr": "0 5 * * *",
        "max_run_minutes": 30,
    },
    "1000000002": {
        "name": "telegram-example_channel_2",
        "channel": "@example_channel_2",
        "cron_expr": "0 5 * * *",
        "max_run_minutes": 30,
    },
    "1000000003": {
        "name": "telegram-example-archive-channel",
        "channel": "1000000003",
        "cron_expr": "30 5 * * *",
        "max_gb": 2,
        "max_run_minutes": 45,
        "exclude_filename_keywords": ["cookies", "token", "cards"],
    },
}


@app.command("import-checkpoints")
def import_checkpoints(
    tg_daily_json: Path | None = typer.Option(None, "--tg-daily", exists=True, dir_okay=False),
    preserve_last_run: bool = typer.Option(
        False,
        "--preserve-last-run",
        help="Keep legacy last_run instead of advancing past today's already-run host schedule.",
    ),
) -> None:
    """Seed active Telegram sources with checkpoints from tg-daily-progress.json."""
    cfg = get_settings()
    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        async with factory() as session:
            repo = SqlAlchemySourceRepository(session)
            if tg_daily_json is not None:
                prog = json.loads(tg_daily_json.read_text(encoding="utf-8"))
                channels = prog.get("channels", {})
                imported = 0
                for ch_id, spec in _ACTIVE_TG_CHANNELS.items():
                    ch_state = dict(channels.get(ch_id) or {})
                    existing_last = str(ch_state.get("last_run") or "")
                    if not preserve_last_run:
                        ch_state["last_run"] = max(existing_last, now_str) if existing_last else now_str
                    name = str(spec["name"])
                    cron_expr = str(spec["cron_expr"])
                    src_cfg = {
                        "channel": str(spec["channel"]),
                        "max_gb": spec.get("max_gb", 4),
                        "max_run_minutes": spec.get("max_run_minutes", 30),
                        "catch_up": True,
                    }
                    if "exclude_filename_keywords" in spec:
                        src_cfg["exclude_filename_keywords"] = list(spec["exclude_filename_keywords"])
                    src = await repo.get_by_name(name)
                    if src is None:
                        src = Source(
                            name=name,
                            kind=SourceKind.TELEGRAM_CHANNEL.value,
                            enabled=True,
                            cron_expr=cron_expr,
                            catch_up=True,
                            config=src_cfg,
                            checkpoint=ch_state,
                            quota_state={},
                        )
                        await repo.create(src)
                    else:
                        src.cron_expr = cron_expr
                        src.config = src_cfg
                        src.checkpoint = ch_state
                        await repo.save(src)
                    imported += 1
                typer.echo(f"Imported telegram checkpoints: {imported} active channels (excluded skipped)")

            await session.commit()
        await engine.dispose()

    asyncio.run(_run())


@app.command("export-openapi")
def export_openapi(
    out: Path | None = typer.Option(None, "--out", dir_okay=False, help="Write OpenAPI JSON to file"),
) -> None:
    """Export FastAPI OpenAPI schema JSON offline without connecting to DB/Redis."""
    from cryptography.fernet import Fernet

    from app.config import Settings
    from app.main import create_app

    spec = create_app(
        settings=Settings(
            _env_file=None,
            dwmon_encryption_key=Fernet.generate_key().decode("utf-8"),
            dwmon_jwt_secret=secrets.token_hex(32),
        )
    ).openapi()
    payload = json.dumps(spec, indent=2, sort_keys=True) + "\n"
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        typer.echo(f"Wrote OpenAPI schema to {out}")
    else:
        typer.echo(payload)
