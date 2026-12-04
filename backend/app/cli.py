import asyncio
import json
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


_ACTIVE_TG_CHANNELS: dict[str, dict[str, object]] = {
    "1000000001": {
        "name": "telegram-example_channel_1",
        "channel": "@example_channel_1",
        "queue": "fast",
        "cron_expr": "0 5 * * *",
    },
    "1000000002": {
        "name": "telegram-example_channel_2",
        "channel": "@example_channel_2",
        "queue": "fast",
        "cron_expr": "0 5 * * *",
    },
    "2375961275": {
        "name": "telegram-crackedstatusupdate",
        "channel": "@crackedstatusupdate",
        "queue": "fast",
        "cron_expr": "0 5 * * *",
    },
    "3772462137": {
        "name": "telegram-ultimateXcIoud",
        "channel": "@ultimateXcIoud",
        "queue": "fast",
        "cron_expr": "0 5 * * *",
    },
    "1000000003": {
        "name": "telegram-example-archive-channel",
        "channel": "1000000003",
        "queue": "heavy",
        "cron_expr": "30 5 * * *",
        "max_gb": 2,
        "exclude_filename_keywords": ["cookies", "token", "cards"],
    },
}


@app.command("import-checkpoints")
def import_checkpoints(
    secretline_json: Path | None = typer.Option(None, "--secretline", exists=True, dir_okay=False),
    tg_daily_json: Path | None = typer.Option(None, "--tg-daily", exists=True, dir_okay=False),
    preserve_last_run: bool = typer.Option(
        False,
        "--preserve-last-run",
        help="Keep legacy last_run instead of advancing past today's already-run host schedule.",
    ),
) -> None:
    """Seed active dwmon sources with checkpoints from legacy secretline-dumps.json / tg-daily-progress.json."""
    cfg = get_settings()
    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")

    async def _run() -> None:
        engine, factory = create_engine_and_sessionmaker(cfg.database_url)
        async with factory() as session:
            repo = SqlAlchemySourceRepository(session)
            if secretline_json is not None:
                dumps = json.loads(secretline_json.read_text(encoding="utf-8"))
                seen_ids = [d["file_id"] for d in dumps if "file_id" in d]
                checkpoint = {"seen_ids": seen_ids, "last_run": now_str}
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
                        checkpoint=checkpoint,
                        quota_state={},
                    )
                    await repo.create(src)
                else:
                    src.queue = "fast"
                    src.cron_expr = "0 5 * * *"
                    src.checkpoint = checkpoint
                    await repo.save(src)
                typer.echo(f"Imported secretline checkpoint: {len(seen_ids)} file_ids (next schedule 05:00 UTC)")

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
                    queue = str(spec["queue"])
                    cron_expr = str(spec["cron_expr"])
                    src_cfg = {
                        "channel": str(spec["channel"]),
                        "max_gb": spec.get("max_gb", 4),
                        "catch_up": True,
                        "skip_links": True,
                    }
                    if "exclude_filename_keywords" in spec:
                        src_cfg["exclude_filename_keywords"] = list(spec["exclude_filename_keywords"])
                    src = await repo.get_by_name(name)
                    if src is None:
                        src = Source(
                            name=name,
                            kind=SourceKind.TELEGRAM_CHANNEL.value,
                            queue=queue,
                            enabled=True,
                            cron_expr=cron_expr,
                            catch_up=True,
                            config=src_cfg,
                            checkpoint=ch_state,
                            quota_state={},
                        )
                        await repo.create(src)
                    else:
                        src.queue = queue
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
    from app.main import create_app

    spec = create_app().openapi()
    payload = json.dumps(spec, indent=2, sort_keys=True) + "\n"
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        typer.echo(f"Wrote OpenAPI schema to {out}")
    else:
        typer.echo(payload)
