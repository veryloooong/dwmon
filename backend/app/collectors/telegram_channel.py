import re
from datetime import UTC, datetime, timedelta
from typing import Any

from app.collectors.base import CollectorResult


def channel_cutoff(
    ch_prog: dict[str, Any],
    now: datetime,
    hours: int,
    catch_up: bool,
    max_days: int,
) -> datetime:
    """Compute UTC look-back cutoff for a Telegram channel with 2h overlap buffer."""
    default_cutoff = now - timedelta(hours=hours)
    if not catch_up:
        return default_cutoff
    last_raw = ch_prog.get("last_run")
    if not last_raw:
        return default_cutoff
    try:
        last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return default_cutoff
    earliest = now - timedelta(days=max_days)
    buffered = last_dt - timedelta(hours=2)
    return max(earliest, min(default_cutoff, buffered))


def caption_password(text: str) -> str:
    """Extract archive password from Telegram post caption."""
    if not text:
        return ""
    m = re.search(r"Password[^\n]*\n+\s*`([^`\n]+)`", text, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    m = re.search(r"(?:pass|password)\s*[:=]\s*([^\s`]+)", text, re.IGNORECASE)
    return m.group(1).strip() if m else ""


class TelegramChannelCollector:
    """Telethon channel harvester with --catch-up window and 7z+rg scanning."""

    kind = "telegram_channel"

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
    ) -> CollectorResult:
        channel = str(config.get("channel") or "@example_channel_1")
        now = datetime.now(UTC)
        cutoff = channel_cutoff(
            checkpoint,
            now=now,
            hours=int(config.get("hours", 24)),
            catch_up=bool(config.get("catch_up", True)),
            max_days=int(config.get("max_catchup_days", 14)),
        )
        return CollectorResult(
            observations=[],
            updated_checkpoint=None if dry_run else {**checkpoint, "last_run": now.strftime("%Y-%m-%d %H:%M:%S")},
            logs=[f"telegram_channel={channel} cutoff={cutoff.isoformat()[:16]}"],
            metrics={"observations": 0},
        )
