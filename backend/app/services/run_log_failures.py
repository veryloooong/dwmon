from subprocess import TimeoutExpired
from urllib.error import HTTPError, URLError

import httpx

from app.collectors.base import CollectorBusyError, CollectorRuntimeError, CollectorSessionError
from app.collectors.telegram_channel import (
    TelegramArchiveExtractionError,
    TelegramChannelUnavailable,
    TelegramFloodWaitError,
    TelegramSessionBusy,
)
from app.services.collector_scripts import UnapprovedScriptError


def safe_failure(exc: Exception, *, output: bool = False) -> str:
    """Describe failure classes without serializing exception text or request metadata."""
    if isinstance(exc, ExceptionGroup):
        return safe_failure(exc.exceptions[0], output=output)
    if isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError):
        return "operation timed out"
    if isinstance(exc, (TimeoutError, TimeoutExpired, httpx.TimeoutException)):
        return "operation timed out"
    if isinstance(exc, (HTTPError, httpx.HTTPStatusError)):
        code = exc.code if isinstance(exc, HTTPError) else exc.response.status_code
        return f"upstream HTTP {code}"
    if isinstance(exc, (ConnectionError, URLError, httpx.RequestError)):
        return "network request failed"
    if output:
        return "output destination unavailable"
    if isinstance(exc, UnapprovedScriptError):
        return "an approved script version with a matching digest is required"
    if isinstance(exc, ValueError):
        return "collector configuration or response was invalid"
    if isinstance(exc, TelegramChannelUnavailable):
        return "selected Telegram session cannot access the channel"
    if isinstance(exc, TelegramSessionBusy):
        return "Telegram session is busy"
    if isinstance(exc, CollectorBusyError):
        return "collector runner is busy"
    if isinstance(exc, TelegramArchiveExtractionError):
        return f"Telegram archive extraction failed ({exc.detail})" if exc.detail else "Telegram archive extraction failed"
    if isinstance(exc, TelegramFloodWaitError):
        return f"Telegram rate limit (wait {exc.seconds}s)"
    if isinstance(exc, CollectorSessionError):
        return "collector session unavailable"
    if isinstance(exc, CollectorRuntimeError):
        return "collector runtime unavailable"
    return "unexpected error"
