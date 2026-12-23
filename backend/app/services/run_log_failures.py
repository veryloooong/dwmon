import socket
import ssl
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
from app.publishers.sinks import OutputDeliveryError
from app.services.collector_scripts import UnapprovedScriptError


def _iter_exception_chain(exc: BaseException):
    seen: set[int] = set()
    curr: BaseException | None = exc
    while curr is not None and id(curr) not in seen:
        seen.add(id(curr))
        yield curr
        curr = curr.__cause__ if curr.__cause__ is not None else curr.__context__


def _network_failure_reason(exc: BaseException, *, output: bool = False) -> str | None:
    chain = list(_iter_exception_chain(exc))
    for item in chain:
        if isinstance(item, (TimeoutError, TimeoutExpired, httpx.TimeoutException)):
            return "timed out"
        if isinstance(item, ConnectionRefusedError):
            return "connection refused"
        if isinstance(item, socket.gaierror):
            return "DNS lookup failed"
        if isinstance(item, ssl.SSLError):
            return "TLS handshake failed"
        if isinstance(item, (ConnectionResetError, BrokenPipeError)):
            return "connection reset"
        if isinstance(item, (HTTPError, httpx.HTTPStatusError)):
            code = item.code if isinstance(item, HTTPError) else item.response.status_code
            return f"upstream HTTP {code}"
        if isinstance(item, ValueError) and output:
            return "blocked by outbound URL policy"
    for item in chain:
        if isinstance(item, (ConnectionError, URLError, httpx.RequestError)):
            return "connection failed"
    return None


def safe_failure(exc: Exception, *, output: bool = False) -> str:
    """Describe failure classes without serializing exception text or request metadata."""
    if isinstance(exc, ExceptionGroup):
        return safe_failure(exc.exceptions[0], output=output)
    if isinstance(exc, OutputDeliveryError):
        prefix = f"{exc.sink} ({exc.target})" if exc.target else exc.sink
        reason = _network_failure_reason(exc.cause, output=True)
        if reason is not None:
            return f"{prefix}: {reason}"
        return f"{prefix}: {safe_failure(exc.cause, output=True)}"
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
