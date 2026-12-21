import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal", "metadata.goog"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")
_ASCII_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def _is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _resolve_ips(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _normalize_host(raw_host: str | bytes) -> str:
    if isinstance(raw_host, bytes):
        host_str = raw_host.decode("ascii")
    else:
        host_str = raw_host
    return host_str.strip().lower().rstrip(".")


def _validate_host_literal(host: str, *, allow_non_public: bool = False) -> str | None:
    """Validate ASCII hostname/IP syntax and reject non-canonical or non-public IP literals.

    Returns the canonical IP string if `host` is a valid IP literal, else None for DNS names.
    """
    # Check IPv6 literal first.
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv6 outbound host {host!r}") from exc
        if not allow_non_public and not _is_public_ip(str(ip)):
            raise ValueError(f"Outbound URL IP {host!r} is not a public address")
        return str(ip)

    if not _ASCII_HOST_RE.fullmatch(host) or ".." in host:
        raise ValueError(f"Invalid outbound URL host {host!r}")

    # Reject legacy POSIX/BSD IPv4 forms (shortened 127.1, decimal 2130706433, hex 0x7f..., octal 0177...).
    try:
        packed = socket.inet_aton(host)
    except OSError:
        packed = None
    if packed is not None:
        canonical = socket.inet_ntoa(packed)
        if host != canonical:
            raise ValueError(f"Non-canonical IPv4 host {host!r} is not allowed")
        if not allow_non_public and not _is_public_ip(canonical):
            raise ValueError(f"Outbound URL IP {canonical!r} is not a public address")
        return canonical
    return None


def is_debug_enabled() -> bool:
    """Return True only when DWMON_DEBUG is set to the exact string '1'."""
    return os.environ.get("DWMON_DEBUG") == "1"


def validate_outbound_url_syntax(
    url: str,
    *,
    require_https: bool = False,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> str:
    """Validate scheme, host, credentials, and literal IP safety without DNS lookup."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Outbound URL must be a non-empty string")
    parsed = urlsplit(url.strip())
    debug = is_debug_enabled()
    enforce_https = require_https and not debug
    allowed_schemes = {"https"} if enforce_https else {"http", "https"}
    if parsed.scheme.lower() not in allowed_schemes:
        expected = "HTTPS" if enforce_https else "HTTP(S)"
        raise ValueError(f"Outbound URL must use {expected}")
    if parsed.username or parsed.password:
        raise ValueError("Outbound URL must not contain embedded credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Outbound URL has an invalid port") from exc
    if port == 0:
        raise ValueError("Outbound URL port must be non-zero")
    host = _normalize_host(parsed.hostname or "")
    if not host:
        raise ValueError("Outbound URL must include a hostname")
    if not debug and (host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES)):
        raise ValueError(f"Outbound URL host {host!r} is blocked")
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"Outbound URL host {host!r} is not in the allowlist")
    _validate_host_literal(host, allow_non_public=debug)
    return url.strip()


def resolve_pinned_host(
    raw_host: str | bytes,
    port: int,
    *,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> str:
    """Resolve host once, verify every returned IP is public (unless DWMON_DEBUG=1), and return a pinned IP."""
    host = _normalize_host(raw_host)
    if not host:
        raise ValueError("Outbound host must not be empty")
    debug = is_debug_enabled()
    if not debug and (host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES)):
        raise ValueError(f"Outbound URL host {host!r} is blocked")
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"Outbound URL host {host!r} is not in the allowlist")
    literal_ip = _validate_host_literal(host, allow_non_public=debug)
    if literal_ip is not None:
        return literal_ip
    try:
        addresses = _resolve_ips(host, port)
    except OSError as exc:
        raise ValueError(f"Unable to resolve outbound host {host!r}") from exc
    if not addresses or (not debug and any(not _is_public_ip(addr) for addr in addresses)):
        raise ValueError(f"Outbound URL host {host!r} resolves to a non-public address")
    return addresses[0]


def resolve_pinned_outbound_url(
    url: str,
    *,
    require_https: bool = False,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> tuple[str, str, int, str]:
    """Validate URL and return `(clean_url, host, port, pinned_ip)`."""
    clean = validate_outbound_url_syntax(url, require_https=require_https, allowed_hosts=allowed_hosts)
    parsed = urlsplit(clean)
    host = _normalize_host(parsed.hostname or "")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    pinned_ip = resolve_pinned_host(host, port, allowed_hosts=allowed_hosts)
    return clean, host, port, pinned_ip


def validate_outbound_url(
    url: str,
    *,
    require_https: bool = False,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> str:
    """Validate URL syntax and confirm DNS resolves exclusively to public IP addresses."""
    clean, _, _, _ = resolve_pinned_outbound_url(url, require_https=require_https, allowed_hosts=allowed_hosts)
    return clean


class PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Pin outbound TCP connections to a single validated public IP to prevent DNS rebinding."""

    def __init__(
        self,
        inner: httpcore.AsyncNetworkBackend,
        *,
        allowed_hosts: set[str] | frozenset[str] | None = None,
    ) -> None:
        self._inner = inner
        self._allowed_hosts = allowed_hosts

    async def connect_tcp(
        self,
        host: str | bytes,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        pinned_ip = resolve_pinned_host(host, port, allowed_hosts=self._allowed_hosts)
        return await self._inner.connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise ValueError("Unix sockets are not permitted for outbound HTTP")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _default_inner_backend(existing: httpcore.AsyncNetworkBackend) -> httpcore.AsyncNetworkBackend:
    return existing


def make_pinned_async_client(
    *,
    timeout: float = 20.0,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> httpx.AsyncClient:
    """Create an `httpx.AsyncClient` with redirects disabled and connection-layer IP pinning."""
    transport = httpx.AsyncHTTPTransport()
    inner = _default_inner_backend(transport._pool._network_backend)
    transport._pool._network_backend = PinnedAsyncNetworkBackend(inner, allowed_hosts=allowed_hosts)
    return httpx.AsyncClient(timeout=timeout, follow_redirects=False, transport=transport)
