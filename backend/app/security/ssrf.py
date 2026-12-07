import ipaddress
import socket
from urllib.parse import urlsplit

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal", "metadata.goog"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")


def _is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_ips(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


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
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    if parsed.scheme.lower() not in allowed_schemes:
        expected = "HTTPS" if require_https else "HTTP(S)"
        raise ValueError(f"Outbound URL must use {expected}")
    if parsed.username or parsed.password:
        raise ValueError("Outbound URL must not contain embedded credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Outbound URL must include a hostname")
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise ValueError(f"Outbound URL host {host!r} is blocked")
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"Outbound URL host {host!r} is not in the allowlist")
    try:
        if not _is_public_ip(host):
            raise ValueError(f"Outbound URL IP {host!r} is not a public address")
    except ValueError as exc:
        if "not a public address" in str(exc):
            raise
    return url.strip()


def validate_outbound_url(
    url: str,
    *,
    require_https: bool = False,
    allowed_hosts: set[str] | frozenset[str] | None = None,
) -> str:
    """Validate URL syntax and confirm DNS resolves exclusively to public IP addresses."""
    clean = validate_outbound_url_syntax(url, require_https=require_https, allowed_hosts=allowed_hosts)
    parsed = urlsplit(clean)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addresses = _resolve_ips(host, port)
    except OSError as exc:
        raise ValueError(f"Unable to resolve outbound host {host!r}") from exc
    if not addresses or any(not _is_public_ip(addr) for addr in addresses):
        raise ValueError(f"Outbound URL host {host!r} resolves to a non-public address")
    return clean
