import http.client
import ipaddress
import socket
import ssl
import time
from collections.abc import Callable
from typing import BinaryIO
from urllib.parse import SplitResult, urljoin, urlsplit

from app.script_runtime.protocol import CHUNK_SIZE, PAGE_LIMIT, FetchPolicy, checked_path, within


def authorized_url(url: str, routes: dict[str, list[str]]) -> SplitResult:
    if len(url) > 2048 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("Invalid fetch URL")
    parsed = urlsplit(url)
    host = parsed.hostname
    if (parsed.scheme != "https" or not host or parsed.netloc != host or parsed.fragment or host not in routes):
        raise ValueError("Fetch origin is outside the approved policy")
    path = checked_path(parsed.path or "/")
    if path != (parsed.path or "/") or not any(within(path, prefix) for prefix in routes[host]):
        raise ValueError("Fetch path is outside the approved policy")
    return parsed


def _public_addresses(host: str) -> list[str]:
    addresses = {info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    if not addresses:
        raise ValueError("Fetch origin has no usable addresses")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_link_local:
            raise ValueError("Fetch destination is not public")
    return sorted(addresses)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, timeout: float) -> None:
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        with socket.create_connection((self.address, 443), self.timeout) as connection:
            self.sock = self._context.wrap_socket(connection, server_hostname=self.host)


class PageUnavailable(ValueError):
    pass


class DownloadBudgetExhausted(ValueError):
    pass


class SessionExpiredError(ValueError):
    pass


class FetchBroker:
    def __init__(self, policy: FetchPolicy, cookies: dict[str, str] | None = None) -> None:
        self.policy = policy
        self.requests = 0
        self.remaining_bytes = policy.max_download_bytes
        self.deadline = time.monotonic() + policy.timeout_seconds
        self.last_request: dict[str, float] = {}
        self.cookies = {host: value for host, value in (cookies or {}).items() if host in policy.session_hosts}

    def remaining_time(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Collector runtime limit reached")
        return remaining

    def page(self, url: str) -> str:
        content = bytearray()
        self._get(url, self.policy.pages, PAGE_LIMIT, content.extend, html_only=True)
        return content.decode("utf-8", errors="replace")

    def download(self, url: str, destination: BinaryIO) -> int:
        size = self._get(url, self.policy.downloads, self.remaining_bytes, destination.write)
        self.remaining_bytes -= size
        return size

    def action(self, url: str) -> bool:
        """Send an approved body-less POST (e.g. unlock/like) to a session host."""
        remaining = self.remaining_time()
        if self.requests >= self.policy.max_requests:
            raise ValueError("Fetch budget exceeded")
        parsed = authorized_url(url, self.policy.actions)
        host = parsed.netloc
        now = time.monotonic()
        delay = self.last_request.get(host, now - 1) + 1 - now
        if delay > 0:
            if delay >= remaining:
                raise TimeoutError("Collector runtime limit reached")
            time.sleep(delay)
            remaining = self.remaining_time()
        address = _public_addresses(host)[0]
        self.last_request[host] = time.monotonic()
        self.requests += 1
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection = _PinnedHTTPS(host, address, min(remaining, 15))
        try:
            headers = {
                "Accept-Encoding": "identity",
                "User-Agent": "dwmon/1",
                "Content-Length": "0",
                "Origin": f"https://{host}",
                "Referer": f"https://{host}/",
            }
            if host in self.cookies:
                headers["Cookie"] = self.cookies[host]
            connection.request("POST", path, body=b"", headers=headers)
            response = connection.getresponse()
            response.read(4096)
            if response.status in {301, 302, 303, 307, 308}:
                location = response.getheader("Location") or ""
                next_url = urljoin(url, location)
                first_seg = urlsplit(next_url).path.lower().strip("/").split("/", 1)[0]
                if first_seg in {"login", "signin", "auth"}:
                    raise SessionExpiredError("Session cookie expired")
                return True
            if response.status in {401, 403}:
                raise SessionExpiredError("Session cookie expired")
            if response.status in {404, 429}:
                raise PageUnavailable("Action endpoint unavailable")
            if response.status not in {200, 201, 204}:
                raise ValueError(f"Action POST returned HTTP {response.status}")
            return True
        finally:
            connection.close()

    def _get(
        self, url: str, routes: dict[str, list[str]], limit: int, write: Callable[[bytes], object], *, html_only: bool = False,
    ) -> int:
        for _ in range(4):
            remaining = self.remaining_time()
            if self.requests >= self.policy.max_requests:
                raise ValueError("Fetch budget exceeded")
            if limit <= 0:
                if not html_only:
                    raise DownloadBudgetExhausted("Fetch byte limit exceeded")
                raise ValueError("Fetch budget exceeded")
            parsed = authorized_url(url, routes)
            host = parsed.netloc
            now = time.monotonic()
            delay = self.last_request.get(host, now - 1) + 1 - now
            if delay > 0:
                if delay >= remaining:
                    raise TimeoutError("Collector runtime limit reached")
                time.sleep(delay)
                remaining = self.remaining_time()
            address = _public_addresses(host)[0]
            self.last_request[host] = time.monotonic()
            self.requests += 1
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            connection = _PinnedHTTPS(host, address, min(remaining, 15))
            try:
                headers = {"Accept-Encoding": "identity", "User-Agent": "dwmon/1"}
                if html_only and host in self.cookies:
                    headers["Cookie"] = self.cookies[host]
                connection.request("GET", path, headers=headers)
                response = connection.getresponse()
                if response.status in {301, 302, 303, 307, 308}:
                    location = response.getheader("Location")
                    if not location:
                        raise ValueError("Fetch redirect lacked a destination")
                    next_url = urljoin(url, location)
                    if html_only and host in self.policy.session_hosts:
                        first_seg = urlsplit(next_url).path.lower().strip("/").split("/", 1)[0]
                        if first_seg in {"login", "signin", "auth"}:
                            raise SessionExpiredError("Session cookie expired")
                    url = next_url
                    continue
                if html_only and response.status in {401, 403} and host in self.policy.session_hosts:
                    raise SessionExpiredError("Session cookie expired")
                if html_only and response.status in {401, 403, 404}:
                    raise PageUnavailable("HTML page unavailable through approved access")
                if response.status != 200:
                    raise ValueError(f"Fetch returned HTTP {response.status}")
                if html_only and response.headers.get_content_type() not in {"text/html", "application/xhtml+xml"}:
                    raise ValueError("Discovery can read HTML pages only")
                if not html_only:
                    content_length = response.getheader("Content-Length")
                    if content_length and content_length.strip().isdigit() and int(content_length.strip()) > limit:
                        raise DownloadBudgetExhausted("Fetch byte limit exceeded")
                size = 0
                while True:
                    self.remaining_time()
                    chunk = response.read1(min(CHUNK_SIZE, limit - size + 1))
                    if not chunk:
                        return size
                    size += len(chunk)
                    if size > limit:
                        if not html_only:
                            raise DownloadBudgetExhausted("Fetch byte limit exceeded")
                        raise ValueError("Fetch byte limit exceeded")
                    write(chunk)
            finally:
                connection.close()
        raise ValueError("Fetch redirect limit exceeded")
