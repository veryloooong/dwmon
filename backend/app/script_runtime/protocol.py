import hashlib
import re
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCRIPT_LIMIT = 128 * 1024
CONTROL_LIMIT = 512 * 1024
PAGE_LIMIT = 256 * 1024
CHUNK_SIZE = 64 * 1024
MAX_ITEMS = 100
ITEM_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


def script_digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def checked_path(path: str) -> str:
    decoded = unquote(path, errors="strict")
    if (
        not decoded.startswith("/") or "//" in decoded or "\\" in decoded or "%" in decoded
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in decoded)
        or any(part in {".", ".."} for part in decoded.split("/"))
    ):
        raise ValueError("Invalid HTTPS path")
    return decoded


def within(path: str, prefix: str) -> bool:
    return path == prefix or (prefix != "/" and path.startswith(prefix.rstrip("/") + "/"))


class FetchPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pages: dict[str, list[str]]
    downloads: dict[str, list[str]]
    session_hosts: list[str] = Field(default_factory=list, max_length=16)
    max_requests: int = Field(default=40, ge=1, le=100)
    max_download_bytes: int = Field(default=512 * 1024**2, ge=1, le=2 * 1024**3)
    timeout_seconds: int = Field(default=300, ge=1, le=900)

    @field_validator("pages", "downloads")
    @classmethod
    def validate_routes(cls, routes: dict[str, list[str]]) -> dict[str, list[str]]:
        if len(routes) > 16:
            raise ValueError("Too many approved hosts")
        for host, prefixes in routes.items():
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host) or "." not in host:
                raise ValueError("Expected a lowercase host without a port")
            if not 1 <= len(prefixes) <= 16:
                raise ValueError("Expected one to sixteen paths per host")
            for prefix in prefixes:
                if len(prefix) > 512 or checked_path(prefix) != prefix or urlsplit(prefix).path != prefix:
                    raise ValueError("Expected a plain path prefix")
        return routes

    @model_validator(mode="after")
    def separate_routes(self) -> "FetchPolicy":
        if not self.pages:
            raise ValueError("At least one page route is required")
        if set(self.session_hosts) - self.pages.keys():
            raise ValueError("Read-only sessions require approved page routes")
        for host in self.pages.keys() & self.downloads.keys():
            if any(within(page, file) or within(file, page) for page in self.pages[host] for file in self.downloads[host]):
                raise ValueError("Page and download routes cannot overlap")
        return self
