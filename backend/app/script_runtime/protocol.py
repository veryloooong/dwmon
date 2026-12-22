import hashlib
import re
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.security.ssrf import validate_outbound_url_syntax

SCRIPT_LIMIT = 512 * 1024
CONTROL_LIMIT = 6 * 1024 * 1024
PAGE_LIMIT = 4 * 1024 * 1024
CHUNK_SIZE = 64 * 1024
MAX_ITEMS = 1_000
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
    actions: dict[str, list[str]] = Field(default_factory=dict)
    session_hosts: list[str] = Field(default_factory=list, max_length=64)
    max_requests: int = Field(default=100, ge=1, le=10_000)
    max_download_mb: int = Field(default=2_048, ge=1, le=102_400)
    timeout_seconds: int = Field(default=1_800, ge=1, le=21_600)

    @property
    def max_download_bytes(self) -> int:
        return self.max_download_mb * 1024 * 1024

    @model_validator(mode="before")
    @classmethod
    def coerce_legacy_download_bytes(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        if "max_download_bytes" in data and "max_download_mb" not in data:
            raw = data["max_download_bytes"]
            if type(raw) is not int or raw < 1 or raw > 100 * 1024**3:
                raise ValueError("max_download_bytes must be between 1 and 100 GiB")
            out = {k: v for k, v in data.items() if k != "max_download_bytes"}
            out["max_download_mb"] = max(1, (raw + 1024**2 - 1) // 1024**2)
            return out
        return data

    @field_validator("pages", "downloads", "actions")
    @classmethod
    def validate_routes(cls, routes: dict[str, list[str]]) -> dict[str, list[str]]:
        if len(routes) > 16:
            raise ValueError("Too many approved hosts")
        for host, prefixes in routes.items():
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host) or "." not in host:
                raise ValueError("Expected a lowercase host without a port")
            validate_outbound_url_syntax(f"https://{host}/", require_https=True)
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
        if set(self.actions) - set(self.session_hosts):
            raise ValueError("Action routes require hosts listed in session_hosts")
        for host in self.pages.keys() & self.downloads.keys():
            if any(within(page, file) or within(file, page) for page in self.pages[host] for file in self.downloads[host]):
                raise ValueError("Page and download routes cannot overlap")
        for host in self.actions.keys() & self.downloads.keys():
            if any(within(act, file) or within(file, act) for act in self.actions[host] for file in self.downloads[host]):
                raise ValueError("Action and download routes cannot overlap")
        return self
