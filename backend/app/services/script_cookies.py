"""Atomic, write-only management for script-broker read-only session cookies."""

import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_MAX_COOKIE_BYTES = 16 * 1024
_MAX_FILE_BYTES = 64 * 1024


def normalize_cookie_host(host: str) -> str:
    cleaned = host.strip().lower()
    if len(cleaned) > 253 or not _HOST_RE.fullmatch(cleaned):
        raise ValueError("Host must be a valid public domain name (e.g. secretline.top)")
    return cleaned


def validate_cookie_value(cookie: str) -> str:
    cleaned = cookie.strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned[7:].strip()
    if not cleaned:
        raise ValueError("Cookie value must not be empty")
    if "\r" in cleaned or "\n" in cleaned:
        raise ValueError("Cookie value must not contain newline characters")
    if not cleaned.isascii() or not cleaned.isprintable():
        raise ValueError("Cookie value must be printable ASCII")
    if len(cleaned.encode("ascii")) > _MAX_COOKIE_BYTES:
        raise ValueError(f"Cookie value exceeds {_MAX_COOKIE_BYTES} bytes")
    return cleaned


@dataclass(frozen=True, slots=True)
class CookieSummary:
    host: str
    cookie_length: int
    updated_at: datetime | None


class ScriptCookieStore:
    """Read metadata and atomically update the broker's readonly-cookies.json file."""

    def __init__(self, path: Path, *, owner_uid: int = 10001, owner_gid: int = 10001) -> None:
        self._path = path
        self._owner_uid = owner_uid
        self._owner_gid = owner_gid

    def _read_raw(self) -> tuple[dict[str, str], datetime | None]:
        if not self._path.exists():
            return {}, None
        stat = self._path.stat()
        updated_at = datetime.fromtimestamp(stat.st_mtime, tz=UTC)
        with self._path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            raise ValueError("Broker cookie file exceeds 64 KiB limit")
        data = json.loads(raw)
        if not isinstance(data, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in data.items()):
            raise ValueError("Broker cookie file has invalid format")
        return {k: v for k, v in data.items()}, updated_at

    def _write_atomic(self, data: dict[str, str]) -> datetime:
        payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(payload) > _MAX_FILE_BYTES:
            raise ValueError("Total broker cookie file exceeds 64 KiB limit")
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
        if os.geteuid() == 0:
            os.chown(parent, self._owner_uid, self._owner_gid)
        fd, tmp_name = tempfile.mkstemp(prefix=".readonly-cookies-", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            if os.geteuid() == 0:
                os.chown(tmp_path, self._owner_uid, self._owner_gid)
            os.replace(tmp_path, self._path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return datetime.fromtimestamp(self._path.stat().st_mtime, tz=UTC)

    def list_hosts(self) -> list[CookieSummary]:
        data, updated_at = self._read_raw()
        return [
            CookieSummary(host=host, cookie_length=len(val), updated_at=updated_at)
            for host, val in sorted(data.items())
        ]

    def set_cookie(self, host: str, cookie: str) -> CookieSummary:
        norm_host = normalize_cookie_host(host)
        clean_cookie = validate_cookie_value(cookie)
        data, _ = self._read_raw()
        data[norm_host] = clean_cookie
        updated_at = self._write_atomic(data)
        return CookieSummary(host=norm_host, cookie_length=len(clean_cookie), updated_at=updated_at)

    def delete_cookie(self, host: str) -> bool:
        norm_host = normalize_cookie_host(host)
        data, _ = self._read_raw()
        if norm_host not in data:
            return False
        del data[norm_host]
        self._write_atomic(data)
        return True
