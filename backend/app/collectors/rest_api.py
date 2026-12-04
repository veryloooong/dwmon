import json
import re
from datetime import UTC, date, datetime
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, field_validator

from app.collectors.base import CollectionScope, CollectorResult, RawObservation
from app.domain.enums import SourceKind

_PATH = re.compile(r"[^.\s]+(?:\.[^.\s]+)*")
_TEXT_LIMITS = {
    "domain": 255, "username": 254, "password": 512, "login_host": 255,
    "source_url": 2048, "breach_name": 255, "victim_hash": 128, "external_record_id": 128,
}
_DATE_FIELDS = {"occurred_date": date.fromisoformat, "discovered_at": datetime.fromisoformat}
_SUPPORTED_FIELDS = _TEXT_LIMITS.keys() | _DATE_FIELDS.keys()
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class RestSourceConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    url: str
    records_path: str
    fields: dict[str, str]

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        try:
            parsed = httpx.URL(value)
        except (ValueError, httpx.InvalidURL):
            raise ValueError("Expected an HTTP(S) source URL") from None
        if parsed.scheme not in {"http", "https"} or not parsed.host or parsed.userinfo:
            raise ValueError("Expected an HTTP(S) source URL without embedded credentials")
        return value

    @field_validator("records_path")
    @classmethod
    def validate_records_path(cls, value: str) -> str:
        if not _PATH.fullmatch(value):
            raise ValueError("Expected a dotted JSON records path")
        return value

    @field_validator("fields")
    @classmethod
    def validate_fields(cls, value: dict[str, str]) -> dict[str, str]:
        if not {"domain", "username"} <= value.keys() or value.keys() - _SUPPORTED_FIELDS:
            raise ValueError("Map domain and username using supported observation fields")
        if any(not _PATH.fullmatch(path) for path in value.values()):
            raise ValueError("Expected dotted JSON field paths")
        return value


def _read_path(value: Any, path: str) -> Any:
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


class RestApiCollector:
    kind = SourceKind.REST_API.value

    async def collect(
        self, config: dict[str, Any], checkpoint: dict[str, Any], dry_run: bool = False, *, scope: CollectionScope,
    ) -> CollectorResult:
        try:
            source = RestSourceConfig.model_validate(config)
        except ValueError:
            raise ValueError("Invalid REST source configuration") from None

        body = bytearray()
        try:
            async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
                async with client.stream("GET", source.url, headers={"Accept": "application/json"}) as response:
                    if response.is_error or response.is_redirect:
                        raise RuntimeError(f"REST source returned HTTP {response.status_code}")
                    async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                        if len(body) + len(chunk) > _MAX_RESPONSE_BYTES:
                            raise RuntimeError("REST source response exceeds 8 MiB")
                        body.extend(chunk)
        except httpx.HTTPError:
            raise RuntimeError("REST source request failed") from None

        try:
            records = _read_path(json.loads(body), source.records_path)
        except (ValueError, RecursionError):
            raise ValueError("REST source returned invalid JSON") from None
        if not isinstance(records, list):
            raise ValueError("REST records path must resolve to an array")

        observations = []
        for record in records:
            values = {name: _read_path(record, path) for name, path in source.fields.items()}
            mapped: dict[str, Any] = {
                name: value for name, value in values.items()
                if isinstance(value, str) and name in _TEXT_LIMITS and 0 < len(value) <= _TEXT_LIMITS[name]
            }
            if not mapped.get("domain", "").strip() or not mapped.get("username", "").strip():
                continue
            for name, parse in _DATE_FIELDS.items():
                if isinstance(value := values.get(name), str):
                    try:
                        parsed = parse(value)
                        if isinstance(parsed, datetime) and parsed.tzinfo is None:
                            parsed = parsed.replace(tzinfo=UTC)
                        mapped[name] = parsed
                    except ValueError:
                        continue
            mapped.setdefault("password", "")
            observations.append(RawObservation(source_label="REST API", **mapped))

        return CollectorResult(
            observations=observations,
            updated_checkpoint=None if dry_run else {
                **checkpoint, "last_run": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
            },
            logs=[f"REST source records={len(records)} observations={len(observations)}"],
            metrics={"observations": len(observations)},
        )
