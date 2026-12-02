from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from typing import Any, Protocol
from uuid import UUID, uuid4


@dataclass(slots=True, frozen=True)
class FindingEventDTO:
    """Strictly redacted DTO — never contains plaintext or encrypted passwords."""

    id: UUID
    account_id: UUID
    run_id: UUID | None
    domain: str
    login_host: str | None
    source_url: str | None
    username: str
    email_domain: str
    identity_class: str
    password_status: str
    password_length: int
    password_masked: str
    hibp_pwned_count: int | None
    occurred_date: date | None
    retrieved_at: datetime
    source_label: str
    raw_source_file: str | None
    verification_status: str
    severity: str
    admin_notes: str | None


@dataclass(slots=True, frozen=True)
class RunEventDTO:
    run_id: UUID
    source_name: str
    status: str
    metrics: dict[str, Any]
    error_summary: str | None = None


def _iso(val: date | datetime | None) -> str | None:
    return val.isoformat() if val is not None else None


class EventMapper(Protocol):
    def map_finding(self, event_type: str, dto: FindingEventDTO) -> dict[str, Any]: ...
    def map_run(self, dto: RunEventDTO) -> dict[str, Any]: ...


class DwmonEventMapper:
    """Default versioned dwmon JSON schema (v1.0)."""

    def map_finding(self, event_type: str, dto: FindingEventDTO) -> dict[str, Any]:
        raw = asdict(dto)
        raw["id"] = str(dto.id)
        raw["account_id"] = str(dto.account_id)
        raw["run_id"] = str(dto.run_id) if dto.run_id else None
        raw["occurred_date"] = _iso(dto.occurred_date)
        raw["retrieved_at"] = dto.retrieved_at.isoformat()
        return {
            "event_id": str(uuid4()),
            "event_type": event_type,
            "schema_version": "1.0",
            "timestamp": datetime.now(UTC).isoformat(),
            "run_id": raw.pop("run_id"),
            "finding": raw,
        }

    def map_run(self, dto: RunEventDTO) -> dict[str, Any]:
        return {
            "event_id": str(uuid4()),
            "event_type": "dwmon.run.completed",
            "schema_version": "1.0",
            "timestamp": datetime.now(UTC).isoformat(),
            "run_id": str(dto.run_id),
            "source_name": dto.source_name,
            "status": dto.status,
            "metrics": dto.metrics,
            "error_summary": dto.error_summary,
        }


class EcsEventMapper:
    """Elastic Common Schema (ECS 8.11) mapper for SIEM ingestion."""

    def map_finding(self, event_type: str, dto: FindingEventDTO) -> dict[str, Any]:
        return {
            "@timestamp": dto.retrieved_at.isoformat(),
            "ecs": {"version": "8.11"},
            "event": {
                "kind": "alert",
                "category": ["threat", "authentication"],
                "type": ["info"],
                "action": event_type,
            },
            "user": {"name": dto.username, "email": dto.username if "@" in dto.username else None, "domain": dto.email_domain},
            "url": {"domain": dto.domain, "full": dto.source_url},
            "dwmon": {
                "finding_id": str(dto.id),
                "identity_class": dto.identity_class,
                "password_status": dto.password_status,
                "password_length": dto.password_length,
                "password_masked": dto.password_masked,
                "hibp_pwned_count": dto.hibp_pwned_count,
                "severity": dto.severity,
                "verification_status": dto.verification_status,
                "source_label": dto.source_label,
            },
        }

    def map_run(self, dto: RunEventDTO) -> dict[str, Any]:
        return {
            "@timestamp": datetime.now(UTC).isoformat(),
            "ecs": {"version": "8.11"},
            "event": {"kind": "event", "action": "dwmon.run.completed", "outcome": dto.status},
            "dwmon": {"run_id": str(dto.run_id), "source_name": dto.source_name, "metrics": dto.metrics},
        }


class OcsfEventMapper:
    """OCSF Detection Finding (class_uid 2004) mapper."""

    def map_finding(self, event_type: str, dto: FindingEventDTO) -> dict[str, Any]:
        sev_map = {"p1_confirmed": 5, "p1_candidate": 4, "p2": 3, "p3": 2, "info": 1}
        return {
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_name": event_type,
            "time": int(dto.retrieved_at.timestamp() * 1000),
            "severity_id": sev_map.get(dto.severity, 1),
            "finding_info": {
                "uid": str(dto.id),
                "title": f"Exposed credential for {dto.username} on {dto.domain}",
            },
            "actor": {"user": {"name": dto.username, "email_addr": dto.username if "@" in dto.username else None}},
            "unmapped": {
                "identity_class": dto.identity_class,
                "password_status": dto.password_status,
                "password_length": dto.password_length,
                "password_masked": dto.password_masked,
                "hibp_pwned_count": dto.hibp_pwned_count,
                "source_label": dto.source_label,
                "verification_status": dto.verification_status,
            },
        }

    def map_run(self, dto: RunEventDTO) -> dict[str, Any]:
        return DwmonEventMapper().map_run(dto)


_MAPPERS: dict[str, EventMapper] = {
    "dwmon": DwmonEventMapper(),
    "ecs": EcsEventMapper(),
    "ocsf": OcsfEventMapper(),
}


def get_event_mapper(schema_name: str | None) -> EventMapper:
    return _MAPPERS.get((schema_name or "dwmon").lower(), _MAPPERS["dwmon"])
