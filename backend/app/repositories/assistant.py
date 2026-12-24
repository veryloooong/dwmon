import json
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    Account,
    AssistantHistory,
    AuditEvent,
    CollectorScript,
    Finding,
    Notification,
    NotificationRead,
    PipelineRun,
    RunStage,
    ScopeRule,
    Source,
    User,
)
from app.domain.enums import SEVERITY_ORDER, IdentityClass, Severity
from app.enrichers.quota import QuotaGuard
from app.security.crypto import FernetPasswordCipher
from app.security.secret_filter import contains_secret

_COMPANY_IDENTITY_CLASSES: tuple[str, ...] = (
    IdentityClass.COMPANY_EMAIL.value,
    IdentityClass.COMPANY_LOCAL.value,
    IdentityClass.TENANT_VARIANT.value,
)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _contains_ci(col: Any, needle: str):
    return col.ilike(f"%{_escape_like(needle.lower())}%", escape="\\")


def _safe_error_summary(raw: str | None) -> str | None:
    if not raw:
        return None
    if contains_secret(raw):
        return "[redacted]"
    return raw[:200]


def _numeric_metrics(metrics: dict | None) -> dict[str, int | float | bool]:
    """Return only scalar numeric/bool counters; omit strings, samples, and untrusted payloads."""
    if not isinstance(metrics, dict):
        return {}
    return {
        str(k): v
        for k, v in metrics.items()
        if isinstance(v, (int, float, bool))
    }


class AssistantReads(Protocol):
    async def summary(self) -> dict: ...
    async def scope_rules(self) -> dict: ...
    async def sources(self, enabled_only: bool, kind: str | None, limit: int) -> list[dict]: ...
    async def findings_breakdown(self, since_hours: int | None) -> dict: ...
    async def findings_trend(
        self,
        days: int,
        bucket: str,
        severity: str | None,
        identity_class: str | None,
    ) -> dict: ...
    async def findings(
        self,
        username: str | None,
        domain: str | None,
        search: str | None,
        severity: str | None,
        verification_status: str | None,
        identity_class: str | None,
        password_status: str | None,
        hibp_pwned_only: bool,
        source_label: str | None,
        since_hours: int | None,
        limit: int,
    ) -> dict: ...
    async def accounts(
        self,
        search: str | None,
        email_domain: str | None,
        min_severity: str | None,
        identity_class: str | None,
        limit: int,
    ) -> dict: ...
    async def account_detail(
        self,
        account_id: UUID | None,
        username: str | None,
        findings_limit: int,
    ) -> dict: ...
    async def runs(self, source_id: UUID | None, status: str | None, limit: int) -> list[dict]: ...
    async def run_stages(self, run_id: UUID) -> dict: ...
    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]: ...
    async def notifications(self, unread_only: bool, level: str | None, limit: int) -> list[dict]: ...
    async def audit_activity(
        self,
        action_prefix: str | None,
        target_type: str | None,
        since_hours: int | None,
        limit: int,
    ) -> list[dict]: ...
    async def collector_scripts(self, status: str | None, limit: int) -> list[dict]: ...


class SqlAlchemyAssistantReads:
    """Project only approved columns. Never load raw findings, secrets, or run logs."""

    def __init__(self, session: AsyncSession, user_id: UUID | None = None):
        self.session = session
        self.user_id = user_id

    async def summary(self) -> dict:
        now = datetime.now(UTC)
        cutoff_24h = now - timedelta(hours=24)
        cutoff_7d = now - timedelta(days=7)
        if self.user_id is not None:
            unread_filter = ~select(NotificationRead.notification_id).where(
                NotificationRead.notification_id == Notification.id,
                NotificationRead.user_id == self.user_id,
            ).exists()
        else:
            unread_filter = Notification.read.is_(False)

        counts = select(
            select(func.count(Finding.id)).where(Finding.deleted_at.is_(None)).scalar_subquery(),
            select(func.count(PipelineRun.id)).where(PipelineRun.status == "running").scalar_subquery(),
            select(func.count(Source.id)).where(Source.enabled.is_(True)).scalar_subquery(),
            select(func.count(Account.id)).where(Account.finding_count > 0).scalar_subquery(),
            select(func.count(Account.id))
            .where(Account.finding_count > 0, Account.identity_class.in_(_COMPANY_IDENTITY_CLASSES))
            .scalar_subquery(),
            select(func.count(Finding.id))
            .where(Finding.deleted_at.is_(None), Finding.verification_status == "unverified")
            .scalar_subquery(),
            select(func.count(Finding.id))
            .where(Finding.deleted_at.is_(None), Finding.severity == Severity.P1_CONFIRMED.value)
            .scalar_subquery(),
            select(func.count(Finding.id))
            .where(Finding.deleted_at.is_(None), Finding.severity == Severity.P1_CANDIDATE.value)
            .scalar_subquery(),
            select(func.count(Finding.id))
            .where(Finding.deleted_at.is_(None), Finding.retrieved_at >= cutoff_24h)
            .scalar_subquery(),
            select(func.count(Finding.id))
            .where(Finding.deleted_at.is_(None), Finding.retrieved_at >= cutoff_7d)
            .scalar_subquery(),
            select(func.count(Source.id)).scalar_subquery(),
            select(func.count(PipelineRun.id))
            .where(PipelineRun.status == "failed", PipelineRun.started_at >= cutoff_24h)
            .scalar_subquery(),
            select(func.count(Notification.id)).where(unread_filter).scalar_subquery(),
        )
        (
            findings,
            running,
            enabled,
            unique_accounts,
            company_accounts,
            unverified,
            p1_confirmed,
            p1_candidate,
            new_24h,
            new_7d,
            total_sources,
            failed_runs_24h,
            unread_notifications,
        ) = (await self.session.execute(counts)).one()
        scope_domains = await self.session.scalar(select(ScopeRule.company_domains).where(ScopeRule.id == 1))
        return {
            "findings_total": int(findings or 0),
            "running_jobs": int(running or 0),
            "enabled_sources": int(enabled or 0),
            "unique_accounts_total": int(unique_accounts or 0),
            "company_accounts_total": int(company_accounts or 0),
            "unverified_findings": int(unverified or 0),
            "p1_confirmed_findings": int(p1_confirmed or 0),
            "p1_candidate_findings": int(p1_candidate or 0),
            "new_findings_24h": int(new_24h or 0),
            "new_findings_7d": int(new_7d or 0),
            "total_sources": int(total_sources or 0),
            "failed_runs_24h": int(failed_runs_24h or 0),
            "unread_notifications": int(unread_notifications or 0),
            "scope_domains_count": len(scope_domains) if isinstance(scope_domains, list) else 0,
        }

    async def scope_rules(self) -> dict:
        row = await self.session.get(ScopeRule, 1)
        if row is None:
            return {
                "company_domains": [],
                "exclusion_patterns": [],
                "artifact_retention_max_mb": None,
                "artifact_retention_ttl_days": None,
                "output_settings": {},
                "updated_at": None,
            }
        raw_out = row.output_settings if isinstance(row.output_settings, dict) else {}
        safe_out = {
            k: raw_out[k]
            for k in ("redis_streams_enabled", "webhook_enabled", "event_schema")
            if k in raw_out
        }
        return {
            "company_domains": list(row.company_domains or []),
            "exclusion_patterns": list(row.exclusion_patterns or []),
            "artifact_retention_max_mb": row.artifact_retention_max_mb,
            "artifact_retention_ttl_days": row.artifact_retention_ttl_days,
            "output_settings": safe_out,
            "updated_at": row.updated_at,
        }

    async def has_matching_password_prefix(self, prefixes: set[str]) -> bool:
        if not prefixes:
            return False
        hit = await self.session.scalar(
            select(Finding.id).where(Finding.password_sha256_prefix.in_(prefixes)).limit(1)
        )
        return hit is not None

    async def sources(self, enabled_only: bool, kind: str | None, limit: int) -> list[dict]:
        stmt = select(
            Source.id,
            Source.name,
            Source.kind,
            Source.enabled,
            Source.cron_expr,
            Source.catch_up,
            Source.checkpoint,
            Source.updated_at,
        )
        if enabled_only:
            stmt = stmt.where(Source.enabled.is_(True))
        if kind:
            stmt = stmt.where(Source.kind == kind)
        rows = await self.session.execute(stmt.order_by(Source.name).limit(limit))
        items: list[dict] = []
        for sid, name, skind, enabled, cron_expr, catch_up, checkpoint, updated_at in rows:
            cp = checkpoint if isinstance(checkpoint, dict) else {}
            seen_count = sum(
                len(cp[key]) for key in ("seen", "seen_ids") if isinstance(cp.get(key), list)
            )
            raw_last_run = cp.get("last_run")
            items.append({
                "id": sid,
                "name": name,
                "kind": skind,
                "enabled": enabled,
                "cron_expr": cron_expr,
                "catch_up": catch_up,
                "last_run": raw_last_run if isinstance(raw_last_run, str) else None,
                "seen_count": seen_count,
                "updated_at": updated_at,
            })
        return items

    async def findings_breakdown(self, since_hours: int | None) -> dict:
        now = datetime.now(UTC)
        base_conds = [Finding.deleted_at.is_(None)]
        if since_hours is not None:
            base_conds.append(Finding.retrieved_at >= now - timedelta(hours=since_hours))

        total = int((await self.session.scalar(select(func.count(Finding.id)).where(*base_conds))) or 0)
        unique_accounts = int(
            (await self.session.scalar(select(func.count(func.distinct(Finding.account_id))).where(*base_conds))) or 0
        )
        new_24h = int(
            (
                await self.session.scalar(
                    select(func.count(Finding.id)).where(
                        Finding.deleted_at.is_(None),
                        Finding.retrieved_at >= now - timedelta(hours=24),
                    )
                )
            )
            or 0
        )
        new_7d = int(
            (
                await self.session.scalar(
                    select(func.count(Finding.id)).where(
                        Finding.deleted_at.is_(None),
                        Finding.retrieved_at >= now - timedelta(days=7),
                    )
                )
            )
            or 0
        )

        async def _grouped(col) -> dict[str, int]:
            rows = await self.session.execute(
                select(col, func.count(Finding.id)).where(*base_conds).group_by(col)
            )
            return {str(key): int(cnt) for key, cnt in rows}

        src_rows = await self.session.execute(
            select(Finding.source_label, func.count(Finding.id).label("cnt"))
            .where(*base_conds)
            .group_by(Finding.source_label)
            .order_by(func.count(Finding.id).desc(), Finding.source_label)
            .limit(15)
        )
        dom_rows = await self.session.execute(
            select(Finding.domain, func.count(Finding.id).label("cnt"))
            .where(*base_conds)
            .group_by(Finding.domain)
            .order_by(func.count(Finding.id).desc(), Finding.domain)
            .limit(15)
        )
        return {
            "total": total,
            "unique_accounts": unique_accounts,
            "new_24h": new_24h,
            "new_7d": new_7d,
            "by_severity": await _grouped(Finding.severity),
            "by_verification_status": await _grouped(Finding.verification_status),
            "by_identity_class": await _grouped(Finding.identity_class),
            "by_password_status": await _grouped(Finding.password_status),
            "top_sources": [{"source_label": label, "count": int(cnt)} for label, cnt in src_rows],
            "top_domains": [{"domain": dom, "count": int(cnt)} for dom, cnt in dom_rows],
        }

    async def findings_trend(
        self,
        days: int,
        bucket: str,
        severity: str | None,
        identity_class: str | None,
    ) -> dict:
        cutoff = datetime.now(UTC) - timedelta(days=days)
        conds = [Finding.deleted_at.is_(None), Finding.retrieved_at >= cutoff]
        if severity:
            conds.append(Finding.severity == severity)
        if identity_class:
            conds.append(Finding.identity_class == identity_class)
        rows = await self.session.execute(select(Finding.retrieved_at, Finding.account_id).where(*conds))
        buckets: dict[str, dict[str, Any]] = {}
        for retrieved_at, account_id in rows:
            if retrieved_at is None:
                continue
            dt = retrieved_at.replace(tzinfo=UTC) if retrieved_at.tzinfo is None else retrieved_at.astimezone(UTC)
            day = dt.date()
            if bucket == "week":
                day = day - timedelta(days=day.weekday())
            key = day.isoformat()
            entry = buckets.setdefault(key, {"findings": 0, "accounts": set()})
            entry["findings"] += 1
            entry["accounts"].add(account_id)
        series = [
            {"period": period, "findings": data["findings"], "unique_accounts": len(data["accounts"])}
            for period, data in sorted(buckets.items())
        ]
        return {"bucket": bucket, "days": days, "series": series}

    async def findings(
        self,
        username: str | None,
        domain: str | None,
        search: str | None,
        severity: str | None,
        verification_status: str | None,
        identity_class: str | None,
        password_status: str | None,
        hibp_pwned_only: bool,
        source_label: str | None,
        since_hours: int | None,
        limit: int,
        *,
        offset: int = 0,
        exact_source_label: bool = False,
    ) -> dict:
        conds = [Finding.deleted_at.is_(None)]
        if username:
            conds.append(_contains_ci(Finding.username_lower, username))
        if domain:
            conds.append(_contains_ci(Finding.domain, domain))
        if search:
            conds.append(
                or_(
                    _contains_ci(Finding.username_lower, search),
                    _contains_ci(Finding.domain, search),
                    _contains_ci(Finding.email_domain, search),
                    _contains_ci(Finding.source_label, search),
                    _contains_ci(Finding.breach_name, search),
                )
            )
        if severity:
            conds.append(Finding.severity == severity)
        if verification_status:
            conds.append(Finding.verification_status == verification_status)
        if identity_class:
            conds.append(Finding.identity_class == identity_class)
        if password_status:
            conds.append(Finding.password_status == password_status)
        if hibp_pwned_only:
            conds.append(Finding.hibp_pwned_count.is_not(None), Finding.hibp_pwned_count > 0)
        if source_label:
            conds.append(
                Finding.source_label == source_label
                if exact_source_label
                else _contains_ci(Finding.source_label, source_label)
            )
        if since_hours is not None:
            conds.append(Finding.retrieved_at >= datetime.now(UTC) - timedelta(hours=since_hours))

        total_matching = int((await self.session.scalar(select(func.count(Finding.id)).where(*conds))) or 0)
        stmt = (
            select(
                Finding.id,
                Finding.username,
                Finding.domain,
                Finding.login_host,
                Finding.email_domain,
                Finding.password_status,
                Finding.password_masked,
                Finding.severity,
                Finding.verification_status,
                Finding.identity_class,
                Finding.source_label,
                Finding.breach_name,
                Finding.hibp_pwned_count,
                Finding.occurred_date,
                Finding.retrieved_at,
            )
            .where(*conds)
            .order_by(Finding.retrieved_at.desc(), Finding.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = await self.session.execute(stmt)
        return {"total_matching": total_matching, "findings": [dict(row) for row in rows.mappings()]}

    async def accounts(
        self,
        search: str | None,
        email_domain: str | None,
        min_severity: str | None,
        identity_class: str | None,
        limit: int,
        *,
        offset: int = 0,
        include_zero_findings: bool = False,
        order_by: str = "last_seen",
    ) -> dict:
        conds = [] if include_zero_findings else [Account.finding_count > 0]
        if search:
            conds.append(
                or_(
                    _contains_ci(Account.username_lower, search),
                    _contains_ci(Account.email_domain, search),
                )
            )
        if email_domain:
            conds.append(_contains_ci(Account.email_domain, email_domain))
        if min_severity and min_severity in SEVERITY_ORDER:
            eligible = SEVERITY_ORDER[: SEVERITY_ORDER.index(min_severity) + 1]
            conds.append(Account.highest_severity.in_(eligible))
        if identity_class:
            conds.append(Account.identity_class == identity_class)

        total_matching = int((await self.session.scalar(select(func.count(Account.id)).where(*conds))) or 0)
        ordering = (
            (Account.finding_count.desc(), Account.last_seen_at.desc(), Account.id.desc())
            if order_by == "finding_count"
            else (Account.last_seen_at.desc(), Account.finding_count.desc(), Account.id.desc())
        )
        stmt = (
            select(
                Account.id,
                Account.display_username.label("username"),
                Account.email_domain,
                Account.identity_class,
                Account.finding_count,
                Account.highest_severity,
                Account.first_seen_at,
                Account.last_seen_at,
            )
            .where(*conds)
            .order_by(*ordering)
            .limit(limit)
            .offset(offset)
        )
        rows = await self.session.execute(stmt)
        return {"total_matching": total_matching, "accounts": [dict(row) for row in rows.mappings()]}

    async def account_detail(
        self,
        account_id: UUID | None,
        username: str | None,
        findings_limit: int,
    ) -> dict:
        account_row = None
        if account_id is not None:
            account_row = (
                await self.session.execute(
                    select(
                        Account.id,
                        Account.display_username.label("username"),
                        Account.email_domain,
                        Account.identity_class,
                        Account.finding_count,
                        Account.highest_severity,
                        Account.first_seen_at,
                        Account.last_seen_at,
                    ).where(Account.id == account_id)
                )
            ).mappings().first()
        elif username:
            needle = username.lower()
            account_row = (
                await self.session.execute(
                    select(
                        Account.id,
                        Account.display_username.label("username"),
                        Account.email_domain,
                        Account.identity_class,
                        Account.finding_count,
                        Account.highest_severity,
                        Account.first_seen_at,
                        Account.last_seen_at,
                    ).where(Account.username_lower == needle)
                )
            ).mappings().first()
            if account_row is None:
                account_row = (
                    await self.session.execute(
                        select(
                            Account.id,
                            Account.display_username.label("username"),
                            Account.email_domain,
                            Account.identity_class,
                            Account.finding_count,
                            Account.highest_severity,
                            Account.first_seen_at,
                            Account.last_seen_at,
                        )
                        .where(_contains_ci(Account.username_lower, needle))
                        .order_by(Account.finding_count.desc(), Account.last_seen_at.desc())
                        .limit(1)
                    )
                ).mappings().first()
        if account_row is None:
            return {"found": False}

        aid = account_row["id"]
        base_conds = [Finding.account_id == aid, Finding.deleted_at.is_(None)]

        async def _grouped(col) -> dict[str, int]:
            rows = await self.session.execute(
                select(col, func.count(Finding.id)).where(*base_conds).group_by(col)
            )
            return {str(key): int(cnt) for key, cnt in rows}

        distinct_domains = list(
            (
                await self.session.scalars(
                    select(Finding.domain).where(*base_conds).distinct().order_by(Finding.domain).limit(50)
                )
            ).all()
        )
        distinct_sources = list(
            (
                await self.session.scalars(
                    select(Finding.source_label)
                    .where(*base_conds)
                    .distinct()
                    .order_by(Finding.source_label)
                    .limit(50)
                )
            ).all()
        )
        recent_rows = await self.session.execute(
            select(
                Finding.id,
                Finding.username,
                Finding.domain,
                Finding.email_domain,
                Finding.password_status,
                Finding.password_masked,
                Finding.severity,
                Finding.verification_status,
                Finding.identity_class,
                Finding.source_label,
                Finding.breach_name,
                Finding.hibp_pwned_count,
                Finding.occurred_date,
                Finding.retrieved_at,
            )
            .where(*base_conds)
            .order_by(Finding.retrieved_at.desc())
            .limit(findings_limit)
        )
        return {
            "found": True,
            "account": dict(account_row),
            "distinct_domains": distinct_domains,
            "distinct_sources": distinct_sources,
            "by_severity": await _grouped(Finding.severity),
            "by_verification_status": await _grouped(Finding.verification_status),
            "by_password_status": await _grouped(Finding.password_status),
            "recent_findings": [dict(row) for row in recent_rows.mappings()],
        }

    async def runs(self, source_id: UUID | None, status: str | None, limit: int) -> list[dict]:
        stmt = (
            select(
                PipelineRun.id,
                PipelineRun.source_id,
                Source.name.label("source_name"),
                PipelineRun.trigger,
                PipelineRun.status,
                PipelineRun.started_at,
                PipelineRun.finished_at,
                PipelineRun.metrics,
                PipelineRun.error_summary,
            )
            .outerjoin(Source, Source.id == PipelineRun.source_id)
        )
        if source_id:
            stmt = stmt.where(PipelineRun.source_id == source_id)
        if status:
            stmt = stmt.where(PipelineRun.status == status)
        rows = await self.session.execute(stmt.order_by(PipelineRun.started_at.desc()).limit(limit))
        return [
            {
                "id": row["id"],
                "source_id": row["source_id"],
                "source_name": row["source_name"],
                "trigger": row["trigger"],
                "status": row["status"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "metrics": _numeric_metrics(row["metrics"]),
                "error_summary": _safe_error_summary(row["error_summary"]),
            }
            for row in rows.mappings()
        ]

    async def run_stages(self, run_id: UUID) -> dict:
        run_error = await self.session.scalar(
            select(PipelineRun.error_summary).where(PipelineRun.id == run_id)
        )
        stmt = (
            select(
                RunStage.stage,
                RunStage.status,
                RunStage.started_at,
                RunStage.finished_at,
                RunStage.metrics,
            )
            .where(RunStage.run_id == run_id)
            .order_by(RunStage.started_at.asc().nulls_last(), RunStage.id.asc())
        )
        rows = await self.session.execute(stmt)
        return {
            "error_summary": _safe_error_summary(run_error),
            "stages": [
                {
                    "stage": row["stage"],
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "finished_at": row["finished_at"],
                    "metrics": _numeric_metrics(row["metrics"]),
                }
                for row in rows.mappings()
            ],
        }

    async def quotas(self, source_id: UUID | None, limit: int) -> list[dict]:
        stmt = select(Source.id, Source.name, Source.quota_state)
        if source_id:
            stmt = stmt.where(Source.id == source_id)
        rows = await self.session.execute(stmt.order_by(Source.name, Source.id).limit(limit))
        now = datetime.now(UTC)
        return [
            {
                "source_id": sid,
                "source_name": sname,
                "limit": state.get("limit"),
                "used": state.get("used", 0),
                "blocked": QuotaGuard(state).is_blocked(now),
            }
            for sid, sname, state in rows
        ]

    async def notifications(self, unread_only: bool, level: str | None, limit: int) -> list[dict]:
        if self.user_id is not None:
            is_read = (
                select(NotificationRead.notification_id)
                .where(
                    NotificationRead.notification_id == Notification.id,
                    NotificationRead.user_id == self.user_id,
                )
                .exists()
            )
        else:
            is_read = Notification.read
        stmt = select(
            Notification.id,
            Notification.level,
            Notification.title,
            Notification.run_id,
            Notification.finding_id,
            Notification.created_at,
            is_read.label("read"),
        )
        if unread_only:
            stmt = stmt.where(~is_read)
        if level:
            stmt = stmt.where(Notification.level == level)
        rows = await self.session.execute(
            stmt.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit)
        )
        return [
            {
                "id": row["id"],
                "level": row["level"],
                "title": row["title"],
                "run_id": row["run_id"],
                "finding_id": row["finding_id"],
                "created_at": row["created_at"],
                "read": bool(row["read"]),
            }
            for row in rows.mappings()
        ]

    async def audit_activity(
        self,
        action_prefix: str | None,
        target_type: str | None,
        since_hours: int | None,
        limit: int,
    ) -> list[dict]:
        stmt = select(
            AuditEvent.id,
            AuditEvent.actor,
            AuditEvent.action,
            AuditEvent.target_type,
            AuditEvent.target_id,
            AuditEvent.created_at,
            AuditEvent.diff,
        )
        if action_prefix:
            stmt = stmt.where(AuditEvent.action.ilike(f"{_escape_like(action_prefix)}%", escape="\\"))
        if target_type:
            stmt = stmt.where(AuditEvent.target_type == target_type)
        if since_hours is not None:
            stmt = stmt.where(AuditEvent.created_at >= datetime.now(UTC) - timedelta(hours=since_hours))
        rows = await self.session.execute(
            stmt.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(limit)
        )
        return [
            {
                "id": row["id"],
                "actor": row["actor"],
                "action": row["action"],
                "target_type": row["target_type"],
                "target_id": row["target_id"],
                "created_at": row["created_at"],
                "changed_keys": sorted(str(k) for k in row["diff"].keys()) if isinstance(row["diff"], dict) else [],
            }
            for row in rows.mappings()
        ]

    async def collector_scripts(self, status: str | None, limit: int) -> list[dict]:
        stmt = select(
            CollectorScript.id,
            CollectorScript.name,
            CollectorScript.status,
            CollectorScript.sha256,
            CollectorScript.policy,
            CollectorScript.created_at,
        )
        if status:
            stmt = stmt.where(CollectorScript.status == status)
        rows = await self.session.execute(
            stmt.order_by(CollectorScript.created_at.desc(), CollectorScript.id.desc()).limit(limit)
        )
        items: list[dict] = []
        for sid, name, st, sha256, policy, created_at in rows:
            pol = policy if isinstance(policy, dict) else {}
            raw_domains = pol.get("allowed_domains", [])
            items.append({
                "id": sid,
                "name": name,
                "status": st,
                "sha256_prefix": (sha256 or "")[:12],
                "allowed_domains": list(raw_domains) if isinstance(raw_domains, list) else [],
                "timeout_seconds": pol.get("timeout_seconds"),
                "created_at": created_at,
            })
        return items


class Conversations:
    def __init__(self, session: AsyncSession, cipher: FernetPasswordCipher, user_id: UUID):
        self.session = session
        self.cipher = cipher
        self.user_id = user_id

    async def _load_raw(self) -> tuple[list[dict], str | None, str | None]:
        row = await self.session.get(AssistantHistory, self.user_id)
        if not row:
            return [], None, None
        parsed = json.loads(self.cipher.decrypt_bytes(row.exchanges))
        if isinstance(parsed, list):
            return parsed, None, None
        if isinstance(parsed, dict):
            exchanges = parsed.get("exchanges")
            sid = parsed.get("session_id")
            rev = parsed.get("revision")
            return (
                exchanges if isinstance(exchanges, list) else [],
                sid if isinstance(sid, str) and sid else None,
                rev if isinstance(rev, str) and rev else None,
            )
        return [], None, None

    async def load(self) -> list[dict]:
        exchanges, _, _ = await self._load_raw()
        return exchanges

    async def load_with_session(self, revision: UUID) -> tuple[list[dict], str]:
        exchanges, stored_sid, stored_rev = await self._load_raw()
        if not stored_sid or stored_rev != str(revision):
            return exchanges, str(uuid4())
        return exchanges, stored_sid

    async def append(
        self, revision: UUID, message: str, reply: str, *, session_id: str | None = None
    ) -> None:
        await self.lock()
        history, stored_sid, stored_rev = await self._load_raw()
        active_sid = (
            session_id
            or (stored_sid if stored_sid and stored_rev == str(revision) else str(uuid4()))
        )
        history.append({"revision": str(revision), "message": message, "reply": reply})
        payload = {
            "session_id": active_sid,
            "revision": str(revision),
            "exchanges": history[-50:],
        }
        data = self.cipher.encrypt_bytes(json.dumps(payload, ensure_ascii=False).encode())
        await self.session.merge(AssistantHistory(user_id=self.user_id, exchanges=data))

    async def clear(self) -> None:
        await self.lock()
        row = await self.session.get(AssistantHistory, self.user_id)
        if row:
            await self.session.delete(row)

    async def lock(self) -> None:
        await self.session.execute(select(User.id).where(User.id == self.user_id).with_for_update())

    async def tokens_used_24h(self) -> int:
        rows = (
            await self.session.execute(
                select(AuditEvent.diff).where(
                    AuditEvent.target_id == self.user_id,
                    AuditEvent.action == "assistant.usage",
                    AuditEvent.created_at >= datetime.now(UTC) - timedelta(hours=24),
                )
            )
        ).scalars().all()
        total = 0
        for diff in rows:
            if isinstance(diff, dict) and isinstance(diff.get("tokens"), int):
                total += max(0, diff["tokens"])
        return total

    async def admit(self, action: str, *, daily_token_budget: int | None = None) -> bool:
        await self.lock()
        self.last_remaining_tokens: int | None = None
        count = await self.session.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.target_id == self.user_id,
                AuditEvent.action == action,
                AuditEvent.created_at >= datetime.now(UTC) - timedelta(minutes=1),
            )
        )
        if (count or 0) >= 10:
            return False
        if daily_token_budget is not None:
            used = await self.tokens_used_24h()
            self.last_remaining_tokens = max(0, daily_token_budget - used)
            if used >= daily_token_budget:
                return False
        return True
