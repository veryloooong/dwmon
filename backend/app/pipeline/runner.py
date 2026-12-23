import logging
from asyncio import CancelledError, Lock, to_thread
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from itertools import batched
from typing import Any, BinaryIO
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import (
    CollectionScope,
    CollectorBusyError,
    CollectorPlugin,
    CollectorRegistry,
    CollectorResult,
    RawObservation,
)
from app.db.models import Account, Finding, PipelineRun, RunStage, ScopeRule, Source
from app.domain.classifiers import (
    build_dedupe_key,
    classify_identity,
    classify_severity,
    email_domain,
    is_excluded_match,
    mask_password,
    normalize_domain_and_url,
    password_sha256_prefix,
    password_status,
)
from app.domain.enums import (
    IdentityClass,
    PasswordStatus,
    RunStatus,
    Severity,
    SourceKind,
    StageName,
    StageStatus,
    VerificationStatus,
)
from app.domain.fetch_retry import FETCH_RETRY_KEY, FetchRetry
from app.domain.run_logs import ProgressCode
from app.enrichers.hibp import EnricherPlugin
from app.enrichers.quota import QuotaCircuitOpenError
from app.publishers.mappers import FindingEventDTO, RunEventDTO
from app.publishers.sinks import EventPublisher
from app.repositories.protocols import (
    AccountRepository,
    FindingRepository,
    RunLogRepository,
    RunRepository,
    ScopeRepository,
    SourceQuotaRepository,
    SourceRepository,
)
from app.security.crypto import PasswordCipher
from app.services.hibp_service import HibpEnrichmentService
from app.services.notification_service import NotificationService
from app.services.retention_service import ArtifactRetentionService
from app.services.run_log_failures import safe_failure

_logger = logging.getLogger(__name__)
_MAX_PROGRESS_EVENTS = 1_000
_MAX_COLLECTOR_LOG_LINES = 50
_MAX_LOG_EXCERPT_LENGTH = 8_192
_LOG_TRUNCATION_NOTICE = "\n[log excerpt truncated]"
_PROCESS_BATCH_SIZE = 32


def _collector_log_excerpt(logs: list[str]) -> str:
    parts: list[str] = []
    remaining = _MAX_LOG_EXCERPT_LENGTH
    for line in logs:
        if len(parts) == _MAX_COLLECTOR_LOG_LINES or len(line) > remaining:
            if len(parts) < _MAX_COLLECTOR_LOG_LINES and remaining > 0:
                parts.append(line[:remaining])
            limit = _MAX_LOG_EXCERPT_LENGTH - len(_LOG_TRUNCATION_NOTICE)
            return "\n".join(parts)[:limit] + _LOG_TRUNCATION_NOTICE
        parts.append(line)
        remaining -= len(line) + 1
    return "\n".join(parts)

_SEVERITY_RANK = {
    Severity.P1_CONFIRMED.value: 5,
    Severity.P1_CANDIDATE.value: 4,
    Severity.P2.value: 3,
    Severity.P3.value: 2,
    Severity.INFO.value: 1,
}

_IDENTITY_RANK = {
    IdentityClass.COMPANY_EMAIL.value: 5,
    IdentityClass.COMPANY_LOCAL.value: 4,
    IdentityClass.TENANT_VARIANT.value: 3,
    IdentityClass.THIRD_PARTY.value: 2,
    IdentityClass.EXTERNAL_SITE.value: 1,
}

_COMPANY_ACCOUNT_CLASSES = frozenset({
    IdentityClass.COMPANY_EMAIL.value,
    IdentityClass.COMPANY_LOCAL.value,
    IdentityClass.TENANT_VARIANT.value,
})


def _process_observations(
    observations: tuple[RawObservation, ...], exclusion_patterns: tuple[str, ...]
) -> list[tuple[RawObservation, str, str | None, str]]:
    accepted: list[tuple[RawObservation, str, str | None, str]] = []
    for obs in observations:
        norm_dom, src_url = normalize_domain_and_url(obs.domain, obs.source_url)
        if not norm_dom or not obs.username or len(norm_dom) > 255 or len(obs.username) > 320:
            continue
        if is_excluded_match(norm_dom, obs.username, exclusion_patterns):
            continue
        dedupe_key = build_dedupe_key(
            obs.username, obs.password, norm_dom, obs.occurred_date, obs.source_label
        )
        accepted.append((obs, norm_dom, src_url, dedupe_key))
    return accepted


class SourceUnavailable(LookupError):
    pass


class UnsupportedSourceKind(ValueError):
    pass


class PipelineRunner:
    """Execute the 4-stage pipeline (`fetch` -> `process` -> `ingest` -> `output`)."""

    def __init__(
        self,
        session: AsyncSession,
        registry: CollectorRegistry,
        sources: SourceRepository,
        runs: RunRepository,
        accounts: AccountRepository,
        findings: FindingRepository,
        scope_repo: ScopeRepository,
        retention: ArtifactRetentionService,
        notifications: NotificationService,
        publisher: EventPublisher,
        cipher: PasswordCipher,
        hibp: EnricherPlugin,
        run_logs: RunLogRepository | None = None,
        hibp_quota: SourceQuotaRepository | None = None,
        acquire_run_lock: Callable[[UUID | str], Awaitable[None]] | None = None,
    ) -> None:
        self._session = session
        self._registry = registry
        self._sources = sources
        self._runs = runs
        self._accounts = accounts
        self._findings = findings
        self._scope = scope_repo
        self._retention = retention
        self._notifications = notifications
        self._publisher = publisher
        self._cipher = cipher
        self._hibp = HibpEnrichmentService(hibp, hibp_quota)
        self._run_logs = run_logs
        self._acquire_run_lock = acquire_run_lock

    async def run_source(
        self,
        source_id: UUID,
        trigger: str = "manual",
        dry_run: bool = False,
        config_override: dict[str, Any] | None = None,
        *,
        retry_of: str | None = None,
        report_progress: bool = False,
        on_run_started: Callable[[UUID], Awaitable[None]] | None = None,
    ) -> PipelineRun:
        if self._acquire_run_lock is not None:
            await self._acquire_run_lock(source_id)
        source = await self._sources.get_by_id(source_id)
        if source is None:
            raise SourceUnavailable(f"Source {source_id} not found")
        if trigger == "scheduled":
            if not source.enabled:
                raise SourceUnavailable(f"Source {source_id} is disabled")
            retry = FetchRetry.read(source.quota_state)
            if retry is not None and retry.is_blocked(datetime.now(UTC)):
                raise SourceUnavailable(f"Source {source_id} is waiting to retry")
            if retry_of is not None and (retry is None or str(retry.failed_run_id) != retry_of):
                raise SourceUnavailable(f"Source {source_id} retry has been superseded")

        try:
            collector = self._registry.get(source.kind)
        except KeyError as exc:
            raise UnsupportedSourceKind(f"No collector is registered for {source.kind!r}") from exc
        run = await self._runs.create_run(
            PipelineRun(
                source_id=source.id,
                trigger=trigger,
                status=RunStatus.RUNNING.value,
                metrics={},
            )
        )
        cfg = {**source.config, **(config_override or {})}
        if source.kind == SourceKind.SCRIPTED.value and source.script_rollback is not None:
            cfg["preserve_secretline_label"] = True
        rule = await self._scope.get_or_create_default()
        fetch_stage = await self._start_stage(run.id, StageName.FETCH)
        run_id = run.id
        if report_progress:
            await self._session.commit()

        try:
            if on_run_started is not None:
                await on_run_started(run_id)
            report = self._collector_progress(run_id) if report_progress and self._run_logs is not None else None
            result = await self._execute(
                collector, source, run, fetch_stage, rule, cfg, dry_run, report,
                publish_progress=report_progress and not dry_run,
            )
            if result.status == RunStatus.CANCELLED.value:
                return result
            if not dry_run and fetch_stage.status == StageStatus.SUCCEEDED.value and FETCH_RETRY_KEY in source.quota_state:
                await self._clear_fetch_retry(source.id)
            if report_progress:
                await self._session.commit()
            return result
        except (Exception, CancelledError):
            if report_progress:
                await self._session.rollback()
                await self._fail_interrupted_run(run_id, dry_run=dry_run)
            raise

    def _collector_progress(self, run_id: UUID) -> Callable[[str, str], Awaitable[None]]:
        repository = self._run_logs
        assert repository is not None
        reported = 0
        lock = Lock()

        async def report(level: str, message: str) -> None:
            nonlocal reported
            async with lock:
                if reported >= _MAX_PROGRESS_EVENTS:
                    return
                if reported == _MAX_PROGRESS_EVENTS - 1:
                    level, message = ProgressCode.PROGRESS_LIMIT.format(count=reported)
                reported += 1
                try:
                    await repository.append(run_id, level, message)
                except SQLAlchemyError:
                    reported = _MAX_PROGRESS_EVENTS
                    _logger.warning("Collector progress logging unavailable for run %s", run_id)

        return report

    async def _fail_interrupted_run(self, run_id: UUID, *, dry_run: bool) -> None:
        self._session.expire_all()
        run = await self._runs.get_run(run_id)
        if run is None or run.status != RunStatus.RUNNING.value:
            return
        run.status = RunStatus.FAILED.value
        run.finished_at = datetime.now(UTC)
        run.error_summary = "Run interrupted before completion"
        for stage in await self._runs.list_stages(run_id):
            if stage.status == StageStatus.RUNNING.value:
                await self._finish_stage(stage, StageStatus.FAILED, {}, run.error_summary)
                if stage.stage == StageName.FETCH.value and not dry_run:
                    source = await self._sources.get_by_id(run.source_id)
                    if source is not None:
                        await self._record_fetch_failure(source, run, run.finished_at, run.error_summary)
        await self._session.commit()

    async def _record_fetch_failure(
        self, source: Source, run: PipelineRun, failed_at: datetime, failure: str
    ) -> None:
        title = f"Source {source.name} fetch failed"
        if source.kind != SourceKind.MANUAL_UPLOAD.value:
            current = await self._sources.get_by_id(source.id, for_update=True)
            if current is None:
                return
            previous = FetchRetry.read(current.quota_state)
            if previous is not None and previous.paused:
                return
            retry = FetchRetry.after_failure(previous, run.id, failed_at)
            current.quota_state = {**current.quota_state, FETCH_RETRY_KEY: retry.as_state()}
            if retry.paused:
                title = f"Scheduled retries paused for {source.name}"
                failure += (
                    f". {retry.failure_count} consecutive fetch failures. "
                    "Fix the source and use Run to resume scheduling."
                )
            elif previous is not None:
                return
        await self._notifications.notify(level="error", title=title, body=failure, run_id=run.id)

    async def _clear_fetch_retry(self, source_id: UUID) -> None:
        # Read the latest state under a row lock to preserve concurrent HIBP quota updates.
        source = await self._sources.get_by_id(source_id, for_update=True)
        if source is not None:
            source.quota_state = {key: value for key, value in source.quota_state.items() if key != FETCH_RETRY_KEY}

    async def _is_cancelled(self, run: PipelineRun) -> bool:
        factory = getattr(self._run_logs, "_factory", None)
        bind = self._session.get_bind()
        is_memory_sqlite = (
            bind is not None
            and bind.dialect.name == "sqlite"
            and getattr(getattr(bind, "url", None), "database", None) in (None, "", ":memory:")
        )
        if factory is not None and not is_memory_sqlite:
            async with factory() as check_session:
                status = await check_session.scalar(
                    select(PipelineRun.status).where(PipelineRun.id == run.id)
                )
                return status == RunStatus.CANCELLED.value
        with self._session.no_autoflush:
            status = await self._session.scalar(
                select(PipelineRun.status).where(PipelineRun.id == run.id)
            )
        return status == RunStatus.CANCELLED.value

    async def _abort_if_cancelled(self, run: PipelineRun) -> PipelineRun | None:
        run_id = run.id
        if not await self._is_cancelled(run):
            return None
        await self._session.rollback()
        self._session.expire_all()
        refreshed = await self._runs.get_run(run_id)
        return refreshed or run

    async def _execute(
        self, collector: CollectorPlugin, source: Source, run: PipelineRun, fetch_stage: RunStage, rule: ScopeRule,
        cfg: dict[str, Any], dry_run: bool,
        report: Callable[[str, str], Awaitable[None]] | None, *, publish_progress: bool = False,
    ) -> PipelineRun:
        async def _save_checkpoint(cp: dict[str, Any]) -> None:
            if await self._is_cancelled(run):
                return
            source.checkpoint = cp
            source.updated_at = datetime.now(UTC)
            await self._sources.save(source)
            await self._session.commit()

        failed_retained = 0

        async def _retain_failed_archive(stream: BinaryIO, message_id: int, suffix: str) -> bool:
            nonlocal failed_retained
            saved = await self._retention.retain_failed_archive(
                run.id, message_id, suffix, stream,
                max_mb=rule.artifact_retention_max_mb, ttl_days=rule.artifact_retention_ttl_days,
            )
            if saved:
                failed_retained += 1
            return saved

        scope = CollectionScope(
            tuple(rule.company_domains),
            tuple(rule.exclusion_patterns),
            report,
            _save_checkpoint if publish_progress else None,
            on_failed_archive=None if dry_run else _retain_failed_archive,
        )

        # Stage 1: FETCH
        try:
            col_res: CollectorResult = await collector.collect(
                cfg, dict(source.checkpoint), dry_run=dry_run, scope=scope
            )
            if (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled
            retained_ids: list[UUID] = []
            if not dry_run:
                for art in col_res.artifacts:
                    saved_art = await self._retention.retain_if_small(
                        run_id=run.id,
                        filename=art.filename,
                        content=art.content,
                        max_mb=rule.artifact_retention_max_mb,
                        ttl_days=rule.artifact_retention_ttl_days,
                    )
                    retained_ids.append(saved_art.id)
            artifact_count = len(col_res.artifacts) + failed_retained
            await self._finish_stage(
                fetch_stage,
                StageStatus.SUCCEEDED,
                metrics={
                    "artifacts": artifact_count,
                    "raw_observations": len(col_res.observations),
                    **({"failed_archives_retained": failed_retained} if failed_retained else {}),
                },
                log_excerpt=_collector_log_excerpt(col_res.logs) or (
                    f"artifacts={artifact_count} raw_observations={len(col_res.observations)}"
                ),
            )
        except Exception as exc:
            if (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled
            failure = f"Fetch failed: {safe_failure(exc)}"
            await self._finish_stage(fetch_stage, StageStatus.FAILED, {}, failure)
            for st_name in (StageName.PROCESS, StageName.INGEST, StageName.OUTPUT):
                st = await self._start_stage(run.id, st_name)
                await self._finish_stage(st, StageStatus.SKIPPED, {}, "Skipped due to fetch failure")
            run.status = RunStatus.FAILED.value
            run.finished_at = datetime.now(UTC)
            run.error_summary = failure
            if not dry_run and not isinstance(exc, CollectorBusyError):
                await self._record_fetch_failure(source, run, run.finished_at, failure)
            await self._session.flush()
            return run

        # Stage 2: PROCESS
        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled
        proc_stage = await self._start_stage(run.id, StageName.PROCESS)
        if publish_progress:
            await self._session.commit()
        accepted: list[tuple[RawObservation, str, str | None, str]] = []
        for batch in batched(col_res.observations, _PROCESS_BATCH_SIZE):
            if (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled
            accepted.extend(await to_thread(_process_observations, batch, scope.exclusion_patterns))
        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled
        rejected = len(col_res.observations) - len(accepted)
        await self._finish_stage(
            proc_stage,
            StageStatus.SUCCEEDED,
            metrics={"accepted": len(accepted), "rejected": rejected},
            log_excerpt=f"accepted={len(accepted)} rejected={rejected}",
        )

        # Stage 3: INGEST
        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled
        ing_stage = await self._start_stage(run.id, StageName.INGEST)
        if publish_progress:
            await self._session.commit()
        created_findings: list[Finding] = []
        new_company_accounts: dict[UUID, Finding] = {}
        dupes = 0
        p1_count = 0
        ingest_errors = 0
        first_ingest_error: str | None = None
        hibp_checked = hibp_skipped = hibp_failed = 0
        seen_keys: set[str] = set()
        now = datetime.now(UTC)
        primary_art_id = retained_ids[0] if retained_ids else None

        for idx, (obs, norm_dom, src_url, dedupe_key) in enumerate(accepted):
            if idx % 25 == 0 and (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled
            if dedupe_key in seen_keys or (await self._findings.get_by_dedupe_key(dedupe_key)) is not None:
                dupes += 1
                continue
            seen_keys.add(dedupe_key)
            if dry_run:
                continue

            pw_stat = password_status(obs.password)
            ic = classify_identity(norm_dom, obs.username, scope.company_domains)
            sev = classify_severity(ic, pw_stat, norm_dom, scope.company_domains)
            hibp_count: int | None = None
            if pw_stat == PasswordStatus.LEAKED:
                try:
                    hibp_count = await self._hibp.lookup_password(source.id, obs.password)
                    hibp_checked += 1
                except QuotaCircuitOpenError:
                    hibp_skipped += 1
                except Exception:
                    hibp_failed += 1
                if (cancelled := await self._abort_if_cancelled(run)) is not None:
                    return cancelled

            uname_lower = obs.username.lower()
            em_dom = email_domain(obs.username)[:255]
            try:
                async with self._session.begin_nested():
                    acc = await self._accounts.get_by_username_lower(uname_lower)
                    is_new_account = acc is None
                    if acc is None:
                        acc = Account(
                            username_lower=uname_lower,
                            display_username=obs.username,
                            email_domain=em_dom,
                            identity_class=ic.value,
                            finding_count=0,
                            highest_severity=sev.value,
                            first_seen_at=now,
                            last_seen_at=now,
                        )
                        await self._accounts.upsert(acc)
                    acc.finding_count += 1
                    acc.last_seen_at = now
                    if _SEVERITY_RANK.get(sev.value, 0) > _SEVERITY_RANK.get(acc.highest_severity, 0):
                        acc.highest_severity = sev.value
                    if _IDENTITY_RANK.get(ic.value, 0) > _IDENTITY_RANK.get(acc.identity_class, 0):
                        acc.identity_class = ic.value

                    finding = Finding(
                        dedupe_key=dedupe_key,
                        account_id=acc.id,
                        source_id=source.id,
                        first_run_id=run.id,
                        artifact_id=primary_art_id,
                        domain=norm_dom[:255],
                        login_host=(obs.login_host or norm_dom)[:255],
                        source_url=src_url,
                        username=obs.username[:320],
                        username_lower=uname_lower[:320],
                        email_domain=em_dom,
                        identity_class=ic.value,
                        password_status=pw_stat.value,
                        password_length=len(obs.password),
                        password_masked=mask_password(obs.password)[:512],
                        password_encrypted=self._cipher.encrypt(obs.password),
                        password_sha256_prefix=password_sha256_prefix(obs.password),
                        hibp_pwned_count=hibp_count,
                        occurred_date=obs.occurred_date,
                        discovered_at=obs.discovered_at,
                        retrieved_at=now,
                        source_label=obs.source_label[:128],
                        raw_source_file=obs.raw_source_file[:512] if obs.raw_source_file else None,
                        breach_name=obs.breach_name[:255] if obs.breach_name else None,
                        victim_hash=obs.victim_hash[:128] if obs.victim_hash else None,
                        external_record_id=obs.external_record_id[:128] if obs.external_record_id else None,
                        legacy_metadata=obs.metadata,
                        verification_status=VerificationStatus.UNVERIFIED.value,
                        severity=sev.value,
                        admin_notes=None,
                    )
                    await self._findings.add(finding)
            except Exception as exc:
                ingest_errors += 1
                err_detail = f"{safe_failure(exc)} ({type(exc).__name__})"
                if first_ingest_error is None:
                    first_ingest_error = err_detail
                _logger.warning("Ingest row failed for run %s (%s): %s", run.id, norm_dom, err_detail)
                if report is not None and ingest_errors <= 10:
                    await report("WARN", f"Ingest row failed ({norm_dom}): {err_detail}")
                continue
            created_findings.append(finding)
            if is_new_account and acc.identity_class in _COMPANY_ACCOUNT_CLASSES:
                new_company_accounts[acc.id] = finding
            elif acc.id in new_company_accounts and (
                _SEVERITY_RANK.get(finding.severity, 0)
                > _SEVERITY_RANK.get(new_company_accounts[acc.id].severity, 0)
            ):
                new_company_accounts[acc.id] = finding
            if sev == Severity.P1_CANDIDATE:
                p1_count += 1

        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled

        if not dry_run and ingest_errors == 0 and col_res.updated_checkpoint is not None:
            source.checkpoint = col_res.updated_checkpoint
            source.updated_at = now
            await self._sources.save(source)

        publish_output = not dry_run and source.kind != SourceKind.MANUAL_UPLOAD.value
        if publish_output:
            for f in new_company_accounts.values():
                await self._notifications.notify(
                    level="info",
                    title=f"New account: {f.username}"[:255],
                    body=f"First seen on {f.domain} ({f.source_label}, {f.severity})",
                    run_id=run.id,
                    finding_id=f.id,
                )

        ingest_summary = (
            f"ingest failed ({ingest_errors} errors): {first_ingest_error}" if ingest_errors else None
        )
        if not dry_run and ingest_summary is not None:
            await self._notifications.notify(
                level="warning",
                title=f"Source {source.name} completed partially (ingest error)",
                body=ingest_summary,
                run_id=run.id,
            )

        hibp_metrics = {}
        if hibp_checked or hibp_skipped or hibp_failed:
            hibp_metrics = {"hibp_checked": hibp_checked, "hibp_skipped": hibp_skipped, "hibp_failed": hibp_failed}
        hibp_log = "".join(f" {key}={count}" for key, count in hibp_metrics.items())
        ingest_excerpt = (
            f"new_rows={len(created_findings)} dupes={dupes} p1_candidates={p1_count} errors={ingest_errors}{hibp_log}"
        )
        if first_ingest_error is not None:
            ingest_excerpt = f"{ingest_excerpt}; {first_ingest_error}"
        await self._finish_stage(
            ing_stage,
            StageStatus.FAILED if ingest_errors else StageStatus.SUCCEEDED,
            metrics={
                "new_rows": len(created_findings),
                "dupes": dupes,
                "p1_candidates": p1_count,
                "ingest_errors": ingest_errors,
                **hibp_metrics,
            },
            log_excerpt=ingest_excerpt,
        )

        # Stage 4: OUTPUT
        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled
        out_stage = await self._start_stage(run.id, StageName.OUTPUT)
        run_metrics: dict[str, Any] = {
            "fetched": len(col_res.observations),
            "rejected": rejected,
            "new_rows": len(created_findings),
            "dupes": dupes,
            "p1_candidates": p1_count,
            **hibp_metrics,
        }
        if ingest_errors:
            run_metrics["ingest_errors"] = ingest_errors
        if dry_run:
            run_metrics["sample"] = [
                {
                    "domain": norm_dom,
                    "username": obs.username,
                    "password_masked": mask_password(obs.password)[:512],
                }
                for obs, norm_dom, _src_url, _dk in accepted[:20]
            ]

        published_count = 0
        output_errors: list[str] = []
        if publish_output:
            if (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled
            rule = await self._scope.get_or_create_default()
            for idx, f in enumerate(created_findings):
                if idx > 0 and idx % 10 == 0 and (cancelled := await self._abort_if_cancelled(run)) is not None:
                    return cancelled
                dto = FindingEventDTO(
                    id=f.id,
                    account_id=f.account_id,
                    run_id=run.id,
                    domain=f.domain,
                    login_host=f.login_host,
                    source_url=f.source_url,
                    username=f.username,
                    email_domain=f.email_domain,
                    identity_class=f.identity_class,
                    password_status=f.password_status,
                    password_masked=f.password_masked,
                    hibp_pwned_count=f.hibp_pwned_count,
                    occurred_date=f.occurred_date,
                    retrieved_at=f.retrieved_at,
                    source_label=f.source_label,
                    raw_source_file=f.raw_source_file,
                    verification_status=f.verification_status,
                    severity=f.severity,
                    admin_notes=f.admin_notes,
                )
                try:
                    await self._publisher.publish_finding("dwmon.finding.created", dto, rule.output_settings)
                    published_count += 1
                except Exception as exc:
                    output_errors.append(safe_failure(exc, output=True))

            if (cancelled := await self._abort_if_cancelled(run)) is not None:
                return cancelled

            run_status_for_event = (
                RunStatus.PARTIAL.value if (output_errors or ingest_errors) else RunStatus.SUCCEEDED.value
            )
            try:
                await self._publisher.publish_run(
                    RunEventDTO(
                        run_id=run.id,
                        source_name=source.name,
                        status=run_status_for_event,
                        metrics=run_metrics,
                    ),
                    rule.output_settings,
                )
            except Exception as exc:
                output_errors.append(safe_failure(exc, output=True))

        if (cancelled := await self._abort_if_cancelled(run)) is not None:
            return cancelled

        if output_errors:
            summary = f"output failed ({len(output_errors)} errors): {output_errors[0]}"
            await self._finish_stage(
                out_stage,
                StageStatus.FAILED,
                metrics={"published": published_count, "errors": len(output_errors)},
                log_excerpt=summary,
            )
            if report is not None:
                await report("WARN", f"[output] {summary}")
            await self._notifications.notify(
                level="warning",
                title=f"Source {source.name} completed partially (output error)",
                body=summary,
                run_id=run.id,
            )
            run.status = RunStatus.PARTIAL.value
            run.error_summary = f"{summary}; {ingest_summary}" if ingest_summary else summary
        else:
            await self._finish_stage(
                out_stage,
                StageStatus.SUCCEEDED,
                metrics={"published": published_count},
                log_excerpt=f"published={published_count}",
            )
            run.status = RunStatus.PARTIAL.value if ingest_errors else RunStatus.SUCCEEDED.value
            if ingest_summary is not None:
                run.error_summary = ingest_summary

        run.finished_at = datetime.now(UTC)
        run.metrics = run_metrics
        await self._session.flush()
        return run

    async def _start_stage(self, run_id: UUID, stage: StageName) -> RunStage:
        return await self._runs.create_stage(
            RunStage(
                run_id=run_id,
                stage=stage.value,
                status=StageStatus.RUNNING.value,
                started_at=datetime.now(UTC),
                metrics={},
            )
        )

    async def _finish_stage(
        self, stage: RunStage, status: StageStatus, metrics: dict[str, Any], log_excerpt: str
    ) -> None:
        stage.status = status.value
        stage.finished_at = datetime.now(UTC)
        stage.metrics = metrics
        stage.log_excerpt = log_excerpt
        await self._session.flush()
