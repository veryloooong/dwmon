# SQL Injection / Unsafe Query Construction — Delta Assessment

Scope: `git diff daf1257..HEAD` (64 commits, 137 files, ~15.4k insertions). Static review only; no
database, container, or network access. Read-only on application code.

**Bottom line: no SQL injection was introduced by the delta.** Every new or changed query is built
from SQLAlchemy Core/ORM expressions with bound parameters. The new raw-SQL surface is limited to
`pg_try_advisory_lock(literal(<int>))`, `pg_advisory_xact_lock(hashtext('dwmon'), hashtext('user-updates'))`,
`INSERT … ON CONFLICT DO NOTHING`, `INSERT … FROM SELECT`, and a constant SQLite `BEGIN` — all
parameterised or constant. Dynamic `ORDER BY` for findings and accounts remains a
`Literal[...]`-typed query parameter resolved through a `dict[str, Column]` allowlist.

The findings below are **database resource-exhaustion / availability** issues in query shape
(missing index on a new filter, unbounded result sets, unbounded append-only tables), which the
brief asked to be covered. None of them allow reading or modifying data outside the caller's
authorisation.

---

## Findings

### SQLI-D01 New `run_id` filter on `GET /findings` has no supporting index — full table scan reachable by the lowest privilege role

- **Severity:** Medium · **Confidence:** High · **Status:** new
- **Location:** `backend/app/repositories/sqlalchemy.py:184-186`; `backend/app/api/routers.py:373`
- **Evidence:**
  ```python
  run_id = getattr(flt, "run_id", None)
  if run_id:
      conditions.append(Finding.first_run_id == run_id)
  ```
  `Finding.first_run_id` is declared without `index=True` (`backend/app/db/models.py:215-217`) and
  no migration creates one — `0001_initial_schema.py:167-174` and
  `0003_sync_finding_indexes.py` index `dedupe_key`, `account_id`, `domain`, `username_lower`,
  `identity_class`, `password_status`, `verification_status`, `severity`, `deleted_at`,
  `email_domain`, `login_host`, `occurred_date`, `password_sha256_prefix`, `source_label` — but not
  `first_run_id`. `list_findings` applies the condition to **both** `stmt` and `count_stmt`
  (`sqlalchemy.py:189-191`), so one request issues two unindexed scans.
- **Attack path:** any authenticated principal, including `read_only` with the `findings:read`
  API-key scope (`backend/app/api/routers.py:380-386`), repeatedly calls
  `GET /api/v1/findings?run_id=<any-uuid>&limit=1`. There is no rate limit on this route. `run_id`
  is typed `UUID`, so the value is well-formed — the cost, not the shape, is the problem.
- **Impact:** two sequential scans of the largest table in the schema per request. On a
  multi-million-row `findings` table a handful of concurrent requests saturates the Postgres
  connection pool and CPU, degrading the API, the workers' ingest writes, and the artifact purge.
  This is the only new query predicate added to `list_findings` in the delta and it is the only one
  without an index.
- **Remediation:** add `index=True` to `Finding.first_run_id` and a migration
  `op.create_index("ix_findings_first_run_id", "findings", ["first_run_id"])`. Optionally reuse the
  existing `ix_findings_deleted_at` by making the predicate composite
  `(deleted_at, first_run_id)` if soft-delete filtering dominates.

### SQLI-D02 `PATCH /notifications/read-all` performs an unbounded `INSERT … SELECT … RETURNING` plus one audit row per notification in a single transaction

- **Severity:** Medium · **Confidence:** High · **Status:** new
- **Location:** `backend/app/repositories/sqlalchemy.py:447-460`; `backend/app/api/pipeline_routers.py:711-723`
- **Evidence:**
  ```python
  unread = (select(Notification.id, literal(user_id, Uuid()), literal(datetime.now(UTC), DateTime(timezone=True)))
            .where(~self._is_read(user_id)).order_by(Notification.id))
  stmt = (insert(NotificationRead).from_select([...], unread)
          .on_conflict_do_nothing(...).returning(NotificationRead.notification_id))
  return list(await self._s.scalars(stmt))
  ```
  ```python
  notification_ids = await SqlAlchemyNotificationRepository(session).mark_all_read(user.id)
  if notification_ids:
      await SqlAlchemyAuditRepository(session).add_many([
          AuditEvent(actor=user.username, action="notification.read", ...) for notice_id in notification_ids
      ])
  ```
  There is no `LIMIT`, no cap on the returned id list, and no purge of `notifications` or
  `notification_reads` anywhere in the codebase (the only `delete()` calls are on `revoked_jwts` and
  `api_keys`). `notifications` grows by one row per P1-candidate finding
  (`backend/app/pipeline/runner.py:448-458`), i.e. with attacker-supplied leak volume.
- **Attack path:** an Analyst or Admin (`notifications:write`) waits for a large ingest — a
  Telegram or scripted-collector run producing tens of thousands of P1 candidates — then issues one
  `PATCH /api/v1/notifications/read-all`. The statement materialises every previously-unread
  notification id into a Python list, then constructs an `AuditEvent` ORM object per id and flushes
  them all in one transaction.
- **Impact:** unbounded memory growth in the API process, a long-held write transaction holding row
  locks on `notifications` and `notification_reads`, and write amplification into `audit_events`.
  Enough to OOM the `api` container or stall concurrent ingest commits. The `mark_all_read` route
  also has no rate limit.
- **Remediation:** bound the batch and loop — add `.limit(1000)` to `unread`, call
  `mark_all_read` repeatedly from the route until it returns fewer than the batch size, and return
  the accumulated count. This preserves the one-audit-row-per-acknowledgement property required by
  #20 while capping per-request memory and transaction size. Separately, add a retention job for
  `notifications` / `notification_reads`.

### SQLI-D03 `run_log_events` is append-only with no retention, no purge, and no per-run row cap below 2 000

- **Severity:** Medium · **Confidence:** High · **Status:** new
- **Location:** `backend/app/db/models.py:159-168`; `backend/alembic/versions/0005_run_log_events.py`;
  `backend/app/repositories/sqlalchemy.py:320-341`; `backend/app/pipeline/runner.py:62`
- **Evidence:**
  ```python
  _MAX_PROGRESS_EVENTS = 2_000
  ```
  ```python
  async def append(self, run_id: UUID, level: str, message: str) -> None:
      async with self._factory.begin() as session:
          status = await session.scalar(
              select(PipelineRun.status).where(PipelineRun.id == run_id).with_for_update(key_share=True))
          if status == RunStatus.RUNNING.value:
              session.add(RunLogEvent(run_id=run_id, level=level, message=message))
  ```
  The table is created with `ondelete="CASCADE"` on `run_id`, but nothing in the application ever
  deletes a `pipeline_runs` row, so the cascade never fires. The scheduler's daily purge job
  (`backend/app/workers/scheduler.py:104-121`) only handles `artifacts`.
- **Attack path:** not directly attacker-triggered. Every manual and scheduled run of every source
  writes up to 2 000 rows, each in its own transaction with a `FOR KEY SHARE` lock on the run row.
  With N sources on daily crons this is ~2 000·N rows/day that are never reclaimed. A source whose
  `cron_expr` is set to a frequent schedule (validated only by `croniter.is_valid`,
  `backend/app/api/pipeline_routers.py`) multiplies it.
- **Impact:** unbounded growth of `run_log_events` and of `ix_run_log_events_run_id_id`, exhausting
  the Postgres volume over months and degrading the 1 Hz SSE cursor query
  (`RunLogEvent.run_id = ? AND id > ?`) through index bloat. Silent — there is no alerting on table
  size.
- **Remediation:** add a retention sweep to the existing daily purge job — e.g. delete
  `run_log_events` rows whose run finished more than N days ago, or delete all rows for runs in a
  terminal status older than the artifact TTL. One `DELETE … WHERE run_id IN (SELECT id FROM
  pipeline_runs WHERE finished_at < now() - interval '30 days')` in
  `purge_expired_artifacts_job` is sufficient.

### SQLI-D04 Artifact retention loads the whole un-purged artifact table `FOR UPDATE`, then issues one `COUNT` per row

- **Severity:** Low · **Confidence:** High · **Status:** new
- **Location:** `backend/app/repositories/sqlalchemy.py:353-402`; `backend/app/services/retention_service.py:80-100`;
  `backend/app/services/reclassify_service.py:99-103`
- **Evidence:**
  ```python
  artifacts = await self._s.scalars(stmt.order_by(Artifact.id).with_for_update())
  for artifact in artifacts: ...        # every row materialised
  ```
  ```python
  for art in expired:
      remaining_refs = await self._session.scalar(
          select(func.count(Artifact.id)).where(Artifact.storage_path == art.storage_path,
                                                Artifact.purged_at.is_(None)))
  ```
  `shorten_retention` has no `LIMIT`; `list_expired` has no `LIMIT`; `purge_expired` runs one
  correlated `COUNT` per expired artifact.
- **Attack path:** an Admin lowers `artifact_retention_ttl_days` or `artifact_retention_max_mb` via
  `PATCH /api/v1/settings`. `ReclassifyService.update_settings` then calls `shorten_retention`,
  which selects every un-purged artifact with a storage path `FOR UPDATE` and rewrites
  `expires_at` row by row. The next 04:00 UTC purge selects the same set again and does an N+1
  count per row.
- **Impact:** memory spike proportional to artifact count, a long transaction holding row locks on
  `artifacts` that blocks `retain_if_small` inserts from in-flight runs, and an N+1 query storm in
  the worker. Admin-only, so blast radius is limited to self-inflicted operational damage.
- **Remediation:** replace the ORM loop in `shorten_retention` with a single bulk
  `UPDATE artifacts SET expires_at = LEAST(...) WHERE purged_at IS NULL AND storage_path IS NOT NULL`,
  and add `.limit(500)` + a loop to `list_expired`. Batch the `remaining_refs` check into one
  `GROUP BY storage_path` query instead of one `COUNT` per artifact.

### SQLI-D05 SSE run-log stream has no concurrency cap and opens a DB session per 1 s poll per stream

- **Severity:** Low · **Confidence:** Medium · **Status:** new
- **Location:** `backend/app/api/run_logs.py:47-64`; `backend/app/api/pipeline_routers.py:665-686`
- **Evidence:**
  ```python
  while True:
      async with factory() as session:            # new session every iteration
          ...
          stages = await runs.list_stages(run_id)
      events = await log_repo.list_after(run_id, cursor, _BATCH_SIZE)   # second session
      ...
      await asyncio.sleep(_POLL_SECONDS)          # _POLL_SECONDS = 1
  ```
  There is no per-user or global stream limit. `frontend/nginx.conf` sets
  `proxy_read_timeout 3600s` for `/api/`, so a stream against a long-running run can poll for an
  hour.
- **Attack path:** an Analyst or Admin opens many concurrent
  `GET /api/v1/runs/{run_id}/logs` streams against a run that is in `RUNNING` state. Each stream
  issues roughly two queries per second for the life of the run.
- **Impact:** unbounded query rate against Postgres from a single low-privilege account; combined
  with SQLI-D01 or SQLI-D03 this compounds into API-wide degradation. The severity is capped
  because the per-iteration sessions are short-lived (the pool is churned, not held), so pool
  exhaustion requires sustained concurrency rather than a few connections.
  `unverified`: the effective ceiling depends on nginx `worker_connections` and uvicorn's
  concurrency settings, which were not determined from the repo.
- **Remediation:** add a per-user (or global) semaphore around `run_log_events` in
  `stream_run_logs` and return `429` when exceeded; optionally raise `_POLL_SECONDS` from 1 to 2–3.

### SQLI-D06 Export materialises and decrypts up to `export_max_rows` findings before enforcing the row cap

- **Severity:** Low · **Confidence:** High · **Status:** new (weaker than the #3 fix it accompanies)
- **Location:** `backend/app/services/export_service.py:88-97`
- **Evidence:**
  ```python
  findings, total = await self._findings.list_findings(FindingFilter(limit=self._max_rows, offset=0))
  if total > self._max_rows:
      raise ExportRowLimitExceededError(...)
  ```
  `list_findings` runs the `COUNT(*)` and then fetches `limit` rows; the 413 is only raised after
  50 000 ORM rows have been materialised. `_load_active_rows` then Fernet-decrypts every one of
  them.
- **Attack path:** an Analyst with `exports:read` calls `GET /api/v1/exports/xlsx` on a findings
  table larger than `export_max_rows` (default 50 000). The request performs the full fetch and
  decrypt before failing.
- **Impact:** ~50 000 ORM objects plus 50 000 Fernet decryptions plus an openpyxl workbook are
  built and then discarded. Bounded by the 10-requests-per-minute per-user sliding window
  (`backend/app/services/export_service.py:23-44`; wired at `backend/app/main.py:72-75`), so this is
  a CPU/latency amplifier rather than an outage. `export_max_rows` is operator-configurable with no
  upper bound in `Settings`.
- **Remediation:** move the cap check before the fetch — add a `count_findings(flt)` method to
  `FindingRepository` (or pass `limit=0`) and raise `ExportRowLimitExceededError` before
  `list_findings` is called. Add `le=200_000` to `Settings.export_max_rows`.

---

## Checked and clean

- **`backend/app/db/source_runs.py:35-48`** — `select(func.pg_try_advisory_lock(literal(int.from_bytes(key_hash, signed=True), BigInteger)))`.
  `identity` is always a `UUID` (`routers.py` path param, or `UUID(source_id_str)` in
  `workers/tasks.py:127`); the 64-bit key is a blake2b digest rendered through `literal(..., BigInteger)`,
  so no attacker text reaches SQL. The one-argument bigint advisory-lock space does not overlap the
  two-argument `(classid, objid)` space used by `lock_updates`, so the two lock families cannot
  collide. The `before_cursor_execute` reconnection guard (`:70-81`) correctly prevents a reconnected
  run from writing on a connection that no longer owns the lock.
- **`backend/app/repositories/sqlalchemy.py:33-36`** — `pg_advisory_xact_lock(hashtext("dwmon"), hashtext("user-updates"))`.
  Both arguments are compile-time constants; `hashtext` is a SQL function, not string interpolation.
- **`backend/app/repositories/sqlalchemy.py:433-460`** — `mark_read` / `mark_all_read`.
  `on_conflict_do_nothing(index_elements=[...])` takes `Column` objects; `from_select` column names
  are literals; `literal(user_id, Uuid())` and `literal(datetime.now(UTC), DateTime(timezone=True))`
  are typed binds. The `sqlite_insert` / `pg_insert` dialect switch is on
  `get_bind().dialect.name`, never on user input.
- **`backend/app/repositories/jwt.py:16-31`** — `get_active_user` / `revoke`. `token_digest` is a
  SHA-256 hex digest computed in `security/auth.py:90-98`; the `EXISTS` subquery and the
  `INSERT … ON CONFLICT DO NOTHING` are fully parameterised.
- **`backend/app/repositories/quota.py:15-34`** — no SQL construction at all; only
  `SqlAlchemySourceRepository.get_by_id(source_id, for_update=True)`, whose lock mode is a fixed
  `{"key_share": True}` dict.
- **`backend/app/repositories/sqlalchemy.py:253-258`, `:89-96`** — `with_for_update=for_update` /
  `{"key_share": True}` are booleans and fixed dicts, not caller-controlled lock clauses.
- **`backend/app/repositories/sqlalchemy.py:189-213`** — dynamic `ORDER BY`. `sort_by` /
  `sort_dir` are `Literal[...]` query parameters (`routers.py:375-378`, `:576-579`) and are
  additionally resolved through `sort_columns.get(sort_key, <default Column>)`, so an unmapped key
  falls back to a `Column` object rather than being emitted. `FindingFilter` remains a
  `@dataclass(slots=True)`, so the `getattr(flt, "sort_by", ...)` reads cannot be redirected.
- **`backend/app/services/collector_scripts.py`**, **`backend/app/services/script_cookies.py`** —
  no database access. `script_cookies` performs atomic file writes only; `normalize_cookie_host`
  and `validate_cookie_value` gate the host/cookie strings before they touch the filesystem.
- **`backend/app/services/retention_service.py:31-73`** — `retain_if_small` writes ORM objects only;
  `storage_path` is server-generated (`<uuid12>_<sha16>_<sanitised>.enc`), so it cannot be steered
  by a caller into the `purge_expired` unlink.
- **`backend/app/api/run_logs.py`** — the SSE generator only calls
  `SqlAlchemyRunRepository.get_run` / `list_stages` and `SqlAlchemyRunLogRepository.list_after`;
  `run_id` is a `UUID` path parameter and `cursor` is a server-side integer.
- **`backend/app/services/export_service.py`** — `FindingFilter(limit=self._max_rows, offset=0)`
  uses safe defaults for `sort_by` / `sort_dir`; no caller-controlled filter reaches the export.
- **Alembic `0002` … `0007`** — `op.create_table` / `op.add_column` / `op.create_index` /
  `op.drop_constraint` with literal identifiers only. No `op.execute` with a formatted string, no
  `sa.text()` with interpolation. `0003_sync_finding_indexes.py` drops four redundant unique
  constraints in favour of existing unique indexes — a schema change, not a query-construction one.
- **`backend/app/db/session.py:13-21`** — `conn.exec_driver_sql("BEGIN")` is a constant string, on
  the SQLite-only branch.
- **`backend/app/pipeline/runner.py`** — no direct SQL. `begin_nested()` savepoints
  (`:385-437`) and per-row length clamping (`:411-431`) are the #14 isolation fix; the clamped
  values are bound column values, never SQL fragments.
- **`backend/app/enrichers/quota.py`**, **`backend/app/services/hibp_service.py`** — quota state is
  mutated as a Python dict and written back through `Source.quota_state` (JSONB); no JSONB operator
  or `->>`/`astext` construction exists anywhere in `backend/app` (only
  `JSON().with_variant(JSONB(), "postgresql")` in `db/models.py:30`).
- **Second-order injection** — no value read back from PostgreSQL is used to build a SQL identifier
  or fragment. `sources.name`, `sources.config`, `sources.checkpoint`, `sources.quota_state`,
  `scope_rules.output_settings`, `findings.legacy_metadata`, `run_stages.log_excerpt`,
  `run_log_events.message`, `notifications.title` / `body`, and `audit_events.diff` all reach the
  database exclusively as bound parameter values. `notifications.title` is built from an
  attacker-supplied scraped username (`runner.py:454`) and `run_stages.log_excerpt` from
  `CollectorResult.logs` — both are stored-XSS / log-hygiene concerns for the XSS reviewer, not
  SQL sinks.
- **Redis** — the Lua login throttle (`services/login_rate_limiter.py:11-28`) uses SHA-256 key
  derivation and integer ARGV; the ARQ `_job_id` values are built from UUIDs and cron slots, not
  from request bodies.
- **`backend/tests/integration/test_admin_user_lock.py:28,33`** — `text(f"CREATE SCHEMA {schema}")`
  with `schema = f"test_admin_lock_{uuid4().hex}"`. Test-only, server-generated, not reachable from
  any request path. Noted for completeness, not a finding.
- **Out of scope** — subprocess argv construction (`rg`, `7z`, `python3`), outbound HTTP, and the
  scripted-collector sandbox are covered by the RCE / SSRF reviewers.
