# Delta SAST — Business Logic, Workflow Integrity, Resource Abuse & Concurrency

- Scope: `git diff daf1257..HEAD` (64 commits, 137 files). Baseline full SAST: `sast/final-report.md` / `sast/TRACKER.md` (35 findings).
- Method: static review only. No live testing, no docker, no network. No `.env`, `tg.session`, cookie jars or secret values were read.
- Focus: quota/budgets, retention + purge scheduling, unified worker pool leases/locks, fetch-retry backoff, pipeline stage isolation & dry-run semantics, notification read state, bounded exclusion-regex matching, Telegram budgets/checkpointing/session pool, scripted-collector approval workflow.
- Pre-existing code is out of scope unless the delta made it reachable/exploitable.

---

### BL-01 Deterministic `sched:` job id freezes a `catch_up` source for up to 24 h whenever a run does not advance `checkpoint.last_run`

- Severity: High · Confidence: High · Status: new
- Location: `backend/app/workers/scheduler.py:44-65`, `backend/app/workers/scheduler.py:86-101`; `backend/app/pipeline/runner.py:444-447`; `backend/app/collectors/telegram_channel.py:507-511`
- Evidence:
  ```python
  # scheduler.py:54-65
  if catch_up and last_raw:
      last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
      slot_dt = croniter(cron_expr, last_dt).get_next(datetime)
  ...
  return f"sched:{source_id}:{int(slot_dt.timestamp())}{suffix}"
  # scheduler.py:96-101
  job = await redis_pool.enqueue_job("run_source_job", *job_args, _queue_name=queue_name, _job_id=job_id)
  if job is None: logger.debug("Skipped already-queued source=%s ...", src.name)
  ```
  ```python
  # runner.py:444
  if not dry_run and ingest_errors == 0 and col_res.updated_checkpoint is not None:
      source.checkpoint = col_res.updated_checkpoint
  ```
- Analysis: for `catch_up=True` (the default in `SourceCreateRequest.catch_up`, `backend/app/api/pipeline_routers.py:128`) the slot id is a pure function of `checkpoint.last_run`. `last_run` is only advanced when the runner persists `updated_checkpoint`, which requires `ingest_errors == 0` (`runner.py:444`) **and**, for Telegram, `not budget_reached` (`telegram_channel.py:507-511`). When it is not advanced, `is_source_due` stays `True` and every 60 s tick recomputes the *identical* job id. `arq.enqueue_job` returns `None` while `arq:job:{id}` exists (`arq/connections.py:157-159`), and that key is written with `expires_extra_ms = 86_400_000` (24 h) from enqueue (`arq/connections.py:170-174`, `arq/constants.py:22`). A lost/crashed job behaves the same way.
- Attack path / abuse scenario: no attacker required. Any of (a) one `ingest_errors` row during a run, (b) a Telegram run that hits `max_run_minutes`, (c) a worker OOM/SIGKILL — leaves `last_run` unchanged. The source then stops being scheduled for up to 24 h while `is_source_due` still reports it due and the only trace is a `DEBUG` log line. For an hourly source that is ~23 silently skipped slots.
- Impact: detection blindness (silent monitoring gap on a credential-leak source), availability. Operators see a healthy, enabled, "due" source with no runs and no notification.
- Remediation: make the slot id independent of run success — e.g. derive it from `croniter(cron_expr, now).get_prev()` for `catch_up=True` as well, or append `checkpoint.last_run` only when it changed since the last enqueue. Minimal alternative: include the attempt count / a short time bucket in the id, or persist `last_run` on ingest errors.

---

### BL-02 Telegram download has no cumulative byte budget; `7z` extraction is unbounded in size and file count

- Severity: High · Confidence: High · Status: new
- Location: `backend/app/collectors/telegram_channel.py:312`, `:426-431`, `:475`, `:246-259`; `backend/app/collectors/base.py:132-140`
- Evidence:
  ```python
  # telegram_channel.py:312 / :426
  max_bytes = int(float(config.get("max_gb", 4.0)) * (1024**3))
  ...
  if doc_size > max_bytes: oversized += 1; ... continue
  # telegram_channel.py:475  (counts files, never bytes)
  downloaded += 1
  # telegram_channel.py:250-259  (no size cap, no file cap, rc ignored)
  cmd = ["7z", "x", "-y", "-snl-", f"-o{ext_dir}", "--", str(archive)]
  subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
  for path in ext_dir.rglob("*"):
      if path.is_symlink() or not path.is_file(): continue
      ... hit_lines.extend(scan_scope_lines(resolved, scope, rg_pattern))
  ```
- Analysis: `max_gb` is documented in the UI as a *per-attachment* cap (`frontend/src/pages/SourcesPage.tsx:84`) and is implemented exactly that way — there is no accumulator of downloaded bytes anywhere in `collect()`. The only aggregate limit is `max_run_minutes`, which is optional (default `0.0` = unlimited, `telegram_channel.py:313-314`) and is checked **only between downloads** (`:457-461`); it does not cover extraction, flood waits, or a single in-flight download. Extraction has no output-size or file-count limit: a zip bomb expands into `settings.scratch_dir` (host bind `./data/scratch`), and `scan_scope_lines` then spawns one `rg` subprocess per extracted file (`base.py:132-140`). The worker runs as root and shares the host scratch mount.
- Attack path / abuse scenario: an attacker who can post to a monitored Telegram channel (or compromise a channel admin) publishes N archives each just under `max_gb`, or one archive with a high compression ratio. Prerequisites: the source is enabled and its session is authorized. Steps: post archives → each is downloaded and extracted → scratch disk fills → one `rg` per extracted member exhausts PIDs/CPU. `7z` is run with `-y` so overwrites are silent.
- Impact: availability (worker and host disk exhaustion; `WORKER_MAX_JOBS=1` so one worker is fully consumed), cost (bandwidth). No data loss, but the worker holds the source advisory lock while it happens.
- Remediation: accumulate `downloaded_bytes += item.doc_size` and break when it exceeds a run budget; add `7z` volume limits (`-v` is not applicable — use a post-extraction `du`/file-count check before scanning, or extract into a size-capped tmpfs); cap the number of `rg` invocations per archive.

---

### BL-03 Failed `7z` extraction is silently treated as "zero hits" and permanently marks the message as seen

- Severity: Medium · Confidence: High · Status: new
- Location: `backend/app/collectors/telegram_channel.py:253`, `:493-497`, `:327-331`
- Evidence:
  ```python
  subprocess.run(cmd, capture_output=True, text=True, timeout=1800)   # returncode never checked
  ...
  if msg_obs:
      done_ids.add(item.msg_id); seen_list.append(item.msg_id)
  else:
      await _persist_seen(item.msg_id)     # persisted to the checkpoint
  ```
- Analysis: `subprocess.run` result is discarded. A wrong caption password (`caption_password`, `:63-71`), a corrupt archive, or a missing/failing `7z` all yield zero observations, which is indistinguishable from "archive contained no in-scope credentials". The message id is then written into `checkpoint.seen` via `_persist_seen` and is never revisited.
- Attack path / abuse scenario: a channel operator posts a credential dump with a caption whose password does not match the archive (`Password: x` while the archive uses another key), or posts a truncated archive. The collector extracts nothing, marks the message seen, and the leak is permanently invisible. No privileges beyond "can post in the channel".
- Impact: detection blindness (permanent, silent loss of a leak), data integrity of the checkpoint.
- Remediation: check `proc.returncode` (and `TimeoutExpired`) and raise a `CollectorRuntimeError` / re-queue the message instead of persisting it as seen. Minimal: only `_persist_seen` when extraction succeeded (`returncode == 0`).

---

### BL-04 Run cancel is not enforced after the fetch stage; an API-triggered manual run cannot be aborted and overwrites `CANCELLED` with `SUCCEEDED`

- Severity: Medium · Confidence: High · Status: new (partial coverage gap around the delta's new cancel feature)
- Location: `backend/app/pipeline/runner.py:267-269`, `:277`, `:296`, `:318`, `:564-577`, `:189-193`; `backend/app/api/pipeline_routers.py:558`, `:641-650`
- Evidence:
  ```python
  # runner.py:267-269 — the only cancellation probe, called at :277, :296, :318
  async def _is_cancelled(self, run): await self._session.refresh(run); return run.status == RunStatus.CANCELLED.value
  # runner.py:564-577 — end of run, unconditional
  run.status = RunStatus.PARTIAL.value if ingest_errors else RunStatus.SUCCEEDED.value
  run.finished_at = datetime.now(UTC)
  # pipeline_routers.py:558 — manual run registers no run->job key
  run = await runner.run_source(source_id, trigger="manual", report_progress=True)
  # pipeline_routers.py:647-649 — abort only works if the key exists
  job_id = await redis_client.get(f"dwmon:run:job:{run_id}")
  if job_id: await redis_client.zadd(abort_jobs_ss, {str(job_id): int(time.time() * 1000)})
  ```
- Analysis: `_is_cancelled` is only consulted inside `_save_checkpoint` and at the two fetch-stage boundaries. There is no probe in the PROCESS, INGEST or OUTPUT stages. `POST /sources/{id}/run` builds the runner without `on_run_started`, so `dwmon:run:job:{run_id}` is never written (`backend/app/workers/tasks.py:161-169` is the only writer) and `cancel_run` therefore never signals an ARQ abort. The cancel is a DB-status write only; the in-flight request keeps ingesting findings, emitting `critical` P1 notifications (`runner.py:451-459`) and publishing to Redis Streams / the SIEM webhook (`:504-548`), then commits `run.status = SUCCEEDED` over the `CANCELLED` value. `cancel_run` also flips RUNNING/PENDING stages to CANCELLED, which the runner then overwrites with SUCCEEDED.
- Attack path / abuse scenario: an admin starts a large manual run, then cancels it (e.g. because the source is misconfigured or the target is out of scope). Prerequisites: admin session. Steps: `POST /sources/{id}/run`, then `POST /runs/{id}/cancel` once the fetch stage has finished. Result: the run continues to completion, alerts fire, and the audit trail shows `run.cancel` followed by a successful run.
- Impact: workflow integrity (cancel is a no-op past fetch), data integrity (findings created after cancel), detection (operator believes the run was stopped; `error_summary` "Cancelled by …" is overwritten), availability (a manual run holds the advisory lock and an HTTP connection that only nginx's 3600 s timeout bounds).
- Remediation: probe `_is_cancelled` at the top of the PROCESS/INGEST/OUTPUT stages and inside the ingest loop (per batch), and return early preserving the CANCELLED status; register `dwmon:run:job:{run_id}` for API-triggered runs too, or make `cancel_run` raise `asyncio.CancelledError` in-process via a shared cancellation token.

---

### BL-05 Bounded exclusion-regex matching fails open — budget exhaustion or an uncompilable pattern silently stops excluding

- Severity: Medium · Confidence: High · Status: incomplete fix of #23
- Location: `backend/app/domain/classifiers.py:97-119`, `:122-133`; `backend/app/pipeline/runner.py:82-83`; `backend/app/collectors/telegram_channel.py:273`; `backend/app/collectors/scripted.py:46`
- Evidence:
  ```python
  deadline = monotonic() + _EXCLUSION_MATCH_TIMEOUT_SECONDS   # 5 ms total, per observation
  for pattern in exclusion_patterns:
      if monotonic() >= deadline: break                       # remaining patterns skipped
      try: compiled = regex.compile(pattern, regex.IGNORECASE | regex.VERSION0)
      except regex.error: continue                            # pattern silently dropped
      for value in (domain, username):
          remaining = deadline - monotonic()
          if remaining <= 0: return False                     # fail open
          try:
              if compiled.search(value, timeout=remaining) is not None: return True
          except TimeoutError: continue                       # fail open
  return False
  ```
- Analysis: the 5 ms budget is shared across *all* patterns and *both* fields, and pattern compilation time is charged against it. The settings validator allows 64 patterns × 256 chars (`backend/app/api/schemas.py:177`, `:192-208`) and validates them with `re`, while matching uses `regex` with `VERSION0` — a pattern that compiles under `re` but not under `regex` is silently dropped. Every early exit returns `False` ("not excluded"). `is_excluded_match` is the gate for both the pipeline (`runner.py:82`) and the Telegram/scripted collectors (`matches_scope_target`), so a dropped or timed-out exclusion rule admits the observation into `findings` and, for P1 candidates, into `notifications` and the SIEM stream.
- Attack path / abuse scenario: an operator with a realistic set of ~30-64 exclusion rules (the exact purpose of the feature) will exhaust a 5 ms budget on the later rules; the tail rules then never apply. Content length is attacker-influenced (`username` up to 320 chars, `domain` up to 255), which pushes the per-search cost up. No privileges beyond "can publish a credential list containing out-of-scope entries".
- Impact: data integrity (out-of-scope credentials stored in `findings`), detection noise (spurious `critical` P1 notifications and SIEM events), privacy (third-party credentials retained that the exclusion rules exist to suppress).
- Remediation: fail closed — return `True` (exclude) when the budget is exhausted or a pattern cannot be compiled, or better, pre-compile and cache the pattern set once per run and give each pattern its own slice of the budget. At minimum, log/expose a metric when a pattern is skipped.

---

### BL-06 `web_bs4` `skip_if_regex` is an unvalidated, unbounded `re` pattern run against attacker-controlled page text; `pagination.max_pages` is unbounded

- Severity: Medium · Confidence: High · Status: incomplete fix of #23
- Location: `backend/app/collectors/web_bs4.py:51`, `:54`, `:80-81`, `:120-126`; `backend/app/api/pipeline_routers.py:85-111`, `:62-82`
- Evidence:
  ```python
  max_pages = int(pagination.get("max_pages", 1))                       # :51 — no upper bound
  skip_rx = re.compile(config["skip_if_regex"], re.IGNORECASE) if ...  # :54 — no validation, no timeout
  ...
  if skip_rx and (skip_rx.search(title) or skip_rx.search(card.get_text(" ", strip=True))):  # :80-81
  ```
- Analysis: `_validate_source_config` (`pipeline_routers.py:85-111`) validates only `exclude_filename_keywords`, `max_run_minutes`, `download_connections`, `session_name`, `rg_pattern` and `base_url`. `skip_if_regex` is allow-listed for `web_bs4` (`:73`) but is neither length-checked nor compiled at validation time, and it is executed with the stdlib `re` module — no `regex` timeout, unlike `is_excluded_match`. It is applied to `card.get_text(" ", strip=True)`, i.e. fully attacker-controlled scraped HTML. `pagination.max_pages` is likewise unbounded, and the loop only exits when a page yields no cards (`:73-74`), so a large `max_pages` against a site that always returns cards is an effectively unbounded outbound-fetch loop inside a `WORKER_MAX_JOBS=1` worker.
- Attack path / abuse scenario: an admin configures a moderately complex `skip_if_regex` (e.g. nested quantifiers) for a scraped site; the site operator (or anyone who can inject a card into that page) serves a long crafted card body. The worker's event loop blocks inside `re.search` for an unbounded time, holding the source advisory lock. Alternatively an admin sets `max_pages` to a large value and the source loops, hammering the target.
- Impact: availability (worker wedged; source lock held; no cancel path — see BL-04), cost/outbound abuse.
- Remediation: validate `skip_if_regex` at the API boundary (≤256 chars, must compile) and execute it with `regex` + a timeout, matching the `is_excluded_match` treatment; bound `pagination.max_pages` (e.g. `le=1000`).

---

### BL-07 Telegram seen-id checkpoint is truncated to 5 000 ids while `last_run` is deliberately not advanced on a budget-reached run → old messages are re-downloaded every run

- Severity: Medium · Confidence: Medium · Status: new
- Location: `backend/app/collectors/telegram_channel.py:327-331`, `:493-497`, `:507-511`
- Evidence:
  ```python
  async def _persist_seen(self, msg_id):
      ...
      await scope.save_checkpoint({**checkpoint, "seen": sorted(set(persisted_seen))[-5_000:]})
  ...
  elif budget_reached:
      updated_cp = {**checkpoint, "seen": sorted(set(seen_list))[-5_000:]}   # last_run intentionally kept
  ```
- Analysis: `seen` keeps only the 5 000 **highest** message ids (`sorted(...)[-5_000:]`). Messages are iterated newest-first, so the ids that are still pending after a `max_run_minutes` stop are *older* (lower) than the ones already processed. Once the processed set exceeds 5 000, the oldest processed ids fall out of `seen`; because `last_run` is deliberately not advanced on a budget-reached run, `channel_cutoff` (`:40-60`) re-derives the same cutoff and those messages are re-downloaded, re-extracted and re-scanned on the next run. `_persist_seen` also performs one `SELECT` + one `UPDATE` + one `COMMIT` per message (`runner.py:276-282`), so a channel with thousands of filtered/oversized messages issues thousands of commits per run.
- Attack path / abuse scenario: a channel with >5 000 documents and a `max_run_minutes` budget that stops the run before the tail. Every subsequent run re-downloads and re-scans the same tail; findings are deduplicated at ingest (`runner.py:362`) so no duplicate rows, but bandwidth, scratch disk and worker time are consumed repeatedly. A channel operator can grow the backlog to make this permanent.
- Impact: cost/bandwidth, availability (worker time), checkpoint integrity.
- Remediation: keep the full seen set (or a "lowest unprocessed id" watermark) instead of a tail-truncated list; batch `_persist_seen` (e.g. every N messages) instead of committing per message.

---

### BL-08 Telegram session-pool lock wait has no timeout and is not cancellable; a stuck session pins a source and an HTTP request indefinitely

- Severity: Medium · Confidence: Medium · Status: new
- Location: `backend/app/collectors/telegram_channel.py:148-176`, `:384-393`, `:463-464`
- Evidence:
  ```python
  while acquired_fd is None:
      for cand in candidates:
          ... fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB) ...
      if acquired_fd is None:
          await asyncio.sleep(poll_interval)     # no timeout, no cancel probe
  ```
- Analysis: `_acquire_session_lock` polls forever. It runs inside `collect()`, which is inside the fetch stage, and `_is_cancelled` is only reached from `_save_checkpoint` — which is not called while waiting for the lock. Combined with BL-04 (API-triggered runs register no ARQ job, so `cancel_run` cannot abort them) and `job_timeout = 86_400 * 30` (`backend/app/workers/tasks.py:229`), a run waiting for a session holds the source advisory lock and, for a manual run, an HTTP connection until nginx's 3600 s read timeout. There is also no FIFO fairness: the loop takes the first free candidate, so a worker can be starved by a busy single-session pool.
- Attack path / abuse scenario: a session file's `.lock` is held by a wedged worker (or an interactive-login flow) on a single-session deployment. Any admin-triggered run of that source blocks with no way to cancel; the source cannot be run at all until the lock holder dies.
- Impact: availability (source and HTTP connection pinned), workflow integrity (cancel is ineffective).
- Remediation: add a bounded wait (e.g. `max_wait_seconds`, defaulting to a fraction of `max_run_minutes`) that raises `CollectorSessionError`; check `scope` for cancellation inside the poll loop.

---

### BL-09 Fetch-retry backoff is effectively inert for `catch_up=False` sources, and a paused source stops producing notifications entirely

- Severity: Low · Confidence: High · Status: new
- Location: `backend/app/workers/scheduler.py:36-41`, `:83-95`; `backend/app/domain/fetch_retry.py:41-45`; `backend/app/pipeline/runner.py:238-259`
- Evidence:
  ```python
  # scheduler.py:36-41 (catch_up=False)
  prev_run = croniter(cron_expr, now).get_prev(datetime)
  return last_dt < prev_run and (now - prev_run).total_seconds() <= 120
  # runner.py:246-259
  previous = FetchRetry.read(current.quota_state)
  if previous is not None and previous.paused: return          # no state change, no notification
  ```
- Analysis: a source in backoff is only enqueued when it is *also* cron-due. For `catch_up=False` that means only inside the 120 s window after a cron boundary, so the 5/10/20/40-minute backoff schedule (`fetch_retry.py:6`) is never honoured — a daily source retries at most once per day. Once `retry_at is None` (paused, `fetch_retry.py:17`), `_record_fetch_failure` returns early for every subsequent failure: the counter never advances, no notification is written, and `scheduler.py:84-85` skips the source forever. The only way out is a manual run that succeeds (`runner.py:189-190`).
- Attack path / abuse scenario: a source whose upstream is intermittently up. After five consecutive failures it is paused and silent; every later manual retry that fails produces zero operator signal, so the source looks merely idle.
- Impact: detection blindness (silent permanent pause), availability.
- Remediation: enqueue a due retry independently of `is_source_due` (the retry job id already exists at `scheduler.py:94`); emit at least one notification per N paused failures, or surface the paused state in `GET /sources`.

---

### BL-10 `PATCH /notifications/read-all` writes one audit row per notification in a single unbounded transaction; P1 notifications are created one per finding with no cap

- Severity: Low · Confidence: High · Status: new
- Location: `backend/app/repositories/sqlalchemy.py:447-460`; `backend/app/api/pipeline_routers.py:710-723`; `backend/app/pipeline/runner.py:451-459`
- Evidence:
  ```python
  # runner.py:451-459 — one notification per P1 finding
  for f in created_findings:
      if f.severity == Severity.P1_CANDIDATE.value:
          await self._notifications.notify(level="critical", ...)
  # sqlalchemy.py:450-460 + pipeline_routers.py:715-719 — one AuditEvent per notification
  insert(NotificationRead).from_select(...).returning(NotificationRead.notification_id)
  ... add_many([AuditEvent(..., action="notification.read", target_id=nid) for nid in notification_ids])
  ```
- Analysis: a single dump containing N unique P1 candidates creates N `notifications` rows (no aggregation, no per-run cap). `mark_all_read` then materialises one `AuditEvent` ORM object per unread notification and flushes them in one transaction. There is no rate limit on the endpoint and no bound on `len(notification_ids)`.
- Attack path / abuse scenario: an attacker publishes a large in-scope credential dump → tens of thousands of P1 notifications → the next `read-all` from any analyst holds a very large transaction and inserts an equal number of audit rows. The first call is the expensive one; subsequent calls return `marked: 0`.
- Impact: resource abuse (DB bloat in `notifications` and `audit_events`, long transaction, memory in the API process).
- Remediation: cap `mark_all_read` to a page (e.g. the 200 most recent) or write a single summary audit event (`{"marked": N}`) instead of one per notification; aggregate P1 notifications per run.

---

### BL-11 SSE run-log stream: API-key callers are never re-validated mid-stream, streams are unbounded and self-renewing on orphaned runs

- Severity: Low · Confidence: High · Status: new
- Location: `backend/app/api/run_logs.py:39-96`; `backend/app/api/pipeline_routers.py:665-686`; `backend/app/workers/tasks.py:161-169`
- Evidence:
  ```python
  # run_logs.py:51-54 — re-check only when jwt_claims is present (browser sessions)
  if jwt_claims is not None:
      user = await get_active_jwt_user(session, UUID(jwt_claims.sub), jwt_claims)
      if user is None or user.role not in {Role.ADMIN.value, Role.ANALYST.value}: return
  ...
  while True:            # :48 — only exits when the run leaves RUNNING/QUEUED
      async with factory() as session: ...
      await asyncio.sleep(_POLL_SECONDS)
  ```
- Analysis: revocation is enforced per poll only for browser JWTs; an API key keeps streaming after revocation (the delta added durable revocation at `backend/app/security/auth.py:90-98` / `backend/app/repositories/jwt.py`, but not for this stream). There is no per-user run ownership and no cap on concurrent streams; each stream opens a fresh DB session every second for up to nginx's `proxy_read_timeout 3600s` (`frontend/nginx.conf:16-17`). A run orphaned in `RUNNING` (worker crashed — see BL-01; there is no reaper) never terminates the generator, so the client reconnects indefinitely (`frontend/src/pages/RunDetailPage.tsx:77`, `:106`).
- Attack path / abuse scenario: a revoked or leaked API key with `findings:read` keeps reading run progress until the connection is closed; an analyst (or a script) can open many concurrent streams to multiply DB session churn.
- Impact: confidentiality (post-revocation read of run progress), availability (DB connection churn).
- Remediation: re-check API-key validity each poll (or cap the stream lifetime, e.g. 10 min, and require re-connect); cap concurrent streams per user; add an orphan-run reaper that fails runs whose `dwmon:run:job` lease has expired.

---

### BL-12 Scripted-collector `seen_ids` checkpoint is truncated to 2 000 while a run can add up to 1 000 ids

- Severity: Low · Confidence: Medium · Status: new
- Location: `backend/app/collectors/scripted.py:74`, `:142-146`; `backend/app/script_runtime/protocol.py:11`
- Evidence:
  ```python
  seen = [str(item) for item in (checkpoint.get("seen_ids") or [])][-2_000:]
  ...
  "seen_ids": list(dict.fromkeys([*seen, *fetched, *ignored]))[-2_000:]
  ```
- Analysis: `MAX_ITEMS = 1000` per run, so the 2 000-id window is only two runs deep. On the third run the oldest ids are dropped and the broker is told those items are unseen (`runner.py:173-177` validates but does not persist them), so they are re-discovered, re-downloaded and re-scanned. Findings are deduplicated at ingest, so no duplicate rows, but the download budget (`policy.max_download_bytes`) is spent on already-processed items.
- Attack path / abuse scenario: a scripted source whose discovery endpoint keeps returning a stable set of >2 000 item ids. Every run re-downloads the tail.
- Impact: cost/quota (download budget), wasted worker time.
- Remediation: keep the full seen set up to a larger cap, or store a "high-water mark" instead of a truncated list.

---

### BL-13 `FloodWaitError` sleep is unbounded and outside the `max_run_minutes` budget

- Severity: Low · Confidence: High · Status: new
- Location: `backend/app/collectors/telegram_channel.py:616-623`, `:457-461`
- Evidence:
  ```python
  except FloodWaitError as exc:
      await asyncio.sleep(int(exc.seconds) + 1)
  ```
- Analysis: `exc.seconds` comes from the upstream Telegram response and is slept on without a cap. The `max_run_minutes` check runs only between downloads (`:457-461`), so a large flood wait inside `_download_parallel` blocks the run, holds the session flock and the source advisory lock for the full duration, and is not cancellable (BL-04/BL-08).
- Attack path / abuse scenario: an account that trips Telegram's flood limiter (e.g. by aggressive `download_connections`) receives a multi-hour wait; the source is pinned for that long.
- Impact: availability.
- Remediation: cap the sleep (e.g. `min(exc.seconds, remaining_budget)`) and raise `CollectorSessionError` when it would exceed the run budget.

---

## Checked and clean

- **HIBP quota cannot be reset or bypassed** (`backend/app/enrichers/quota.py:25-51`, `backend/app/repositories/quota.py:15-34`, `backend/app/services/hibp_service.py:29-43`). `consume()` increments before the HTTP call (a failed lookup still burns budget), `is_blocked` and `consume` agree on `used >= limit`, and the 429/403 breaker is checked before the limit. `PATCH /sources/{id}` only writes `limit` and preserves `used`/`reset_at`/`circuit_open_until` (`pipeline_routers.py:488-496`). `_clear_fetch_retry` and `_record_fetch_failure` re-read the row with `populate_existing=True` + `FOR NO KEY UPDATE` (`backend/app/repositories/sqlalchemy.py:254-257`) before rewriting `quota_state`, so a concurrent quota transaction is not clobbered — the delta's separate-transaction design holds. `SourceUpdateRequest` has `extra="forbid"` and no `quota_state` field, so the state is not client-writable. `dry_run` returns before the HIBP call (`runner.py:366-367`), so a dry run consumes no quota. The per-source advisory lock (`backend/app/db/source_runs.py:35-48`) prevents two workers from exceeding one source's budget concurrently; budgets are intentionally per-source, not global.
- **Dry runs write no findings, artifacts, alerts, checkpoints or output** (`runner.py:298-308`, `:366-367`, `:444-449`, `:492-500`, `:504`). They do create a `pipeline_runs` row plus `run_stages` (intentional preview) and they do perform live fetches, which is the point of a dry run. `dry_run` does not clear the fetch-retry state (`runner.py:189`).
- **Retention purge cannot be steered outside the artifact directory.** `Artifact.storage_path` is only ever written by `retain_if_small` as `artifact_dir / f"{uuid12}_{sha16}_{sanitised}.enc"` with the name sanitised to `[A-Za-z0-9._-]` and truncated to 200 bytes (`retention_service.py:43-57`). `purge_expired` unlinks only when no un-purged row references the path (`retention_service.py:89-99`). Retro-rescheduling (`repositories/sqlalchemy.py:353-380`) only ever shortens `expires_at` (`min(deadlines)`), and `_expired_artifacts` re-applies current limits to legacy rows (`:382-393`). Catch-up after a missed 04:00 UTC window is bounded to ≤24 h by `purge_at` (`scheduler.py:110-123`), and the purge job carries its own lease heartbeat (`tasks.py:197-215`). A purge cannot delete bytes a running job still needs: nothing in the pipeline reads a retained artifact back during a run.
- **Source-level mutual exclusion and lease consistency.** `pg_try_advisory_lock` is taken on a `NullPool` connection that is closed at the end of the run, and the `before_cursor_execute` guard prevents a reconnected session from writing without the lock (`source_runs.py:70-81`). `job_timeout = 86_400 * 30` is deliberately paired with a 120 s lease renewed every 30 s (`tasks.py:74-119`, `:222-230`); ARQ does not requeue a job whose worker died, so the shortened in-progress TTL cannot cause a double run — it only makes the key expire sooner, which is harmless. A crashed worker releases the advisory lock when its connection closes, so a source cannot be held forever by a dead process (the 24 h scheduler blackout is BL-01, not a lock leak).
- **Notification read state is correctly per-user.** `notification_reads` is keyed on `(notification_id, user_id)` with `ON CONFLICT DO NOTHING` (`repositories/sqlalchemy.py:434-460`, `backend/alembic/versions/0007_notification_reads.py`). `list_notifications` computes `read` via a correlated `EXISTS` for the calling user only, and `unread_only` filters on the same predicate, so one operator marking notifications read cannot hide a security alert from another. Pagination (`limit` 1-200, `offset` ≥ 0) is bounded and ordered by `(created_at DESC, id DESC)`, which is stable. The only issue is the audit-row volume (BL-10).
- **Scripted-collector approval cannot be bypassed or self-approved.** Upload creates a `draft` with `uploader_id` from the session (`script_routers.py:81-90`); `approve` requires an admin **browser session** (API keys are rejected at `:127`), `uploader_id != caller`, a matching `sha256`, and a conditional `UPDATE … WHERE status='draft' AND sha256=…` that is race-safe (`:130-141`); every denial is audited (`:99-115`). The digest is re-verified at bind time (`pipeline_routers.py:384-400`), at enable time (`:508-512`), and **at every run** (`collectors/scripted.py:76` → `services/collector_scripts.py:19-23`), so `revoke` takes effect immediately. The broker re-verifies `script_digest(code) == request["sha256"]` (`script_runtime/runner.py:171`) and re-validates the policy with `FetchPolicy.model_validate` (`:178`). Cookie hot-reload is per-job and confined to `DWMON_COOKIES_FILE` / `CREDENTIALS_DIRECTORY` (`runner.py:181-187`, `:228-248`); the cookie store is write-only in the API.
- **Exclusion-pattern cap is enforced at its single entry point.** `exclusion_patterns` is only writable through `PATCH /settings`, which enforces `max_length=64`, ≤256 chars per entry and `re.compile` (`backend/app/api/schemas.py:177`, `:192-208`). No other code path assigns `ScopeRule.exclusion_patterns`. The defect is the fail-open match path (BL-05), not the cap.
- **Stage and sink failure isolation.** A fetch failure marks PROCESS/INGEST/OUTPUT `SKIPPED` and the run `FAILED` (`runner.py:317-331`); a per-finding ingest exception is counted in `ingest_errors` and the run becomes `PARTIAL` (`:437-439`, `:573`); an output exception is collected per finding and the output stage becomes `FAILED` with a `safe_failure` class string (`runner.py:528-557`). `safe_failure` never serialises exception text (`services/run_log_failures.py:10-33`) and `ProgressCode.format` rejects non-`int` arguments (`domain/run_logs.py:44-56`), so the SSE stream and `log_excerpt` carry no collector-controlled free text. Verified that every collector's `logs` list is built from integers only (`manual_upload.py:94`, `rest_api.py:116`, `scripted.py:147`, `telegram_channel.py:512`, `web_bs4.py:125`).
