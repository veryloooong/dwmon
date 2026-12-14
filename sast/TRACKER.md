# SAST remediation tracker

The [December 4 audit](./final-report.md#december-4-baseline) identified 35 findings and 10 items for manual review. Commit `daf1257` records the results. The original revision `6584f13` is no longer in the repository history.

**Last updated** 2026-12-14

## December 4 findings by severity

| Severity | Total | Fixed | Ignored | Open |
|---|---:|---:|---:|---:|
| Critical | 1 | 1 | 0 | 0 |
| High | 13 | 13 | 0 | 0 |
| Medium | 15 | 13 | 2 | 0 |
| Low | 6 | 5 | 1 | 0 |
| **Total** | **35** | **32** | **3** | **0** |

All 35 baseline findings are closed. The [December 11 review](./final-report.md#december-11-delta) covered the next 64 commits (`daf1257..7bef1b7`) and identified 54 items. Eight exposed gaps in earlier fixes. See [delta decisions](#delta-assessment--2026-12-11) for the status of each high and medium finding.

## Manual review

All 10 reviews are complete. The team fixed four issues and the owner accepted the other six.

| Item | Status | Current state and follow-up |
|---|---|---|
| Telegram archive extraction | Accepted | The collector disables symlink creation in `7z` and scans only regular files inside a fresh extraction directory. Symlink suppression was verified with the worker image. The owner accepted the extractor running with the worker's filesystem permissions. [Collector](../backend/app/collectors/telegram_channel.py#L177) |
| Collector scratch and session paths | Fixed | The deployment controls scratch storage and the Telegram session path. The API rejects per-source path overrides, and collectors ignore legacy overrides already saved in the database. [Telegram](../backend/app/collectors/telegram_channel.py#L227) · Secretline (`daf1257:backend/app/collectors/custom/secretline.py:343`) |
| Retained artifact path containment | Accepted | The owner accepted the residual risk from incorrect database paths. The retention service generates the path, and the UI and API expose retention limits only. [Retention service](../backend/app/services/retention_service.py#L75) |
| Admin-to-Admin account changes | Fixed | A PostgreSQL transaction lock serializes account updates. The API rechecks the acting Admin and preserves the last-active-Admin guard before committing the update and audit event. The owner approved peer Admin password resets. [User update route](../backend/app/api/routers.py#L295) |
| Triage transition rules | Accepted | The owner accepted #22. Severity and verification status remain independently editable. |
| Audit trail tamper evidence | Accepted | The owner accepted the risk of undetected changes by database or host operators. The application appends audit events. [Audit model](../backend/app/db/models.py#L289) |
| Plaintext export auditing and limits | Fixed | #3 added export audit events, row caps, and per-user rate limits. [Export routes](../backend/app/api/routers.py#L689) |
| Admin-authored collector settings | Accepted | The owner approved Admin control of the supported settings. The API rejects unsupported keys for each collector kind and validates outbound URLs and ripgrep arguments. [Source config validation](../backend/app/api/pipeline_routers.py#L53) |
| Login throttling | Fixed | Before password verification, the API atomically limits login attempts in Redis to five per minute per IP and username pair and thirty per minute per IP. Throttled requests receive `429` with `Retry-After`. Compose trusts client addresses from the bundled proxy. [Login route](../backend/app/api/routers.py#L151) · [Bundled proxy](../frontend/nginx.conf) |
| Notification audience | Accepted | The owner approved sharing the alert feed across authenticated roles, including Read-only. Read state is per user, and pipeline failure notifications use sanitized summaries. [Notification route](../backend/app/api/pipeline_routers.py#L672) · [Failure summaries](../backend/app/services/run_log_failures.py#L10) |

## Critical

- [x] **#1** — Publicly known default HS256 signing secret allows full token forgery (`JWT`) — Fixed in `f2a143` (removed hardcoded default, fail-closed startup validation, `MIN_JWT_SECRET_LENGTH = 32`).

## High

- [x] **#2** — Ripgrep `--pre` argument injection via unvalidated source `config` enables arbitrary binary execution (`RCE`) — Fixed (`validate_rg_pattern` at API + `scan_scope_lines`, `-e` + `--` on `rg`, `--` on `7z`, `timeout=300`).
- [x] **#3** — Bulk plaintext credential export with no audit trail, no row cap, and no rate limit (`Business Logic`) — Fixed in `e0d5272` (audited `findings.export`, 50,000 row cap, sliding-window rate limit).
- [x] **#4** — `GET /api/v1/sources` returns full Admin-only collector `config` to any authenticated principal (`IDOR / Missing Auth`) — Fixed in `8333dc3` (redacted for non-admins, secret keys stripped/masked).
- [x] **#5** — API-key entitlement model is advisory: scopes unenforced on read routes, `expires_at` unchecked, no revocation route, `*` accepted (`IDOR / Missing Auth / Business Logic`) — Fixed in `d42d1f7` (allowlist, read-route scopes, `expires_at` enforcement, `DELETE /api/v1/auth/api-keys/{key_id}`).
- [x] **#6** — SSRF-01: `web_bs4` collector fetches admin-controlled URL with response read-back (`SSRF`) — Fixed (`ssrf.py` write-time + connection-layer IP-pinned `PinnedAsyncNetworkBackend`, `follow_redirects=False`, DNS-rebinding regression tests).
- [x] **#7** — Secretline download path built from unsanitized remote `data-file-id` (`Path Traversal`) — Fixed in `3a1a27e` (`_SAFE_FILE_ID_RE`, `_safe_download_dest()`).
- [x] **#8** — SSRF-02: `secretline` `base_url` reaches `urllib.request.OpenerDirector.open` (`SSRF`) — Fixed (`ssrf.py` HTTPS + host allowlist, explicit `HTTPSHandler`-only opener with validating redirect handler).
- [x] **#9** — SSRF-03: stored `webhook_url` used verbatim as outbound POST destination (`SSRF`) — Fixed (`ssrf.py` HTTPS-only write-time + connection-layer IP-pinned `PinnedAsyncNetworkBackend`, `follow_redirects=False`).
- [x] **#10** — SSRF-04: Secretline mirror downloaders (`curl`/`megadl`) fetch scraped remote URLs (`SSRF`) — Fixed (parsed exact-host `https` allowlist in `extract_mirrors`, dropped `curl -L`, IP-pinned `curl --resolve`).
- [x] **#11** — Ephemeral Fernet key fallback silently destroys credential decryptability across processes and restarts (`Business Logic`) — Fixed (removed ephemeral fallback in `config.py`, fail-closed Fernet validation, required in `docker-compose.yml`, offline-only ephemeral key in `cli.py export-openapi`).
- [x] **#12** — Manual upload injects fabricated findings and P1 alerts with no audit trail and no size limit (`Business Logic`) — Fixed in `4c83d6d` (bounded request size, audited `oathnet_html.upload`, unverified upload alerts suppressed).
- [x] **#13** — Admin-configured `company_domains` ignored by severity classification and Telegram/Secretline scope filters (`Business Logic`) — Fixed in `4c83d6d` (saved scope enforced through collection and severity classification).
- [x] **#14** — No failure isolation between pipeline stages — one bad observation or webhook failure discards the whole run (`Business Logic`) — Fixed (length validation/clamping, safe exclusion regex compile, per-row savepoint isolation, P1 alerts persisted before output, isolated Redis/Webhook sinks marking run `partial` instead of rolling back ingested data).

## Medium

- [x] **#15** — Soft-deleted findings remain revealable, listable, and counted (`Business Logic / IDOR`) — Fixed (reveal `409`, `read_only` blocked on `include_deleted=true` [`403`] & direct GET [`404`], `account.finding_count` + `highest_severity` recomputed on soft-delete/restore).
- [x] **#16** — `GET /api/v1/settings` discloses SIEM webhook destination and monitoring scope to every authenticated principal (`IDOR / Missing Auth`) — Fixed (`GET /api/v1/settings` restricted to `ADMIN` only, `Settings` nav hidden for non-admins).
- [x] **#17** — Run stage log excerpts and SSE log stream readable by `read_only` principals (`Missing Auth`) — Fixed (`GET /runs/{id}/stages` and `/logs` restricted to `ADMIN` and `ANALYST`).
- [x] **#18** — No JWT revocation — 8-hour tokens survive logout and admin password reset (`JWT`) — Fixed (server-side logout revokes the current JWT, password resets invalidate all JWTs for the account, and active JWT-authenticated log streams recheck authorization).
- [x] **#19** — False-positive and verified-invalid findings exported as live plaintext credentials (`Business Logic`) — Fixed (`ExportService._load_active_rows` excludes `false_positive` and `verified_invalid`).
- [x] **#20** — Notification read-state is global, writable by any authenticated principal, and unaudited (`IDOR / Missing Auth / Business Logic`) — Fixed (per-user read state, Analyst/Admin mutations, a dedicated API key scope, and one audit entry per acknowledgment).
- [x] **#21** — No last-admin protection and no non-empty scope validation (`Business Logic`) — Fixed (last active admin protected in `PATCH /users/{id}`; non-empty `company_domains` enforced in `ScopeSettingsUpdateRequest`).
- [x] **#22** — Severity / verification-status cross-field rules unenforced (`Business Logic`) — Ignored at the owner's request.
- [x] **#23** — Admin exclusion patterns are unvalidated regexes applied to untrusted content (`Business Logic`) — Fixed (validate syntax and length, accept up to 64 patterns per settings update, remove duplicates, and share a 5 ms search budget across all rules and fields for each observation. Pipeline processing runs off the API event loop).
- [x] **#24** — Secretline dry run registers external accounts, and transient download failures permanently skip files (`Business Logic`) — Ignored at the owner's request.
- [x] **#25** — Cron schedule not enforced for `web_bs4` sources (`Business Logic`) — Fixed in `4c83d6d` (the collector saves `last_run` for the scheduler's cron check).
- [x] **#26** — Cron expressions never validated server-side (`Business Logic`) — Fixed (`croniter.is_valid` enforced in `SourceCreateRequest` and `SourceUpdateRequest`).
- [x] **#27** — Quota guard and 429/403 circuit breaker are dead code; `quota_alerts` never fires (`Business Logic`) — Fixed (per-source HIBP budgets and shared cooldowns, ingestion metrics for skipped and failed lookups, and active Overview alerts).
- [x] **#28** — No concurrency guard on runs of the same source (`Business Logic`) — A PostgreSQL advisory lock covers each source through the final commit. Overlapping manual runs, dry runs, and uploads return HTTP 409. Scheduled jobs skip busy sources. Owner confirmed rollout.
- [x] **#29** — Permanently failing sources retry forever with no backoff and flood notifications (`Business Logic`) — Deployed. Scheduled fetch retries wait at least 5, 10, 20, and 40 minutes, then pause after five consecutive failures. The first failure and the pause each generate an alert. A successful manual run resumes scheduling.

## Low

- [x] **#30** — JWT signing secret validated by length only — weak operator-chosen secrets accepted (`JWT`) — Require hex-encoded key material of at least 32 bytes and reject low-diversity, repeated, and sequential values.
- [x] **#31** — FastAPI documentation and OpenAPI schema unauthenticated and reachable on host (`Missing Auth`) — Accepted as intended by the owner.
- [x] **#32** — OathNet HTML / ULP manual upload endpoint accepts any file type with no validation (`File Upload`) — Fixed in `4c83d6d` (`.html`/`.htm` extension check, filename sanitization, bounded upload size).
- [x] **#33** — Upload OathNet HTML — Analyst-level endpoint performs Admin-only source creation (`Missing Auth`) — Initial upload source creation requires Admin access and writes a source creation audit event.
- [x] **#34** — Source-kind enum and collector registry disagree (`Business Logic`) — Secretline can be created through the API and UI. Unsupported legacy kinds are skipped during scheduling and rejected before manual collection. Secretline runs serialize access to shared files.
- [x] **#35** — Artifact retention collides on content hash and does not react to policy changes (`Business Logic`) — Fixed (per-artifact storage paths, audited expiry updates when retention limits are lowered, and catch-up for overdue purges after a missed 04:00 UTC window).

---

## Delta assessment — 2026-12-11

The [delta report](./final-report.md#december-11-delta) covers `daf1257..7bef1b7` (64 commits, 137 files, ~15.4k insertions). It flags gaps in earlier fixes and excludes duplicate reports of the 35 baseline findings.

| Severity | New | Incomplete fix / residual | Total |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 2 | 0 | 2 |
| Medium | 11 | 5 | 16 |
| Low | 29 | 3 | 32 |
| Informational | 4 | 0 | 4 |
| **Total** | **46** | **8** | **54** |

Reviewers found no SQL injection, XSS sink, XXE, SSTI, GraphQL issue or hardcoded secret. Reviewers found no missing authentication checks on the routes covered by the delta. The scripted collector’s outbound request controls held during review.

### High

- [x] **D-01** — Deterministic `sched:` job id freezes a `catch_up` source for up to 24 h when a run does not advance `checkpoint.last_run` — Fixed (`scheduled_slot_id` derives slot from `croniter(cron_expr, now + 1us).get_prev()` instead of `checkpoint.last_run`).
- [x] **D-02** — Telegram archive zip-bomb DoS — Fixed (pre-extraction `7z l -slt` check, live extraction watchdog + post-extraction verification enforcing 20 GiB / 50k member caps, and single batched recursive `rg` scan; letting an in-flight download finish past `max_run_minutes` accepted as intended by owner).

### Medium

- [x] **D-03** — Sandbox script runs as the same uid that owns the shared socket volume and can hijack `sandbox.sock` for every later run — Fixed (`script-sandbox` isolates untrusted scripts as dedicated non-root `uid/gid 10002` with `0` caps inside `start_new_session=True`, `/run/dwmon-script-sandbox` is `0750 0:10001`, `os.killpg` + uid process sweep + Docker `init: true` reap all forked/`setsid` grandchildren, and `sandbox.sock` inode integrity verified on every connection; verified live in Docker).
- [x] **D-04** — Two-administrator script approval is satisfiable by one compromised admin (`uploader_id != caller.id` only) — Fixed (CLI-only admin lifecycle: `POST /api/v1/users` rejects `role=admin`, `PATCH /api/v1/users/{id}` rejects promotion to `admin` and password reset on another `admin`; added `dwmon reset-password` CLI command and updated `UsersPage.tsx`).
- [x] **D-05** — Run cancel is not enforced after the fetch stage; an API-triggered run cannot be aborted and overwrites `CANCELLED` with `SUCCEEDED` — Fixed (`PipelineRunner` probes committed run status across `PROCESS`/`INGEST`/`OUTPUT` and before final commit, rolling back uncommitted writes and preserving `CANCELLED`; `_fail_interrupted_run` expires cached state before checking status; manual API runs register child `asyncio.Task`s on `app.state.active_manual_runs` so `POST /runs/{id}/cancel` aborts them in-flight).
- [x] **D-06** — `web_bs4.skip_if_regex` is an unvalidated, unbounded `re` pattern applied to untrusted scraped text on the worker event loop; `pagination.max_pages` unbounded — Fixed (`skip_if_regex` validated via `validate_bounded_regex` and executed off-loop via 5 ms fail-closed `bounded_regex_search`; `pagination.max_pages` validated and clamped to `1..100`).
- [x] **D-07** — Bounded exclusion matching fails open on budget exhaustion or an uncompilable pattern; validator compiles with `re` while matching uses `regex` — Fixed (`is_excluded_match` caches compiled `regex` patterns, fails closed on timeout/budget exhaustion with warning log, and `ScopeSettingsUpdateRequest` validates with the same `regex` `VERSION0` engine).
- [x] **D-08** — `_is_public_ip` never consults `is_global`, so CGNAT `100.64.0.0/10` (Alibaba metadata `100.100.100.200`) passes as public; `rest_api` does not require HTTPS — Fixed (`_is_public_ip` unwraps IPv4-mapped IPv6 and requires `ip.is_global`; `RestSourceConfig` and `RestApiCollector` enforce `require_https=True`; host allowlist omitted per owner direction).
- [x] **D-09** — Login throttle keying — **withdrawn 2026-12-11 after live verification.** uvicorn 0.56.0 defaults `proxy_headers=True` and resolves `forwarded_allow_ips` from `FORWARDED_ALLOW_IPS=172.30.253.2`, so `ProxyHeadersMiddleware` is installed and the limiter keys on the real client address; a spoofed `X-Forwarded-For` is overwritten by nginx and ignored on the direct port. Retained as informational: the behaviour depends on that compose key, successful logins consume budget, and host traffic to `:8000` shares one bucket.
- [x] **D-10** — SSE run-log stream has no concurrency cap and no lifetime bound; two DB sessions per second per stream — Fixed. Limit two streams per account and eight per API process, close each stream after 15 minutes, and use one session per poll. The browser retries temporary `429` responses with bounded backoff.
- [x] **D-11** — SSE run-log stream never revalidates API-key callers mid-stream — Fixed. Each poll resolves the validated key ID and checks revocation, expiration, scopes, and the original owner's status and role before reading logs.
- [x] **D-12** — The `run_id` filter on `GET /findings` lacked a supporting index. Alembic revision `0008_finding_first_run_index` adds a non-unique index on `findings.first_run_id` for the count and page queries.
- [x] **D-13** — Fixed. Mark All acknowledges at most 500 notifications per request and records one audit event per batch. The UI completes all batches.
- [x] **D-14** — Fixed. The scheduler prunes run-log events older than 30 days in bounded batches. Each run can record up to 1,000 progress events, and fetch excerpts are capped at 50 collector log entries and 8,192 characters.
- [x] **D-15** — Fixed. Changes to account activation or role rotate the JWT version. Repeating the current settings preserves the session.
- [x] **D-16** — Revoking an approved collector script does not stop an in-flight run. Ignored at the owner's request.
- [x] **D-17** — Telegram can re-download messages whose seen IDs fall out of the checkpoint. Ignored at the owner's request.
- [x] **D-18** — Fixed. Telegram runs wait up to five minutes for a session lock. Source validation and dry runs retain the two-second limit. Run cancellation interrupts the wait.
- [x] **D-19** — Fixed. Failed/timed-out `7z` extraction is isolated per message (emitting `WARN` `SKIP_EXTRACT_FAILED` without aborting the run), keeps the message retryable once (`extract_failures` cap = 2 attempts before marking seen to prevent channel poison-pilling), tolerates non-fatal `7z` `rc=1` warnings, and tries candidate passwords from captions, UTF-16 code/spoiler entities, adjacent/reply/album messages, pinned/bio text, and `config.archive_passwords`. **Partially verified 2026-12-14 (E-13):** the isolation catches only `TelegramArchiveExtractionError` and `TimeoutError`; a ripgrep `RuntimeError` or the 300 s `subprocess.TimeoutExpired` still aborts the whole run.

### Low and informational

32 Low items (D-20 … D-51) and 3 informational (D-52 … D-54) are listed in [the combined report](./final-report.md#low-grouped). They cover script-runtime hardening (broker network position, no rlimits/seccomp, dead `bwrap` path), cookie-jar storage and scoping, the removed run-log redaction pass, upload bounds, downloader flags, extraction as root, retention path containment, API-key ownership, frontend cache and headers, and audit gaps.

### Phase 4 assistant prerequisites

The [Phase 4 review](./final-report.md#phase-4-readiness) identified these prerequisites for the BYOK assistant.

- Validate the syntax of `base_url` on save and pin the destination when connecting to a user-selected host. Add the missing `assistant_settings` table and migration.
- Provide a dry run that works on Postgres. `PipelineRunner.run_source` requires a non-null `sources` foreign key.
- Redact `source_url` and `legacy_metadata.extra_tokens` at runtime. Run-log redaction was removed (D-25).
- Audit assistant actions, enforce durable limits on request rates, rounds and messages, and reuse D-11's API-key revalidation for assistant streams.
- Add `openai` to `pyproject.toml` and update `safe_failure` to handle `openai` exceptions.

## December 14 follow-up — Phase 4, Phase 5 and delta fix verification

The [follow-up review](./final-report.md#december-14-follow-up--phase-4-phase-5-and-the-delta-fixes) covers `180e3fc..HEAD` (29 commits, 118 files, ~11.1k insertions). The December 11 baseline commit was rewritten and is now `180e3fc`.

| Severity | New | Incomplete fix | Total |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 0 | 0 | 0 |
| Medium | 11 | 2 | 13 |
| Low | 18 | 0 | 18 |
| Informational | 6 | 0 | 6 |
| **Total** | **35** | **2** | **37** |

Reviewers found no plaintext, ciphertext, password hash, cookie, session value or key leaving through the assistant or the MCP server, and `reveal_password` is absent from both tool sets.

### Fix verification

D-10, D-11, D-12, D-13, D-14, D-15 and D-18 are complete, with the caveats listed in the [report](./final-report.md#verification-of-the-december-11-fixes). D-19 is partial (E-13). D-01 to D-09 showed no regression.

### Medium

- [x] **E-01** — Assistant audit records capture neither the egress destination nor the disclosed data — Fixed in `d995385` (audit diffs record `provider_host`, `model`, safe tool `args` summary, and `result_count` across `assistant.settings`, `assistant.test_provider`, `assistant.chat`, and `assistant.tool`).
- [x] **E-02** — The chat credential filter is a label detector, and its `dwmon_` pattern cannot match a real key; an unlabelled password pasted into chat reaches the provider — Fixed in `4343105` (`app.security.secret_filter` combines `detect-secrets` vendor/format plugins, `dwmon_[A-Za-z0-9_-]{16,}`, modern `sk-` keys, unquoted secret assignments, URL/bare `user:pass@host`, ULP lines via `parse_ulp_line`, and unlabelled high-entropy tokens; tested with real generated `ApiKeyService.generate_key()` keys).
- [x] **E-03** — `/assistant/chat` has no token, cost or concurrency budget — Fixed in `3254934` (`RunLogStreamLimiter` caps `/assistant/chat` at 2 concurrent streams/user and 8 total; per-chat output token ceiling `4096` + durable 24 h per-user token budget `assistant_daily_token_budget=100_000` enforced under row lock from `assistant.usage` audit rows).
- [x] **E-04** — The provider key cannot be deleted and the assistant cannot be disabled — Fixed in `d995385` (admin-only idempotent `DELETE /api/v1/assistant/settings` audited as `assistant.settings_delete`, returning `409` on `/assistant/chat` without contacting a provider; added `"Remove provider"` UI button).
- [x] **E-05** — `/mcp` resolves API keys before any rate limit applies — Fixed in `3254934` (pre-auth IP sliding-window rate limiter `120`/min checked before Postgres key resolution + bounded 30 s negative-lookup cache for invalid key hashes).
- [x] **E-06** — `GET /mcp` opens unbounded streams with no cap and no server-side timeout — Fixed in `3254934` (`GET /mcp` SSE streams capped via `RunLogStreamLimiter` at 2/key and 8 total with a 15-minute server-side lifetime timeout and clean ASGI EOF + slot release).
- [x] **E-07** — Attacker-controlled strings reach the external model through MCP with no untrusted-data marking — Fixed in `d995385` (added untrusted-data framing to MCP `instructions` and `_data_classification` / `_notice` markers to every tool result payload).
- [x] **E-08** — The Telegram multi-password loop multiplies per-archive work about sixteen times with no default run budget. Ignored at the owner's request.
- [x] **E-09** — Retained failed archives have no per-run or per-source cap. Ignored at the owner's request.
- [x] **E-10** — Plaintext credential exports are served without `Cache-Control: no-store` — Fixed in `d995385` (`Cache-Control: no-store` set on `/exports/csv`, `/exports/xlsx`, and `/exports/xlsx-redacted`).
- [x] **E-11** — An unguarded `JSON.parse` of an assistant SSE frame kills the chat stream — Fixed in `d995385` (`streamChat` wraps `JSON.parse` and validates frame payload shapes so malformed SSE frames drop cleanly without aborting chat or exposing parser errors).
- [x] **E-12** — The React Query cache still survives sign-out, and the new admin-only provider dataset joins it — **incomplete fix of D-41** — Fixed in `d995385` (`AuthProvider` calls `queryClient.clear()` on `logout`, `login`, and invalid-token `loadMe` error).
- [x] **E-13** — Telegram per-message isolation does not cover ripgrep failures — **incomplete fix of D-19** — Fixed in `d995385` (Telegram per-message catch now handles `subprocess.TimeoutExpired` and `RuntimeError` from `rg`, isolating the message, retaining the archive, and recording `extract_failures`).

### Low and informational

18 Low items (E-14 … E-31) and 6 informational (E-32 … E-37) are listed in the [report](./final-report.md#low-and-informational-findings).

### Deployment state

`api`, `ui`, `worker` (2 replicas), and `scheduler` are rebuilt and running current `HEAD`. The D-03 sandbox fix is live. The database is at Alembic `0011_assistant_endpoint`.
