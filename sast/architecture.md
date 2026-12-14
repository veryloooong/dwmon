# dwmon architecture

[December 4 baseline](#december-4-baseline) · [December 11 delta](#december-11-delta) · [Remediation tracker](./TRACKER.md)

The baseline describes the system assessed on December 4, 2026. For components that changed, use the December 11 snapshot.

## December 4 baseline

### Assessment scope

- Repository: `/home/ubuntu/Downloads/dwmon`
- Revision assessed: `6584f13`
- Scope: backend, frontend, database schema, collectors, workers, deployment configuration, CLI, and tests.
- Runtime data directories, session files, retained artifacts, exports, and `.env` contents are outside source-analysis scope.
- Phase 4 AI assistant and Phase 5 MCP server are contract-only; no application routes or UI are mounted.

### Technology stack

| Category | Details |
|---|---|
| Languages | Python 3.12; TypeScript 5.9; JavaScript/Node.js 22 for build tooling; shell, SQL, nginx configuration |
| Backend frameworks | FastAPI, Pydantic 2, SQLAlchemy 2 async, Alembic, Typer, ARQ |
| Collection libraries | Telethon, BeautifulSoup, lxml, httpx, `urllib.request`, croniter |
| Frontend frameworks | React 19, React Router 7, Vite 6, Mantine 7, TanStack Query 5, TanStack Table 8, Mantine Charts/Recharts |
| Package managers | `uv` with `backend/uv.lock`; npm with `frontend/package-lock.json` |
| Databases | PostgreSQL 16 through asyncpg/SQLAlchemy; Telegram Telethon SQLite session; SQLite/aiosqlite in tests |
| Queue/cache/events | Redis 7; ARQ queues `dwmon:fast` and `dwmon:heavy`; Redis Streams for findings and run events |
| Auth mechanism | Local Argon2id users; HS256 JWT bearer tokens; `dwmon_` bearer API keys stored as SHA-256 hashes with scopes; Admin/Analyst/Read-only roles |
| Encryption | Fernet for leaked passwords and retained artifacts; SHA-256 prefixes for password correlation; SHA-1 k-anonymity prefix for HIBP lookup |
| Infrastructure | Docker Compose; backend Python slim image; frontend Node build followed by nginx; host-mounted PostgreSQL, Redis, artifact, scratch, and Telegram session directories |
| External services | Telegram MTProto, Secretline and its download mirrors, arbitrary configured HTTP(S) pages, HIBP Pwned Passwords, configured SIEM/webhook endpoints |
| File formats | HTML, ULP text, CSV, XLSX, ZIP/RAR/7z archives, JSON checkpoints/configuration, OpenAPI JSON |
| Tests | pytest/pytest-asyncio, Vitest/Testing Library, Playwright, TypeScript contract tests |

### Application components

The API, scheduler and two workers run the same Python codebase in separate processes. Analysts use a React single-page application to work with `dwmon`.

#### Browser and API tier

- `frontend/src/main.tsx` initializes Mantine, TanStack Query, authentication state, and React Router.
- `frontend/src/App.tsx` exposes login plus protected Overview, Findings, Accounts, Runs, Notifications, Sources, Settings, Audit, and Users views.
- `frontend/src/api/client.ts` sends requests to `/api/v1`, attaches the bearer token from `localStorage`, handles JSON errors, downloads exports, uploads OathNet HTML, and reads run-log SSE responses.
- nginx serves the compiled SPA and proxies `/api/` to `api:8000` with buffering disabled.
- FastAPI mounts two routers under `/api/v1`: `backend/app/api/routers.py` and `backend/app/api/pipeline_routers.py`.

#### Application and persistence tier

- `backend/app/domain/` contains pure enums, classifiers, normalization, password masking, deduplication, and legacy parsing.
- `backend/app/repositories/` defines repository protocols and SQLAlchemy implementations.
- `backend/app/services/` contains authentication, triage, reclassification, export, migration, retention, and notification use cases.
- `backend/app/db/models.py` defines 11 core tables: users, API keys, scope rules, sources, pipeline runs, run stages, artifacts, accounts, findings, notifications, and audit events.
- `backend/alembic/versions/0001_initial_schema.py` creates the initial PostgreSQL schema.
- API dependencies create an async SQLAlchemy session per request and resolve the current user from JWT or API key.

#### Collection and pipeline tier

- `backend/app/workers/scheduler.py` evaluates enabled source cron expressions every 60 seconds and enqueues deterministic ARQ jobs.
- `backend/app/workers/tasks.py` starts fast and heavy workers, builds the collector registry, runs source jobs, and schedules artifact purging.
- `backend/app/pipeline/runner.py` executes four stages: `fetch`, `process`, `ingest`, and `output`.
- Registered collectors are `web_bs4`, `manual_upload`, `secretline`, and `telegram_channel`.
- `telegram_bot` has no registered collector. `rest_api` exists as a source enum but the Secretline plugin registers under `secretline`.
- Collector observations become normalized `RawObservation` objects. Artifacts become `FetchArtifact` objects and are subject to retention policy.

#### Output and operations tier

- `backend/app/publishers/` maps redacted finding/run DTOs to `dwmon`, ECS, or OCSF formats.
- Redis Streams and HTTP webhooks are independently toggleable through `scope_rules.output_settings`.
- `backend/app/enrichers/hibp.py` sends only the first five SHA-1 characters of a password to HIBP.
- `backend/app/services/retention_service.py` encrypts retained small artifacts and records metadata for large or expired artifacts.
- `backend/app/cli.py` provides administrative user creation, legacy CSV migration, checkpoint import, and OpenAPI export.

### Data flow

#### 1. Authentication

1. Browser posts username/password to `POST /api/v1/auth/login`.
2. `AuthService` loads the user from PostgreSQL, checks active state, and verifies the password with Argon2id.
3. API returns an HS256 JWT containing user ID, username, role, issued-at, and expiration claims.
4. Browser stores the token in `localStorage` and sends it as `Authorization: Bearer`.
5. `get_current_user` validates either a JWT or a `dwmon_` API key, loads the active user, and records API-key scopes on request state.
6. `require_roles` applies role and optional API-key scope checks.

#### 2. Analyst read and triage

1. React pages query FastAPI through TanStack Query.
2. Routers apply authentication/authorization and construct repository filters.
3. Repositories query PostgreSQL through SQLAlchemy expressions.
4. `FindingOut` returns usernames, domains, source metadata, masked passwords, password length, and SHA-256-derived correlation data; it omits plaintext and ciphertext.
5. Analyst/admin reveal calls `POST /api/v1/findings/{id}/reveal`.
6. `TriageService` decrypts the password with Fernet, writes an audit event, and returns plaintext to the authorized caller.
7. Triage updates, soft deletion, and restoration modify findings and write audit events. Soft deletion requires a reason.

#### 3. Source configuration and execution

1. An admin creates or updates a source through `/api/v1/sources`.
2. Source kind, queue, cron expression, catch-up flag, and arbitrary JSON configuration are stored in PostgreSQL.
3. A manual/dry run endpoint constructs `PipelineRunner` inside the API process.
4. Scheduled runs are selected by the scheduler and placed on the fast or heavy ARQ queue.
5. A worker resolves the collector by source kind and passes merged source configuration, checkpoint, and dry-run state to it.
6. Collector output is logged as run stages and metrics in PostgreSQL.

#### 4. Fetch and external content processing

- `web_bs4` performs configured HTTP(S) requests, parses HTML with BeautifulSoup/lxml, applies CSS selectors/regexes, and emits observations.
- `manual_upload` parses uploaded OathNet HTML or ULP text entirely in-process and returns the uploaded bytes as an artifact.
- `telegram_channel` uses a Telethon session, serializes session access with `fcntl.flock`, downloads eligible attachments to disk, extracts supported archives with `7z`, scans content with `rg`, and deletes temporary files.
- `secretline` crawls an index, may create and persist an authenticated session, follows supported mirror links, downloads files with `curl` or `megadl`, scans them with `rg`, and deletes downloads.
- External content is converted into `RawObservation` fields containing domain, username, password, source metadata, dates, and optional provenance.

#### 5. Process and ingest

1. Pipeline normalizes domains and source URLs.
2. Empty domain/username observations and configured exclusion matches are rejected.
3. A SHA-256 dedupe key is built from username, password, domain, occurrence date, and source label.
4. In-run and database duplicates are suppressed.
5. Password status, identity class, and initial severity are classified.
6. Leaked plaintext passwords may be checked through the HIBP range API.
7. Accounts are upserted by lowercase username.
8. Findings store encrypted plaintext, masked value, length, SHA-256 prefix, HIBP count, provenance, severity, and verification state.
9. Source checkpoints are updated after successful non-dry-run ingestion.

#### 6. Output and retention

1. New findings are converted to redacted `FindingEventDTO` objects.
2. Selected mapper creates `dwmon`, ECS, or OCSF JSON.
3. Composite publisher writes to Redis Streams and/or an admin-configured HTTP webhook.
4. P1 candidates create in-app notifications.
5. Run completion events and metrics are persisted.
6. Small artifacts are Fernet-encrypted under the artifact directory with restrictive permissions; larger artifacts are recorded as immediately purged.
7. Fast worker runs a daily purge job for expired retained artifacts.

#### 7. Export and migration

- CSV and full XLSX exports decrypt active findings and return plaintext passwords to authorized Admin/Analyst callers with `exports:read`.
- Redacted XLSX masks passwords.
- `dwmon migrate-csv` reads legacy CSV, normalizes rows, encrypts passwords, deduplicates, and stores legacy provenance in `legacy_metadata`.
- `dwmon import-checkpoints` reads legacy JSON checkpoint files and seeds source configuration/checkpoints.

### Entry points

| Entry Point | Type | Auth Required | Description |
|---|---|---|---|
| `/api/v1/health` | HTTP GET | No | Liveness response |
| `/api/v1/auth/login` | HTTP POST | No | Username/password authentication and JWT issuance |
| `/api/v1/auth/me` | HTTP GET | Bearer | Current user identity |
| `/api/v1/auth/api-keys` | HTTP GET/POST | Admin; API-key `admin` scope | List or create scoped API keys |
| `/api/v1/users` | HTTP GET/POST | Admin; API-key `admin` scope | List/create users |
| `/api/v1/users/{user_id}` | HTTP PATCH | Admin; API-key `admin` scope | Role, active-state, and password updates |
| `/api/v1/overview/stats` | HTTP GET | Bearer | Aggregate findings, runs, source counts, and quota-alert state |
| `/api/v1/findings` | HTTP GET | Bearer | Filtered, sorted, paginated redacted findings |
| `/api/v1/findings/{finding_id}` | HTTP GET | Bearer | Redacted finding detail |
| `/api/v1/findings/{finding_id}/reveal` | HTTP POST | Admin/Analyst; `findings:reveal` | Decrypt and return plaintext password |
| `/api/v1/findings/{finding_id}` | HTTP PATCH/DELETE | Admin/Analyst; `findings:write` | Triage update or reasoned soft delete |
| `/api/v1/findings/{finding_id}/restore` | HTTP POST | Admin/Analyst; `findings:write` | Restore soft-deleted finding |
| `/api/v1/accounts` | HTTP GET | Bearer | Searchable, sortable, paginated accounts |
| `/api/v1/accounts/{account_id}` | HTTP GET | Bearer | Account and associated redacted findings |
| `/api/v1/settings` | HTTP GET | Bearer | Scope, retention, and output settings |
| `/api/v1/settings` | HTTP PATCH | Admin; API-key `admin` scope | Update settings and audit differences |
| `/api/v1/settings/reclassify` | HTTP POST | Admin; API-key `admin` scope | Reclassify active findings/accounts |
| `/api/v1/audit` | HTTP GET | Admin; API-key `admin` scope | Paginated audit events |
| `/api/v1/exports/csv` | HTTP GET | Admin/Analyst; `exports:read` | Plaintext credential CSV |
| `/api/v1/exports/xlsx` | HTTP GET | Admin/Analyst; `exports:read` | Plaintext multi-sheet XLSX |
| `/api/v1/exports/xlsx-redacted` | HTTP GET | Admin/Analyst; `exports:read` | Masked multi-sheet XLSX |
| `/api/v1/sources` | HTTP GET | Bearer | Source configuration, checkpoints, and quota state |
| `/api/v1/sources` | HTTP POST | Admin; API-key `admin` scope | Create source |
| `/api/v1/sources/{source_id}` | HTTP PATCH | Admin; API-key `admin` scope | Update source configuration/schedule |
| `/api/v1/sources/{source_id}/test` | HTTP POST | Admin; API-key `admin` scope | Synchronous collector dry run |
| `/api/v1/sources/{source_id}/run` | HTTP POST | Admin; API-key `admin` scope | Synchronous manual pipeline run |
| `/api/v1/runs` | HTTP GET | Bearer | Paginated pipeline runs |
| `/api/v1/runs/{run_id}/stages` | HTTP GET | Bearer | Stage status, metrics, and log excerpts |
| `/api/v1/runs/{run_id}/logs` | HTTP GET/SSE | Bearer | Stored stage-log snapshot as event-stream response |
| `/api/v1/notifications` | HTTP GET | Bearer | Paginated notifications |
| `/api/v1/notifications/{notification_id}/read` | HTTP PATCH | Bearer | Mark notification read |
| `/api/v1/uploads/oathnet-html` | HTTP POST multipart | Admin/Analyst; `findings:write` | Upload and ingest OathNet HTML/ULP content |
| `/docs`, `/redoc`, `/openapi.json` | FastAPI defaults | No application dependency | Framework-generated API documentation/schema |
| `/login` | Browser route | No | SPA login |
| `/`, `/findings`, `/accounts`, `/accounts/:id`, `/runs`, `/runs/:id`, `/notifications`, `/sources`, `/settings`, `/audit`, `/users` | Browser routes | Client login guard; backend authorization remains authoritative | Analyst workbench views |
| `dwmon create-admin` | CLI | Host/operator | Create local user |
| `dwmon migrate-csv` | CLI/file input | Host/operator | Import legacy CSV |
| `dwmon import-checkpoints` | CLI/file input | Host/operator | Import source checkpoints/configuration |
| `dwmon export-openapi` | CLI | Host/operator | Export OpenAPI schema |
| `app.workers.scheduler` | Scheduled process | Internal deployment | Evaluate source cron and enqueue ARQ jobs |
| `run_source_job` | ARQ job | Internal Redis queue | Run source pipeline |
| `purge_expired_artifacts_job` | ARQ cron job | Internal Redis queue | Delete expired retained artifacts |

### Trust boundaries

1. **Browser to nginx/API:** User-controlled URL parameters, JSON bodies, bearer tokens, multipart files, and response rendering cross from an untrusted browser into the application.
2. **Authentication boundary:** JWT/API-key credentials are converted into an authenticated `User`; invalid, expired, inactive, or missing credentials are rejected.
3. **Role/scope boundary:** Admin, Analyst, Read-only roles and API-key scopes separate read, triage, reveal, export, source administration, user administration, settings, and audit operations.
4. **API to PostgreSQL:** Authenticated request data becomes SQLAlchemy filter values, persisted configuration, findings, audit records, and user state.
5. **Admin configuration to collectors:** Source JSON controls external URLs, selectors, headers, regexes, paths, Telegram parameters, size limits, and other collector behavior.
6. **External services to collectors:** Telegram messages/files, web HTML, Secretline pages, mirror downloads, and archive contents are untrusted input parsed into credential observations.
7. **Collector content to local filesystem/processes:** Downloaded and uploaded content reaches host-mounted scratch/artifact paths, archive extraction, `rg`, `curl`, `7z`, and `megadl` execution.
8. **Pipeline to sensitive storage:** Plaintext credentials cross into encrypted database fields and encrypted artifact files; metadata and masked forms remain queryable.
9. **Pipeline to Redis/SIEM:** Redacted event DTOs cross from application memory into Redis Streams and configured external webhook endpoints.
10. **Worker queue boundary:** Scheduler-created ARQ jobs cross through Redis into worker processes that hold database, encryption, Telegram-session, and filesystem access.
11. **Operator/CLI boundary:** Local operators provide database credentials, encryption keys, legacy CSV/JSON files, and initial user credentials directly to processes.
12. **Container/host boundary:** PostgreSQL, Redis, artifacts, scratch data, and Telegram sessions are bind-mounted between containers and the host.

### Privilege levels

| Principal | Capabilities |
|---|---|
| Unauthenticated caller | Health, login, and framework documentation/schema endpoints |
| Read-only user | Authenticated read access to overview, redacted findings, accounts, sources, runs, notifications, and settings |
| Analyst | Read-only capabilities plus finding triage, password reveal, plaintext/redacted exports, and OathNet upload; subject to API-key scopes when using an API key |
| Admin | Analyst capabilities plus users, API keys, audit log, source administration, settings, reclassification, manual runs, and dry runs |
| API key | Inherits owning user's role and is additionally constrained by stored scopes or `*` |
| Scheduler/worker | Internal access to PostgreSQL, Redis, encryption key, source configuration, scratch/artifact paths, and Telegram session where configured |
| Host/CLI operator | Direct process, database, file, environment, and bootstrap access |
| External service/content | No application privilege; provides untrusted network responses, files, messages, and archive content |

Frontend role checks control presentation only. Backend `Depends(get_current_user)` and `Depends(require_roles(...))` are the authorization boundary.

### Sensitive data inventory

| Data Type | Where Stored | How Accessed | Protection |
|---|---|---|---|
| Leaked plaintext passwords | `findings.password_encrypted`; transient collector/pipeline memory; plaintext CSV/full XLSX response bodies | Reveal endpoint, export service, pipeline ingest | Fernet at rest; masked API DTO; role/scope checks; reveal audit event |
| Password metadata | `password_masked`, `password_length`, `password_sha256_prefix`, `hibp_pwned_count` | Findings API, UI, redacted SIEM events | Plaintext omitted; SHA-256 prefix truncated |
| Usernames, domains, source URLs, breach metadata | `accounts`, `findings`, Redis events, webhooks, exports | Findings/accounts APIs, UI, SIEM | Redaction boundary excludes plaintext password; output destination is admin-controlled |
| Local user passwords | `users.password_hash` | Login verification and admin password reset | Argon2id hashes; plaintext accepted only in request/CLI input |
| JWTs | Browser `localStorage`; request headers | Frontend API client and backend verifier | HS256 signature and expiration; secret from environment/settings |
| API keys | Raw value returned once; SHA-256 hash in `api_keys.key_hash`; browser memory/clipboard during creation | Bearer authentication and admin listing | Hash at rest; scopes; owning-user active state |
| JWT and Fernet secrets | Environment/settings; process memory | API, scheduler, workers | Intended environment injection; values excluded from source assessment |
| Telegram API ID/hash and session | Environment/source configuration; Telethon SQLite session and lock file under mounted sessions path | Telegram collector | Session path isolation; file lock; host/container boundary |
| Secretline cookies and generated account credentials | Scratch JSON cookie file; transient process memory | Secretline collector | Cookie file mode `0600`; generated credentials are not persisted in the database |
| Raw uploaded/downloaded artifacts | Request memory, scratch directories, encrypted artifact files | Collectors, retention service, purge job | Fernet encryption for retained small files; directory/file modes; large-file scan-and-delete policy |
| Source configuration/checkpoints | `sources.config`, `sources.checkpoint`, `sources.quota_state` | Source API, scheduler, workers, UI | Admin write boundary; arbitrary JSON remains collector-specific |
| Webhook URL and output settings | `scope_rules.output_settings` | Settings API, publishers, UI | Admin write boundary; destination receives redacted DTO-derived events |
| Audit events | `audit_events` | Admin audit API and UI | Append-oriented application flow; actor/action/diff stored |
| Run logs and errors | `run_stages.log_excerpt`, `pipeline_runs.error_summary`, application logs | Run/stage/log APIs, scheduler logs, UI | Must be treated as sensitive because collector exceptions and external content may enter logs |
| PostgreSQL and Redis data | Host-mounted `data/postgres` and `data/redis` | Database/queue clients and host operators | Container/host isolation; deployment configuration controls authentication and exposure |
| Legacy CSV/JSON imports | Operator-selected local files; resulting findings/source checkpoints | Migration CLI and services | Local operator boundary; resulting passwords encrypted; provenance placed in `legacy_metadata` |

### Components that handle untrusted input or sensitive data

- Authentication, JWT/API-key validation, role checks, and API-key scope checks.
- Password decryption, plaintext exports, and audit-event creation.
- Admin-controlled source configuration and webhook destinations.
- Arbitrary HTTP(S) collection, Telegram downloads, Secretline mirrors, archive extraction, and local command execution.
- Multipart upload parsing and retention of uploaded bytes.
- SQLAlchemy filtering, sorting, pagination, and bulk database operations.
- Host-mounted scratch, artifact, session, PostgreSQL, and Redis directories.
- Redis job payloads and event streams.
- Browser token storage, DOM rendering of external metadata, and download handling.
- Deployment secrets, service exposure, container privileges, and bootstrap/migration procedures.

## December 11 delta

### Assessment scope

- Repository: `/home/ubuntu/Downloads/dwmon`
- Baseline: `daf1257` (full SAST recorded 2026-12-04, described in the December 4 baseline)
- Head: `7bef1b7` on `main`
- Delta size: 64 commits, 137 files, ~15.4k insertions / ~1.8k deletions
- The review covered how the system handles runtime data directories, session files, cookie jars, retained artifacts, exports and `.env`. Reviewers did not inspect their contents.
- Phase 4 (BYOK AI assistant) and Phase 5 (MCP) have specifications only. Neither has routes or a UI. See §8.

#### Queue consolidation, collector replacements and schema changes

| December 4 baseline | December 11 at `7bef1b7` |
|---|---|
| Two ARQ queues `dwmon:fast` / `dwmon:heavy` | Single queue `dwmon:jobs`; `sources.queue` column dropped (`backend/alembic/versions/0004_drop_source_queue.py`) |
| Collectors: `web_bs4`, `manual_upload`, `secretline`, `telegram_channel` | `secretline` retired; registry is `web_bs4`, `manual_upload`, `rest_api`, `scripted`, `telegram_channel` (`backend/app/workers/tasks.py:42-51`) |
| `telegram_bot` source kind exists | Removed from `SourceKind` (`backend/app/domain/enums.py:40-46`) |
| 11 core tables | 16 tables (added `collector_scripts`, `run_log_events`, `revoked_jwts`, `notification_reads`) |
| `secretline` plugin under `app/collectors/custom/` | Deleted; `backend/app/collectors/custom/secretline.py` removed, replaced by `backend/app/collectors/rest_api.py` + `backend/app/collectors/scripted.py` |
| No script execution subsystem | `backend/app/script_runtime/` + two new containers (`script-broker`, `script-sandbox`) |
| megatools in backend image | Removed (`backend/Dockerfile:6`) |

---

### 1. Changes to collectors, access controls and pipeline operations

#### 1.1 Scripted collector runtime

Three-process design: **worker/api → broker (Unix socket) → sandbox (Unix socket) → untrusted Python**.

| File | Role | Key lines |
|---|---|---|
| `backend/app/script_runtime/protocol.py` | Shared limits + `FetchPolicy` model | `SCRIPT_LIMIT=512 KiB` `:7`, `CONTROL_LIMIT=6 MiB` `:8`, `PAGE_LIMIT=4 MiB` `:9`, `MAX_ITEMS=1000` `:11`, `ITEM_ID` regex `:12`, `script_digest` `:15-16`, `checked_path` `:19-27`, `within` `:30-31`, `FetchPolicy` `:34-86` |
| `backend/app/script_runtime/broker.py` | The **only** egress for sandboxed code: validated, IP-pinned HTTPS | `authorized_url` `:13-23`, `_public_addresses` `:26-36`, `_PinnedHTTPS` `:39-46`, `FetchBroker.__init__` (cookie host filter) `:62-68`, `page` `:76-79`, `download` `:81-84`, `_get` `:86-156` |
| `backend/app/script_runtime/runner.py` | Host-side supervisor; owns broker + download loop | `read_frame` `:30-37`, `HostRunner` `:48-67`, `_run_discovery_loop` `:69-113`, sandbox-socket discovery `:115-128`, **legacy bwrap path** `:130-161`, `handle` `:163-225`, `load_broker_cookies` `:228-248`, `serve` `:251-277` |
| `backend/app/script_runtime/sandbox.py` | Networkless jail that actually `exec`s the untrusted script | limits `:15-17`, `SandboxServer.handle` `:46-112`, init-frame validation `:56-65`, `create_subprocess_exec` `:72-84`, wall-clock timeout `:86`, `serve` non-root check `:123-124` |
| `backend/app/collectors/scripted.py` | Worker-side plugin; scans downloaded bytes for ULP lines | `_bounded_lines` `:30-36`, `_scan` `:39-60`, `collect` `:70-148` |
| `backend/app/services/collector_scripts.py` | Approval + digest gate before execution | `approved_script` `:19-23` |
| `backend/app/services/script_cookies.py` | Write-only cookie-jar management for the broker | `normalize_cookie_host` `:16-20`, `validate_cookie_value` `:23-35`, `ScriptCookieStore` `:45-114`, `_write_atomic` `:67-90` |
| `backend/app/api/script_routers.py` | Upload / review / revoke API | `session_admin` `:33-36`, `Draft` `:39-49`, list `:76-78`, `create_draft` `:81-90`, `get_version` `:93-98`, `approve` `:117-144`, `revoke` `:147-158`, bounded-upload route `:161-163` |

**Control flow for one scripted run**

1. Worker `ScriptedCollector.collect` opens `settings.script_runner_socket` (`backend/app/collectors/scripted.py:85`) and sends `{code, sha256, policy, seen_ids, dry_run}`.
2. Broker `HostRunner.handle` verifies `script_digest(code) == request["sha256"]` (`:171`), validates `seen_ids` against `ITEM_ID` (`:173-177`), re-validates the policy with `FetchPolicy.model_validate` (`:178`), and reloads cookies per job (`:181-187`).
3. Broker forwards `{code, seen_ids, timeout_seconds}` to the sandbox over `sandbox.sock` (`:123`).
4. Sandbox writes `collector.py` into a temp dir, `chmod 0400`, and runs `python3 -I -S -B collector.py` with `env={}`, `cwd=<tmpdir>`, `stderr=DEVNULL` (`backend/app/script_runtime/sandbox.py:68-84`).
5. Script emits newline-delimited JSON ops on stdout. Broker translates `page` → `FetchBroker.page`, `item`/`skip` → validated ID + `authorized_url`, `done` → terminate (`runner.py:83-113`).
6. Broker downloads each accepted item to a `TemporaryFile` in its scratch dir and streams `{"status":"file"}` + raw bytes back over the runner socket (`runner.py:191-207`).
7. Worker reads exactly `size` bytes, writes a temp file in `settings.scratch_dir`, and runs `_scan` in a thread (`scripted.py:117-127`).

**Sandbox escape surface to scrutinise**

- `backend/app/script_runtime/sandbox.py:72-84` — argv is `sys.executable` + fixed flags + a path under a `TemporaryDirectory`; `env={}`. Script content is arbitrary admin-uploaded Python.
- `backend/app/script_runtime/sandbox.py:56-65` — init-frame checks: `code` is `str`, ≤512 KiB UTF-8, no NUL; `seen_ids` is a list ≤2000; `timeout_seconds` in `(0, 600]`.
- The sandbox container has `network_mode: "none"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 32`, `mem_limit: 512m`, tmpfs `/tmp` `noexec,nosuid` (`docker-compose.yml:111-126`). `noexec` does not block `python3 collector.py` because Python reads and compiles rather than `exec`s the file.
- Resource limits are **container-level only**. There is no per-process CPU/RSS limit and no `RLIMIT_*` on the spawned interpreter — an approved script can burn 512 MB / 32 PIDs for up to 600 s.
- The sandbox `handle` accepts exactly one concurrent script (`self.slot`, `:48-51`); the broker likewise (`:165-167`). Both return `busy` rather than queueing.
- `backend/app/script_runtime/runner.py:130-161` is a **second, legacy execution path** using `/usr/bin/bwrap --unshare-all --unshare-user --disable-userns`. It is not wired in `docker-compose.yml` (the broker CMD uses `--sandbox-socket`, `backend/script-broker.Dockerfile:17`) but it is live code in the image and is reachable if `--root` is passed.

**Broker egress policy (the containment boundary)**

- `authorized_url` (`broker.py:13-23`): HTTPS only, no userinfo, no port, no fragment, host must be an exact key of the approved route map, and the **decoded** path must equal the raw path and be `within` one of that host's prefixes.
- `checked_path` (`protocol.py:19-27`) rejects `//`, `\`, residual `%`, whitespace/control chars, and any `.`/`..` segment after a single `unquote`.
- `_public_addresses` (`broker.py:26-36`) resolves the host, rejects non-global / multicast / reserved / link-local / IPv4-mapped-private addresses, then `_PinnedHTTPS.connect` (`:44-46`) dials the pinned IP while keeping SNI/`Host` on the original hostname — this closes DNS rebinding.
- Redirects are followed up to 4 times and **re-authorised** each hop (`:119-129`).
- Budgets: `max_requests` (≤10 000), `max_download_mb` (≤102 400), `timeout_seconds` (≤21 600), per-host 1 req/s (`:99-105`), page body ≤4 MiB, `Content-Length` pre-check on downloads (`:139-141`).
- Cookies are attached **only** to `page` fetches and **only** for hosts in `policy.session_hosts` (`broker.py:68`, `:115-116`). Download requests never carry cookies.

#### 1.2 Telegram: multi-session pool, lock yielding, parallel MTProto, interactive login

| Concern | Location |
|---|---|
| Session-name validation (no separators, no `auto`) | `backend/app/services/telegram_sessions.py:59-66` |
| E.164 phone validation | `backend/app/services/telegram_sessions.py:69-74` |
| `flock` probe for "in use" | `backend/app/services/telegram_sessions.py:77-90` |
| Interactive login state machine (OTP → 2FA) | `start_login` `:211-259`, `verify_login` `:270-328`, `_finalize_pending` `:330-357` |
| Pending-login cap (8) and 300 s TTL | `:144`, `:221-222`, `:255` |
| Session file written `0600`, atomic `os.replace` | `:346-354` |
| Delete refuses while flock held | `:366-378` |
| Candidate session discovery (pool) | `backend/app/collectors/telegram_channel.py:107-145` |
| Exclusive flock over pool, first-free wins | `backend/app/collectors/telegram_channel.py:148-175` |
| Lock yield before slow extraction | `backend/app/collectors/telegram_channel.py:103-104`, `:478-479` |
| Parallel chunked MTProto download | `backend/app/collectors/telegram_channel.py:555-665` |
| Sequential fallback | `backend/app/collectors/telegram_channel.py:677-696` |
| `7z` extraction + `rg` scan | `backend/app/collectors/telegram_channel.py:230-288` |
| Caption-derived archive password | `backend/app/collectors/telegram_channel.py:63-71` |
| `max_run_minutes` fetch budget | `backend/app/collectors/telegram_channel.py:313-314`, `:458-461` |

Notable behaviours:

- `_download_parallel` (`:555-665`) reaches into **private Telethon internals**: `client._create_exported_sender`, `client._get_dc`, `client._init_request`, `client._connection`, `client.session.auth_key` (`:530-553`). It creates up to 4 extra `MTProtoSender`s sharing the session auth key and writes chunks with `os.pwrite` at computed offsets (`:630`). A short-write/short-read guard exists (`:645-647`) and any exception falls back to sequential after deleting the partial file (`:649-665`).
- `extract_and_scan` (`:230-288`) builds `["7z","x", f"-p{password}", "-y", "-snl-", f"-o{ext_dir}", "--", str(archive)]` (`:250-253`). The `password` is **attacker-controlled** (Telegram caption, `:63-71`). It is a single argv element prefixed with `-p`, so it cannot become a separate flag, but it is unbounded in length and content. Extraction is bounded by `timeout=1800`. Symlink entries are skipped and every file is checked with `resolved.is_relative_to(ext_dir)` before scanning (`:254-259`) — this is the zip-slip guard.
- Session files are Telethon SQLite databases containing the MTProto auth key. They are **plaintext on disk** at `./sessions/*.session`, mode `0600`, host bind mount shared by `api` and every `worker` replica (`docker-compose.yml:51`, `:103`). They are **not** Fernet-encrypted.

#### 1.3 Authentication, session revocation, throttling

| Change | Location |
|---|---|
| Fail-closed JWT secret (≥32 random bytes, hex, entropy/repeat/sequence checks) | `backend/app/security/auth.py:45-61`; `backend/app/config.py:43-49` |
| Fail-closed Fernet key | `backend/app/config.py:33-41`; `backend/app/security/crypto.py:15-23` |
| `jti` + `ver` (per-user `jwt_version`) claims | `backend/app/security/auth.py:76-85` |
| Revocation digest = SHA-256 of the signed JWT input (works for legacy tokens without `jti`) | `backend/app/security/auth.py:90-98` |
| Durable revocation table + per-user version | `backend/app/repositories/jwt.py:16-31`; `backend/alembic/versions/0006_jwt_revocation.py` |
| Expiry + revocation + `active` + `jwt_version` checked on **every** request | `backend/app/api/deps.py:44-47`, `:88-92` |
| Password reset rotates `jwt_version`, invalidating all browser tokens | `backend/app/services/auth_service.py:55` |
| `POST /auth/logout` revokes the presented token; API keys rejected (403) | `backend/app/api/routers.py:192-207` |
| Redis Lua sliding-window login throttle (30/IP/min, 5/IP+user/min) | `backend/app/services/login_rate_limiter.py:7-45`; wired at `backend/app/api/routers.py:158-168` |
| API-key scope allowlist + expiry | `backend/app/services/auth_service.py:12-16`, `:66-97`; `backend/app/api/schemas.py:46-66` |
| Admin account updates serialised with `pg_advisory_xact_lock` | `backend/app/repositories/sqlalchemy.py:33-36`; `backend/app/api/routers.py:316-320` |
| Last-active-admin and self-demotion guards | `backend/app/api/routers.py:324-340` |

Login throttling depends on `request.client.host` (`backend/app/api/routers.py:158`). Uvicorn's proxy-header middleware rewrites that from `X-Forwarded-For` **only** for peers in `FORWARDED_ALLOW_IPS`, which compose sets to the single nginx IP (`docker-compose.yml:43`). nginx now **overwrites** rather than appends XFF (`frontend/nginx.conf:15`). The API is nevertheless published directly on host port 8000 (`docker-compose.yml:54-55`), so the throttle's trust assumption is entirely carried by that one env var — see §7.

#### 1.4 Source configuration hardening

- Per-kind **key allowlists** replace free-form config: `backend/app/api/pipeline_routers.py:62-82`, enforced at `:358-372` and applied on create (`:441`) and update (`:498`).
- Value validators: `exclude_filename_keywords` list-of-strings, `max_run_minutes`, `download_connections` 1–4, `session_name` via `validate_session_name`, `rg_pattern` via `validate_rg_pattern`, `base_url` via `validate_outbound_url_syntax` (`backend/app/api/pipeline_routers.py:85-111`).
- Legacy `secretline` sources are rejected with 422 (`backend/app/api/pipeline_routers.py:475-476`).
- Config redaction for non-admin callers and in audit diffs: `backend/app/api/pipeline_routers.py:292-335`. Non-admin `GET /sources` returns empty `config`/`checkpoint`/`quota_state` (`:338-341`, `:431`).
- Redacted placeholders round-trip on PATCH via `_restore_redacted_config` (`:325-335`).
- `scripted` sources additionally require an **approved** version at bind time and on enable, with an audit event (`backend/app/api/pipeline_routers.py:384-400`, `:508-512`).
- `rg_pattern` guard: no leading `-`, no control chars, ≤256 chars, must compile (`backend/app/collectors/base.py:110-127`). `scan_scope_lines` always passes `--` before the path (`:140`).

#### 1.5 Run lifecycle, SSE log streaming, cancellation

| Concern | Location |
|---|---|
| SSE endpoint | `GET /api/v1/runs/{run_id}/logs` — `backend/app/api/pipeline_routers.py:665-686` |
| Stream generator (1 s DB poll, 200-row batches, 10 s heartbeat) | `backend/app/api/run_logs.py:39-96` |
| Mid-stream re-validation of JWT (revocation-aware) | `backend/app/api/run_logs.py:51-54` |
| Progress events capped at 2 000 per run | `backend/app/pipeline/runner.py:62`, `:200-220` |
| Progress messages come only from the `ProgressCode` enum with integer args | `backend/app/domain/run_logs.py:4-41` |
| Failure strings are class-based, never exception text | `backend/app/services/run_log_failures.py:10-33` |
| Cancel: DB status + stage cancel + ARQ abort via `abort_jobs_ss` | `backend/app/api/pipeline_routers.py:603-652` |
| Run→job Redis mapping with lease TTL | `backend/app/workers/tasks.py:161-169` |
| Lease heartbeat for ARQ `in-progress` and cancel keys | `backend/app/workers/tasks.py:74-119`, `:172-181`, `:202-208` |
| Source-level mutual exclusion via `pg_try_advisory_lock` | `backend/app/db/source_runs.py:35-48` |
| Connection-reuse guard so a reconnected run cannot keep writing | `backend/app/db/source_runs.py:70-81` |
| Stage/sink failure isolation (`PARTIAL` status) | `backend/app/pipeline/runner.py:528-573` |

Commit `b824455` ("remove strict allowlist `[redacted]` replacement from run logs and error summaries") removed a defensive redaction pass from run logs. The compensating control is that **all** log strings are enum-formatted with integer arguments and `safe_failure` returns fixed class strings — but any future collector that appends free text to `CollectorResult.logs` will land unredacted in `run_stages.log_excerpt` and in the SSE stream.

#### 1.6 Unified worker pool

- Single ARQ queue `dwmon:jobs`, `WORKER_REPLICAS` (default 2), `WORKER_MAX_JOBS=1`, `job_timeout = 86_400 * 30` with a 120 s lease renewed every 30 s (`backend/app/workers/tasks.py:222-230`, `:74-119`; `backend/app/config.py:28-31`; `docker-compose.yml:82-109`).
- Scheduler owns all cron evaluation and the daily 04:00 UTC artifact purge (`backend/app/workers/scheduler.py:68-126`).
- Deterministic `job_id` per cron slot prevents duplicate enqueue on the 60 s tick (`backend/app/workers/scheduler.py:44-65`).
- `manual_upload` is excluded from scheduling (`:80`).

#### 1.7 Retention, quota, retry

- `ArtifactRetentionService.retain_if_small` (`backend/app/services/retention_service.py:31-73`): files ≤ `artifact_retention_max_mb` are Fernet-encrypted to `<uuid12>_<sha16>_<sanitised name>.enc`, `0600`, in a `0700` dir; larger files are recorded with `purged_at` set and never written.
- Lowering retention limits now **retroactively reschedules** existing artifacts (`backend/app/repositories/sqlalchemy.py:353-380`; `backend/app/services/reclassify_service.py:69-104`) and `_expired_artifacts` applies current limits to legacy rows (`:382-393`).
- `purge_expired` unlinks a storage path only when no un-purged row references it (`backend/app/services/retention_service.py:89-99`).
- HIBP quota + 429/403 circuit breaker now live in a separate transaction so quota edits survive run rollback (`backend/app/repositories/quota.py:15-34`; `backend/app/enrichers/quota.py:9-61`; `backend/app/services/hibp_service.py:29-43`).
- Fetch-failure backoff (5/10/20/40 min, then pause) stored in `quota_state.fetch_retry` (`backend/app/domain/fetch_retry.py:9-52`; `backend/app/pipeline/runner.py:238-265`).
- `classifiers.is_excluded_match` now uses the `regex` module with a 5 ms total budget per observation and skips uncompilable patterns (`backend/app/domain/classifiers.py:97-127`) — ReDoS mitigation. `matches_scope_target` was **narrowed**: the broad `TENANT_HOST_RE` / `DOMAIN_WORD_RE` heuristics were removed (`:129-137`), which changes finding volume.

#### 1.8 SSRF guard

`backend/app/security/ssrf.py` is new and shared across `web_bs4`, `rest_api`, and the webhook publisher.

- `validate_outbound_url_syntax` (`:38-67`) — scheme, no embedded credentials, blocked hostnames/suffixes (`localhost`, `metadata.google.internal`, `metadata.goog`, `.localhost`, `.local`, `.internal`), optional allowlist, literal-IP check. **No DNS.**
- `resolve_pinned_host` (`:70-97`) — resolves once, requires **every** returned address to be public, returns one pinned IP.
- `PinnedAsyncNetworkBackend` (`:126-164`) — replaces httpcore's network backend so pinning happens at `connect_tcp`; `connect_unix_socket` raises.
- `make_pinned_async_client` (`:171-180`) — redirects disabled, 20 s default timeout.

Call sites: `backend/app/collectors/web_bs4.py:23`, `:31-33`; `backend/app/collectors/rest_api.py:71`, `:74`; `backend/app/publishers/sinks.py:43`, `:48`. `HibpRangeEnricher` deliberately does **not** use it (constant URL) — `backend/app/enrichers/hibp.py:24-29`.

#### 1.9 Exports, triage, audit

- Export row cap (`export_max_rows`, default 50 000) with 413 on breach, per-user sliding-window rate limit, and an audit record per export including `includes_plaintext` (`backend/app/services/export_service.py:16-46`, `:88-97`; `backend/app/api/routers.py:682-766`). False-positive / verified-invalid findings are excluded (`:105-109`).
- `reveal_password` now refuses soft-deleted findings and the route audits every denial, including anonymous 401s (`backend/app/services/triage_service.py:40-52`; `backend/app/api/routers.py:439-497`).
- Read-only users cannot list or fetch soft-deleted findings (`backend/app/api/routers.py:391-395`, `:434`).
- Audit action names were normalised to `noun.verb` (`password.reveal`, `finding.soft_delete`, `settings.edit`, `auth.login`, `auth.logout`, `api_key.create`, `api_key.revoke`, `user.create`, `user.update`, `source.create`, `source.update`, `run.trigger`, `run.cancel`, `collector_script.*`, `script_cookie.*`, `telegram_session.*`, `notification.read`, `findings.export`, `findings.reclassify`, `oathnet_html.upload`).
- Notifications gained per-user read state (`notification_reads`) instead of a global flag (`backend/alembic/versions/0007_notification_reads.py`; `backend/app/repositories/sqlalchemy.py:411-460`).

#### 1.10 Frontend

- `frontend/src/api/client.ts` — bearer token in `localStorage` (`:5-17`), 204/empty handling (`:82-84`), manual SSE parser `streamRunLogs` (`:136-184`) using `fetch` + `ReadableStream` (**not** `EventSource`, so the `Authorization` header can be sent).
- `frontend/src/auth/AuthContext.tsx:57-70` — logout calls `POST /auth/logout` with `keepalive`.
- `frontend/src/pages/RunDetailPage.tsx` — SSE log panel with `AbortController` reconnect (`:77`, `:106`), run-findings filter via `?run_id=` (`:69`).
- `frontend/src/pages/SettingsPage.tsx` — admin-only Scripted Collector Cookies panel (write-only; only `host`, `cookie_length`, `updated_at` are ever returned) `:50-58`, `:199-243`, `:509+`; Telegram interactive login (`:283-342`).
- `frontend/src/components/CollectorScriptsModal.tsx` — upload/approve/revoke UI; renders uploaded script source with `<Code>` (React-escaped) `:125`; the approve button is hidden when `uploader_id === user.id` `:127-129`.
- `frontend/src/App.tsx:20-31` — client-side `adminOnly` route guard (server-side `require_roles` is authoritative).
- `frontend/nginx.conf` — dynamic upstream resolution (`:8`, `:11-12`) and XFF overwrite (`:15`).

---

### 2. New HTTP entry points

All routes use the `/api/v1` prefix. "Role" identifies the server-side `require_roles` guard. "Scope" lists the additional permission an API key needs.

#### 2.1 New routes

| Method | Path | Role | Scope | Handler |
|---|---|---|---|---|
| POST | `/collector-scripts` | Admin **session only** (API keys rejected) | — | `backend/app/api/script_routers.py:81`, `:161-163` |
| GET | `/collector-scripts` | Admin session only | — | `backend/app/api/script_routers.py:76` |
| GET | `/collector-scripts/{version_id}` | Admin session only | — | `backend/app/api/script_routers.py:93` |
| POST | `/collector-scripts/{version_id}/approve` | Admin session only, **and** `uploader_id != caller`, **and** body `sha256` matches | — | `backend/app/api/script_routers.py:117-144` |
| POST | `/collector-scripts/{version_id}/revoke` | Admin session only | — | `backend/app/api/script_routers.py:147` |
| GET | `/runs/{run_id}/logs` (SSE) | Admin, Analyst | `findings:read`\|`admin` | `backend/app/api/pipeline_routers.py:665-686` |
| POST | `/runs/{run_id}/cancel` | Admin | `admin` | `backend/app/api/pipeline_routers.py:603` |
| PATCH | `/notifications/read-all` | Admin, Analyst | `notifications:write` | `backend/app/api/pipeline_routers.py:710` |
| PATCH | `/notifications/{notification_id}/read` | Admin, Analyst | `notifications:write` | `backend/app/api/pipeline_routers.py:725` |
| GET | `/script-cookies` | Admin | `admin` | `backend/app/api/pipeline_routers.py:831` |
| PUT | `/script-cookies/{host}` | Admin | `admin` | `backend/app/api/pipeline_routers.py:846` |
| DELETE | `/script-cookies/{host}` | Admin | `admin` | `backend/app/api/pipeline_routers.py:870` |
| GET | `/telegram-sessions` | Admin | `admin` | `backend/app/api/pipeline_routers.py:924` |
| POST | `/telegram-sessions/login/start` | Admin | `admin` | `backend/app/api/pipeline_routers.py:941` |
| POST | `/telegram-sessions/login/{login_id}/verify` | Admin | `admin` | `backend/app/api/pipeline_routers.py:960` |
| DELETE | `/telegram-sessions/login/{login_id}` | Admin | `admin` | `backend/app/api/pipeline_routers.py:1005` |
| DELETE | `/telegram-sessions/{name}` | Admin | `admin` | `backend/app/api/pipeline_routers.py:1015` |
| POST | `/uploads/oathnet-html` | Admin, Analyst | `findings:write` | `backend/app/api/pipeline_routers.py:743` |
| POST | `/auth/logout` | any authenticated **browser session** (API key → 403) | — | `backend/app/api/routers.py:192` |
| DELETE | `/auth/api-keys/{key_id}` | Admin | `admin` | `backend/app/api/routers.py:245` |

#### 2.2 Contract changes to existing routes

| Method | Path | Change |
|---|---|---|
| POST | `/auth/login` | Redis throttle, 429 + `Retry-After`, 503 on Redis failure, audit on success (`backend/app/api/routers.py:151-184`) |
| POST | `/auth/api-keys` | `expires_at`, strict scope allowlist (`backend/app/api/routers.py:218`) |
| PATCH | `/users/{user_id}` | Advisory-lock serialised, last-admin guard, password reset rotates `jwt_version` (`backend/app/api/routers.py:307-361`) |
| GET | `/findings` | New `run_id` filter; `include_deleted` denied to read-only (`backend/app/api/routers.py:364-417`) |
| POST | `/findings/{finding_id}/reveal` | Audits denials; 409 on soft-deleted (`backend/app/api/routers.py:439-497`) |
| GET/PATCH | `/settings` | `exclusion_patterns` ≤64 entries × 256 chars, must compile; `output_settings.webhook_url` must be HTTPS and pass the SSRF syntax check (`backend/app/api/schemas.py:176-222`) |
| POST | `/sources`, PATCH | Per-kind key allowlists, `scripted` approval gate, redaction round-trip (`backend/app/api/pipeline_routers.py:435-525`) |
| GET | `/sources` | Non-admin callers get empty config/checkpoint/quota_state (`backend/app/api/pipeline_routers.py:424-432`) |
| GET | `/exports/{csv,xlsx,xlsx-redacted}` | Row cap, rate limit, audit (`backend/app/api/routers.py:706-766`) |

#### 2.3 Untrusted inputs outside HTTP

| Source | Enters at | Notes |
|---|---|---|
| Uploaded OathNet HTML (≤1 MiB) | `backend/app/api/pipeline_routers.py:743-807`; `backend/app/api/bounded_upload.py:10-47` | Extension must be `.html`/`.htm`; filename sanitised to `[A-Za-z0-9._-]`, ≤255; parsed with BeautifulSoup+lxml; requires a `[data-stealer-results]` container (`backend/app/collectors/manual_upload.py:27-29`) |
| Uploaded collector script (≤512 KiB) | `backend/app/api/script_routers.py:39-49`, `:161-163` | Stored as a **draft**; execution requires a second admin's approval |
| Collector `config` JSON | `backend/app/api/pipeline_routers.py:85-111`, `:358-381` | Per-kind allowlists + typed validators |
| Telegram channel content (filenames, captions, archives) | `backend/app/collectors/telegram_channel.py:63-71`, `:230-288`, `:414-431` | Caption → `7z -p` argv; archive members → filesystem + `rg` |
| Telegram session name / phone / OTP / 2FA password | `backend/app/api/pipeline_routers.py:902-912` | Validated by `validate_session_name` / `validate_phone`; OTP/2FA forwarded to Telegram, never persisted |
| Scripted-collector HTML pages and downloaded files | `backend/app/script_runtime/broker.py:76-84` | Brokered; content is attacker-controlled and is parsed by the untrusted script and by `_scan` |
| REST API JSON response (≤8 MiB) | `backend/app/collectors/rest_api.py:71-109` | Dotted-path extraction, per-field length caps |
| `web_bs4` scraped HTML | `backend/app/collectors/web_bs4.py:64-70` | CSS selectors from config, BeautifulSoup+lxml |
| Scope exclusion regexes (admin-supplied) | `backend/app/api/schemas.py:190-207` | Compiled with `re` at validation and with `regex` + timeout at match time |
| `scope_rules.output_settings.webhook_url` | `backend/app/api/schemas.py:214-221`; `backend/app/publishers/sinks.py:43` | HTTPS + SSRF syntax; connection-layer IP pinning |
| **Phase 4 (planned)** LLM provider responses, tool-call arguments, SSE deltas | `backend/tests/integration/test_phase4_assistant.py:36-43`, `:135-181` | Not implemented — see §8 |

---

### 3. New privileged sinks

#### 3.1 Subprocess / interpreter execution

| Sink | Location | Input provenance |
|---|---|---|
| `python3 -I -S -B <tmp>/collector.py`, `env={}` | `backend/app/script_runtime/sandbox.py:72-84` | Admin-uploaded Python, two-admin approved, digest-verified |
| `/usr/bin/bwrap --unshare-all … /usr/local/bin/python3 /collector.py` (legacy) | `backend/app/script_runtime/runner.py:137-144` | Same; not wired in compose |
| `rg -i -N --no-heading -e <escaped domain> … -e <rg_pattern> -- <path>` | `backend/app/collectors/base.py:137-140` | `rg_pattern` validated (`:110-127`); scope domains `re.escape`d; `--` before path |
| `7z x -p<password> -y -snl- -o<ext_dir> -- <archive>` | `backend/app/collectors/telegram_channel.py:250-253` | `password` from Telegram caption; archive from Telegram |

No `shell=True`, no `eval`, no `exec`, no `os.system`, and no `pickle` were found in the delta. The `7z` invocation is the only sink where attacker-controlled text becomes part of an argv element.

#### 3.2 Outbound HTTP

| Sink | Location | Guard |
|---|---|---|
| Scripted-collector page/download fetch | `backend/app/script_runtime/broker.py:39-46`, `:86-156` | Host/path allowlist, HTTPS-only, no port, public-IP pin, redirect re-authorisation, per-host rate limit, byte/time budgets |
| `web_bs4` page fetch | `backend/app/collectors/web_bs4.py:23`, `:31-33` | `validate_outbound_url_syntax` + pinned client, redirects disabled |
| `rest_api` fetch | `backend/app/collectors/rest_api.py:71-80` | Same + 8 MiB cap |
| Webhook / Splunk HEC POST | `backend/app/publishers/sinks.py:42-50` | HTTPS required, pinned client, `raise_for_status` |
| HIBP k-anonymity range GET | `backend/app/enrichers/hibp.py:24-29` | Constant URL; only the first 5 SHA-1 hex chars leave the process |
| Telegram MTProto (incl. extra parallel senders) | `backend/app/collectors/telegram_channel.py:530-553` | Session auth; no SSRF guard (not HTTP) |

#### 3.3 Filesystem writes

| Sink | Location | Notes |
|---|---|---|
| Script written to sandbox tmpfs, `chmod 0400` | `backend/app/script_runtime/sandbox.py:68-71` | `TemporaryDirectory` under `/tmp` |
| Broker download spool | `backend/app/script_runtime/runner.py:193` | `TemporaryFile` in `/var/lib/dwmon-script-broker` (host bind `./data/script-broker-scratch`) |
| Worker scan spool | `backend/app/collectors/scripted.py:117` | `TemporaryFile` in `settings.scratch_dir` |
| Telegram download dir `0700` + `os.open(..., 0o600)` | `backend/app/collectors/telegram_channel.py:453-455`, `:606` | Filename built from `ch_id`, `msg_id`, sanitised `fname` (`:471-472`) |
| `7z` extraction tree | `backend/app/collectors/telegram_channel.py:246-259` | Symlink skip + `is_relative_to` check |
| Encrypted artifact write, `0600` in `0700` dir | `backend/app/services/retention_service.py:51-57` | Name is `<uuid12>_<sha16>_<sanitised>.enc` |
| Cookie jar atomic write (`mkstemp` + `fsync` + `os.replace`, `0600`, chown 10001) | `backend/app/services/script_cookies.py:67-90` | Also `chmod 0700` + `chown` on the **parent directory** (`:72-75`) — this mutates the host `./secrets` directory's mode/owner |
| Telegram session file, `0600`, `os.replace` | `backend/app/services/telegram_sessions.py:346-354` | Also `.session-journal/-wal/-shm` cleanup (`:121-123`) |
| Bounded upload body spool | `backend/app/api/bounded_upload.py:27-45` | `TemporaryFile` in `settings.scratch_dir`, 1 MiB cap |

#### 3.4 Raw SQL

No string-concatenated SQL was introduced. The new raw-SQL constructs are all parameterised or constant:

- `select(func.pg_try_advisory_lock(literal(<blake2b-derived int>, BigInteger)))` — `backend/app/db/source_runs.py:44-47`
- `select(func.pg_advisory_xact_lock(func.hashtext("dwmon"), func.hashtext("user-updates")))` — `backend/app/repositories/sqlalchemy.py:33-36`
- `INSERT … ON CONFLICT DO NOTHING` for `revoked_jwts` and `notification_reads` — `backend/app/repositories/jwt.py:24-31`, `backend/app/repositories/sqlalchemy.py:434-460`
- `INSERT … FROM SELECT` for bulk mark-all-read — `backend/app/repositories/sqlalchemy.py:450-460`
- SQLite-only `BEGIN` event hook — `backend/app/db/session.py:13-21`

`sort_by` / `sort_dir` on findings and accounts are `Literal[...]`-typed query parameters, mapped to columns in the repository (`backend/app/api/routers.py:375-378`, `:576-579`).

#### 3.5 Redis

| Sink | Location | Notes |
|---|---|---|
| `EVAL` Lua login throttle | `backend/app/services/login_rate_limiter.py:11-28`, `:41-44` | Keys are SHA-256 of IP / IP+username; ARGV are integers. No injection. Key cardinality is bounded only by distinct client IPs |
| `XADD` findings/runs streams (`maxlen=50_000`) | `backend/app/publishers/sinks.py:28-33` | Payload is `json.dumps` of the mapped DTO |
| `SET dwmon:run:job:{run_id}` + `PEXPIRE` heartbeat | `backend/app/workers/tasks.py:161-169`, `:92-102` | |
| `ZADD arq:abort` on cancel | `backend/app/api/pipeline_routers.py:647-649` | |
| ARQ `enqueue_job` with deterministic `_job_id` | `backend/app/workers/scheduler.py:96-101`, `:116-120` | |

#### 3.6 SSE streams

`GET /api/v1/runs/{run_id}/logs` → `StreamingResponse` (`text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`).

- Auth is enforced at connect via `require_roles(ADMIN, ANALYST, scope=("findings:read","admin"))` (`backend/app/api/pipeline_routers.py:676`).
- The generator re-validates the caller's JWT **each poll iteration** only when `request.state.jwt_claims` is present, i.e. browser sessions (`backend/app/api/run_logs.py:51-54`, `backend/app/api/pipeline_routers.py:683`). **API-key callers are never re-checked mid-stream.**
- Emitted content: `ProgressCode`-formatted strings (integers only), `run_stages.log_excerpt`, and `safe_failure` class strings.
- No per-user ownership model exists for runs — any Admin/Analyst can stream any `run_id`. There is no cap on concurrent streams and each iteration opens a DB session (`backend/app/api/run_logs.py:50-60`).
- nginx sets `proxy_buffering off` and `proxy_read_timeout 3600s` for `/api/` (`frontend/nginx.conf:16-17`), so a stream can hold a worker connection for up to an hour.

#### 3.7 Encryption / decryption of stored secrets

| Operation | Location |
|---|---|
| Fernet encrypt leaked password at ingest | `backend/app/pipeline/runner.py:420` |
| Fernet decrypt on reveal / export | `backend/app/api/routers.py:481`; `backend/app/services/export_service.py:111` |
| Fernet encrypt/decrypt retained artifact bytes | `backend/app/services/retention_service.py:55`, `:78` |
| Key resolution, fail-closed | `backend/app/config.py:33-41`; `backend/app/security/crypto.py:15-23` |

---

### 4. New secrets and their handling

| Secret | Where it lives | Encrypted at rest | Masked in API responses | Excluded from logs / audit |
|---|---|---|---|---|
| **Scripted-collector session cookies** (session hijack material for third-party sites) | `DWMON_COOKIES_FILE=/run/dwmon-secrets/readonly-cookies.json`, host bind `./secrets`, mode `0600`, owner uid/gid 10001 (`backend/app/config.py:22-24`; `docker-compose.yml:42`, `:52`, `:140`, `:147`) | **No** — plaintext JSON on a host bind mount | **Yes** — only `host`, `cookie_length`, `updated_at` are ever returned (`backend/app/api/pipeline_routers.py:817-820`, `:840-843`); there is no read-back path in the API | Yes — audit diff records `host` + `cookie_length` only (`backend/app/api/pipeline_routers.py:858-865`); 422 handler strips `input` (`backend/app/main.py:57-64`) |
| **Telegram `.session` files** (MTProto auth key) | `./sessions/*.session`, host bind, mode `0600`, shared by `api` + all `worker` replicas (`docker-compose.yml:51`, `:103`) | **No** | Yes — only `name`, `is_default`, `in_use`, `updated_at` (`backend/app/api/pipeline_routers.py:895-899`) | Yes — no session content is logged |
| **Telegram OTP / 2FA password** | In-memory `_PendingLogin` only, ≤300 s TTL, ≤8 concurrent (`backend/app/services/telegram_sessions.py:108-118`, `:144`, `:255`) | N/A (never persisted) | Yes — request body only; 422 `input` stripped | Yes — forwarded to Telegram, never written to DB, audit, or logs |
| **Telegram `api_id` / `api_hash`** in source config | `sources.config` JSONB (`backend/app/api/pipeline_routers.py:63-67`) | **No** | Yes — `_SENSITIVE_CONFIG_EXACT_KEYS` + substring match → `***REDACTED***` (`backend/app/api/pipeline_routers.py:292-322`, `:349`) | Yes — audit diffs use `_redact_sensitive_config` (`:417`, `:504-505`) |
| **`TG_API_ID` / `TG_API_HASH`** deployment credentials | `.env` → `api` and `worker` containers; read via `Settings` or `os.environ` (`backend/app/services/telegram_sessions.py:155-165`; `backend/app/collectors/telegram_channel.py:299-300`) | N/A (env) | N/A | Yes |
| **`web_bs4` `headers`** (may carry auth) | `sources.config` JSONB | **No** | Yes — `headers` is in `_SENSITIVE_CONFIG_EXACT_KEYS` | Yes |
| **Collector script source** | `collector_scripts.code` (plaintext `Text`) | **No** | Returned in full to admin sessions (`backend/app/api/script_routers.py:68-69`, `:93-98`) — intentional, it is the review artefact | Yes |
| **`DWMON_ENCRYPTION_KEY`** (Fernet) | `.env` | N/A | N/A | Fail-closed at startup (`backend/app/config.py:33-41`) |
| **`DWMON_JWT_SECRET`** | `.env` | N/A | N/A | Fail-closed + entropy-validated (`backend/app/security/auth.py:49-61`) |
| **API keys** | SHA-256 hash in `api_keys.key_hash`; raw returned exactly once at creation (`backend/app/api/routers.py:225-226`) | Hashed | Yes | Yes |
| **Leaked passwords** | `findings.password_encrypted` (Fernet), `password_masked`, `password_sha256_prefix` | **Yes** | Yes by default; plaintext only via `POST /findings/{id}/reveal` (Admin/Analyst + `findings:reveal` scope + audit) and the two non-redacted exports | Yes — `password_encrypted` / plaintext never enter Redis Streams, webhooks, SSE, or logs |
| **Phase 4 provider API key (planned)** | Must be encrypted at rest and write-only | Contract requires encrypted | Contract requires `key_configured: true` and no `api_key` field | Contract requires absence from audit and from error streams |

**Unknown / not verifiable from source:** the host-side permissions of `./secrets` and `./sessions` before the containers start, and whether any other host process can read them. `ScriptCookieStore._write_atomic` will `chmod 0700` and `chown 10001:10001` the parent directory when the API runs as root (`backend/app/services/script_cookies.py:72-75`), which changes the host directory's ownership.

---

### 5. New containers, services, and privileges

From `docker-compose.yml`.

| Service | Image | Network | Filesystem | Privileges / limits | Holds secrets |
|---|---|---|---|---|---|
| `script-sandbox` (new) | `backend/script-sandbox.Dockerfile` | **`network_mode: "none"`** | `read_only: true`; tmpfs `/tmp` `rw,noexec,nosuid,64m`; volume `script_sandbox_sock` | `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 32`, `mem_limit: 512m`, runs as uid/gid **10001** with `/usr/sbin/nologin` | No |
| `script-broker` (new) | `backend/script-broker.Dockerfile` | **default bridge — full outbound internet and reachability to `postgres:5432` / `redis:6379`** | `read_only: true`; tmpfs `/tmp`; volumes `script_runner_sock`, `script_sandbox_sock`; host bind `./data/script-broker-scratch` (rw); host bind `./secrets` **`:ro`** | `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 32`, `mem_limit: 512m`, uid/gid 10001, `/app` made read-only at build | **Yes** — reads the cookie jar |
| `api` | `backend/Dockerfile` | `default` + `ui_proxy` (static `172.30.253.3`) | host binds `./data/artifacts`, `./data/scratch`, `./sessions`, **`./secrets` (rw)**; `script_runner_sock` **`:ro`** | **runs as root** (no `USER` in `backend/Dockerfile`); published on host `8000:8000` | Yes — Fernet key, JWT secret, TG credentials, cookie jar (write), session dir (write) |
| `worker` ×N (unified pool) | `backend/Dockerfile` | `default` | `./data/artifacts`, `./data/scratch`, `./sessions`; `script_runner_sock` **`:ro`** | **runs as root**; `deploy.replicas: ${WORKER_REPLICAS:-2}` | Yes — Fernet key, JWT secret, TG credentials, session dir |
| `scheduler` | `backend/Dockerfile` | `default` | none | runs as root; no artifact/session mounts | Fernet + JWT only |
| `ui` (nginx) | `frontend/Dockerfile` | `ui_proxy` only (static `172.30.253.2`) | static bundle | published on host `3000:80` | No |
| `postgres`, `redis` | upstream images | `default` | host binds `./data/postgres`, `./data/redis` | default | Yes (all application data) |

Key observations:

- **The broker is on the default network.** It is the only component that holds the cookie jar and it can reach PostgreSQL and Redis over the bridge, even though it needs neither. The untrusted script runs in `script-sandbox` (no network), so this is a defence-in-depth gap rather than a direct escape — but any broker compromise yields both the cookie jar and the database.
- **`api` and `worker` run as root** and share the same host session/artifact/scratch directories. There is no user namespacing between them.
- `script_runner_sock` is mounted `:ro` into `api` and `worker`. Connecting to a Unix socket does not require directory write access, so this works; the `:ro` flag prevents a compromised worker from replacing the socket file.
- The `ui_proxy` network is a `/29` with both the UI (`.2`) and API (`.3`) addresses reserved (`docker-compose.yml:164-168`).
- **The API is published directly on host port 8000** in addition to being reachable through nginx (`docker-compose.yml:54-55`). Any host that can reach 8000 bypasses the nginx layer entirely.

---

### 6. New trust boundaries

| # | Boundary | Untrusted side | Trusted side | Control |
|---|---|---|---|---|
| B1 | Uploaded Python → execution | Admin-uploaded script source | `script-sandbox` container | Two-admin approval + digest match (`script_routers.py:130`, `collector_scripts.py:21`, `runner.py:171`); sandbox with no network, read-only FS, dropped caps |
| B2 | Sandbox → broker socket | Arbitrary JSON ops from the running script | `HostRunner._run_discovery_loop` | Frame size cap, `ITEM_ID` regex, `MAX_ITEMS`, per-op schema checks, message-count cap (`runner.py:80-113`) |
| B3 | Sandbox → network | Script's requested URLs | `FetchBroker` | `authorized_url` host/path allowlist + public-IP pinning + budgets (`broker.py:13-46`, `:86-156`) |
| B4 | Broker → cookie jar | Script's `page` requests for `session_hosts` | Third-party site | Cookies only on `page` ops, only for policy-listed hosts, never on downloads (`broker.py:68`, `:115-116`) |
| B5 | Broker socket → worker | Broker frames + raw downloaded bytes | `ScriptedCollector` | `ITEM_ID`, size-vs-budget, duplicate-ID, and `dry_run` cross-checks (`scripted.py:97-115`) |
| B6 | Admin cookie write → broker | Admin-supplied cookie string | `readonly-cookies.json` | Host regex, printable-ASCII, no CR/LF, ≤16 KiB per cookie, ≤64 KiB file, atomic `0600` write (`script_cookies.py:11-35`, `:67-90`) |
| B7 | Telegram caption → `7z` argv | Attacker-authored channel post | Worker subprocess | Single `-p`-prefixed argv element; `timeout=1800`; extraction confined by `is_relative_to` (`telegram_channel.py:63-71`, `:250-259`) |
| B8 | Telegram archive → filesystem | Attacker-supplied archive members | Worker scratch dir | `-snl-`, symlink skip, `resolve().is_relative_to(ext_dir)` (`telegram_channel.py:250-259`) |
| B9 | Telegram session pool → worker | Multiple concurrent workers + interactive login | Shared `./sessions` dir | `fcntl.flock` on `<name>.lock`; delete refuses while locked; name regex blocks separators (`telegram_sessions.py:59-90`, `:366-378`; `telegram_channel.py:148-175`) |
| B10 | API key → session-only operations | `dwmon_` bearer key | Script review, logout | `request.state.api_key_scopes is not None` → 403 (`script_routers.py:33-36`, `:127`; `routers.py:199-201`) |
| B11 | Browser SSE stream | Long-lived DB-polling generator | Analyst browser | Connect-time role check; per-iteration JWT re-check for browser sessions only (`run_logs.py:51-54`) |
| B12 | nginx → API (`X-Forwarded-For`) | Any HTTP client | Login throttle key derivation | XFF overwritten at nginx (`nginx.conf:15`); uvicorn trusts only `FORWARDED_ALLOW_IPS` (`docker-compose.yml:43`) |
| B13 | Scraped/fetched content → DB and UI | Third-party HTML/JSON/archives | `findings`, `notifications`, `run_stages.log_excerpt`, `legacy_metadata` | Length caps (`rest_api.py:14-17`), `parse_ulp_line` bounds, React escaping; **no HTML sanitisation layer** |
| B14 | Phase 4 (planned) provider → application | LLM output, tool-call arguments, SSE deltas | Redacted service layer | Contract-only — see §8 |

---

### 7. New attack surfaces ranked by risk

The ranking accounts for who can reach each component, how much damage a compromise could cause and how well existing controls limit that damage.

1. **Scripted-collector sandbox (`backend/app/script_runtime/sandbox.py:46-112`, `backend/app/script_runtime/runner.py:163-225`).** Arbitrary Python execution, gated only by a two-admin human review and a digest check. The sandbox runs as a non-root user with no network, a read-only filesystem and dropped capabilities. It lacks a seccomp profile and per-process CPU/RSS limits. The same two admins write the `FetchPolicy` that controls which resources the script can fetch. This is the largest new attack surface. Give priority to reviewing frame parsing, budget accounting, the `done`/`file` protocol, and the sandbox→broker trust of every op.

2. **Broker container network position + cookie jar (`docker-compose.yml:128-149`, `backend/app/script_runtime/runner.py:228-248`).** The broker holds plaintext third-party session cookies and sits on the default bridge with reachability to PostgreSQL and Redis that it does not need. It is also the process that parses untrusted script requests. Recommend `network_mode` review (an egress-only network) and verifying that `load_broker_cookies` cannot be coerced into reading outside `DWMON_COOKIES_FILE` / `CREDENTIALS_DIRECTORY`.

3. **`7z` extraction with a caption-derived password (`backend/app/collectors/telegram_channel.py:63-71`, `:230-288`).** Attacker-controlled text reaches a subprocess argv element and an extraction tree. The zip-slip and symlink guards exist but are worth verifying adversarially (hardlinks, device nodes, absolute paths inside the archive, `-snl-` semantics, and whether `is_relative_to` is applied to the *resolved* path in all cases). Also check whether a crafted archive can exhaust the 4 GB `max_gb` / `max_run_minutes` budget or the worker's scratch disk.

4. **Login throttle trust in `FORWARDED_ALLOW_IPS` (`backend/app/api/routers.py:158`, `docker-compose.yml:43`, `:54-55`).** The API is published on host port 8000 *and* proxied by nginx. If `DWMON_UI_PROXY_IP` is ever widened (e.g. to the Docker gateway or a CIDR), `request.client.host` becomes attacker-controlled and the 30/min IP throttle is bypassable; unbounded distinct spoofed IPs also grow the Redis keyspace without limit. There is no test asserting the proxy-trust configuration.

5. **SSE run-log stream (`backend/app/api/run_logs.py:39-96`, `backend/app/api/pipeline_routers.py:665-686`).** No per-user run ownership, no cap on concurrent streams, a fresh DB session per 1 s poll per stream, up to 3600 s per nginx connection, and **no mid-stream re-check for API-key callers** (only browser JWTs are re-validated). Commit `b824455` removed a defensive redaction pass, so the safety of the stream now rests entirely on `ProgressCode` being integer-only and `safe_failure` being class-only.

6. **Telegram session pool and interactive login (`backend/app/services/telegram_sessions.py:211-378`, `backend/app/collectors/telegram_channel.py:107-175`).** Plaintext MTProto auth keys on a host bind mount shared by the root-running API and every worker; the API can create and delete them. `_download_parallel` uses private Telethon internals and shares `session.auth_key` across up to 4 extra senders (`telegram_channel.py:530-553`). Worth checking: race conditions between `start_login`/`verify_login`/`delete_session` and a worker holding the flock, and whether the pending-login map can be exhausted (cap 8) to deny admin login.

7. **Parallel MTProto downloader (`backend/app/collectors/telegram_channel.py:555-665`).** `os.pwrite` at attacker-influenced offsets with no explicit `O_APPEND`/size clamp beyond a post-hoc `fstat` comparison; the fallback path deletes and re-downloads. Review the cancellation/`finally` ordering (`:666-675`) for fd leaks and for partial-file survival.

8. **Source-config redaction round-trip (`backend/app/api/pipeline_routers.py:292-355`, `:497-507`).** `_restore_redacted_config` lets a client overwrite any sensitive key by sending the literal string `***REDACTED***` — it only restores when the key exists in `previous`. Verify there is no key that is sensitive by name but absent from `previous` and therefore silently settable to the sentinel, and that nested `headers` objects cannot smuggle values past `_redact_sensitive_config`.

9. **Admin cookie-management endpoints (`backend/app/api/pipeline_routers.py:831-892`).** `host` is a path parameter and reaches `normalize_cookie_host`; the store is a global, host-keyed secret map with no per-source scoping. A script whose approved `session_hosts` includes a host will receive whatever cookie an admin stored for it. Confirm the admin-only + `admin`-scope gate is the only control and that no CSRF path exists (the API is bearer-token based, so CSRF is not applicable — but the token lives in `localStorage`, `frontend/src/api/client.ts:5-17`).

10. **Script review authorisation (`backend/app/api/script_routers.py:117-144`).** `approve` deliberately uses `get_optional_user` so denials are audited. Verify: the `uploader_id != caller` check cannot be bypassed by an API key (it is separately blocked at `:127`), the `status == "draft"` + `sha256` conditional UPDATE is race-safe, and the `get_version` call at `:129` cannot be reached with `user=None`.

11. **Retention retro-rescheduling and purge (`backend/app/repositories/sqlalchemy.py:353-393`, `backend/app/services/retention_service.py:80-100`).** An admin lowering `artifact_retention_ttl_days` or `artifact_retention_max_mb` now shortens existing artifacts and triggers deletion of encrypted files. Confirm the unlink is confined to `settings.artifact_dir` and cannot be steered by a crafted `Artifact.storage_path`.

12. **Scoped classification change (`backend/app/domain/classifiers.py:97-137`).** `matches_scope_target` lost the broad `TENANT_HOST_RE` / `DOMAIN_WORD_RE` heuristics and `is_excluded_match` now silently **skips** uncompilable patterns and returns `False` on timeout. Both are silent-failure modes: a ReDoS-shaped exclusion pattern that times out stops excluding, and a bad regex stops excluding. Confirm this is the intended fail-open behaviour.

---

### 8. Planned Phase 4 (BYOK AI assistant) contract

Phase 4 was still a specification at the time of review. The codebase had no `assistant` router, `AsyncOpenAI` import or assistant UI. The only source for this contract was `backend/tests/integration/test_phase4_assistant.py` (`pytestmark = pytest.mark.phase4`), the only test file marked for Phase 4.

#### 8.1 Endpoints

| Method | Path | Auth | Contract |
|---|---|---|---|
| PUT | `/api/v1/assistant/settings` | **Admin only** (401 anon, 403 viewer, 403 analyst) | Body `{base_url, model, api_key}`. Response must **not** contain the key (`:99-107`) |
| GET | `/api/v1/assistant/settings` | Admin | Returns `base_url`, `model`, `key_configured: true`; must **not** contain an `api_key` field (`:110-118`) |
| POST | `/api/v1/assistant/chat` | Authenticated (401 anon) | Body `{message}`. Response is `text/event-stream` with `event: <type>` / `data: <json>` frames (`:81-96`, `:129-141`) |
| POST | `/api/v1/assistant/drafts/dry-run` | **Admin only** (403 viewer) | Body `{name, kind, config}`. Runs the collector with `dry_run=True` and `checkpoint={}`; must not persist a source or a finding (`:211-247`) |

#### 8.2 SSE event vocabulary

`delta` (`{"text": ...}`), `done` (`{}`), `error`, and `source_draft` (the drafted source object) — `backend/tests/integration/test_phase4_assistant.py:140`, `:177`, `:188`, `:225`.

#### 8.3 Provider call shape

- Real `AsyncOpenAI` client against an OpenAI-compatible `base_url`; the test intercepts only `httpx.AsyncHTTPTransport.handle_async_request`, so the client and serialisation are the genuine ones (`:51-63`).
- Exactly one `POST {base_url}/chat/completions` per turn, `Authorization: Bearer {api_key}`, `model` and `stream: true` asserted (`:53-57`).
- Tool results are fed back to the provider in a follow-up request as a `role: "tool"` message — this is the point where redacted data crosses back out to the provider (`:153-161`).

#### 8.4 Tools

| Tool | Contract |
|---|---|
| `list_findings` | Returns **only safe fields**. The tool payload may contain the username and the masked password (`"Ult***********"`). It must **not** contain the plaintext password, `password_encrypted`, `password_sha256_prefix`, or the provider key (`:144-161`) |
| `reveal_password` | Must **not** exist as a callable tool, even for a signed-in Admin whose REST session *can* reveal. The model must be unable to trigger `password.reveal`; no audit row with that action may appear (`:164-181`) |
| `draft_source_config` | Emits a `source_draft` SSE event. It must **not** execute the collector, must **not** create a source, and must **not** create findings. Execution happens only on the explicit `POST /assistant/drafts/dry-run` (`:211-238`) |

#### 8.5 Trust boundaries Phase 4 must respect

1. **Provider ↔ application.** The provider is an external, operator-chosen endpoint. Its output (deltas, tool-call names, tool-call arguments) is untrusted input. `base_url` must go through the same SSRF guard as every other outbound URL (`backend/app/security/ssrf.py`), because it is admin-supplied and could otherwise be pointed at `169.254.169.254` or an internal service.
2. **Redaction boundary.** The tool-result payload is the only channel where application data reaches the provider. It must be built from a whitelist of safe columns, never from a serialised ORM row.
3. **Model permission boundary.** The model has its own permission set, strictly narrower than the calling user's. A signed-in Admin must not be able to escalate the model into `reveal_password` or any write.
4. **Secret boundary.** The provider key must be encrypted at rest, write-only in the API, absent from `/api/v1/audit` output, absent from a raw database dump, and absent from error streams even when the upstream provider echoes it back in an error body (`:110-126`, `:183-189`).
5. **Dry-run boundary.** A generated draft must be inert until an explicit admin dry-run request, and a dry-run must not persist sources, findings, checkpoints, or notifications (`:224-238`).
6. **Audit boundary.** Assistant tool invocations must not produce `password.reveal` audit rows, and the assistant must not be a way to perform unaudited sensitive reads.

---

### 9. Deployment details and provider policies outside the review

- Host-side ownership and permissions of `./secrets`, `./sessions`, `./data/script-broker-scratch` before container start were not inspected.
- Whether `FORWARDED_ALLOW_IPS` is actually honoured depends on the uvicorn version's proxy-header defaults; `backend/Dockerfile:24` passes no explicit `--proxy-headers` / `--forwarded-allow-ips` flag. This should be confirmed at runtime.
- The `bwrap` legacy path in `backend/app/script_runtime/runner.py:130-161` is live code but has no compose wiring; whether any deployment or test uses `--root` was not determined.
- The repository did not establish whether the host firewall or ingress rules expose ports 8000 and 3000.
- Whether `script_runner_sock` mounted `:ro` into `api`/`worker` allows `connect()` on the socket in every Docker/overlayfs configuration was not verified at runtime.
- The Phase 4 provider's data-retention and training policy is out of scope for source analysis.
