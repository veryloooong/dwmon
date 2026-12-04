# Architecture: dwmon

## Assessment Scope

- Repository: `/home/ubuntu/Downloads/dwmon`
- Revision assessed: `6584f13`
- Scope: backend, frontend, database schema, collectors, workers, deployment configuration, CLI, and tests.
- Runtime data directories, session files, retained artifacts, exports, and `.env` contents are outside source-analysis scope.
- Phase 4 AI assistant and Phase 5 MCP server are contract-only; no application routes or UI are mounted.

## Technology Stack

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

## Architecture Overview

`dwmon` is a multi-process security-operations application. It is not a separate microservice per domain; one Python codebase is deployed as an API, scheduler, and two worker processes. A React single-page application provides the analyst workbench.

### Browser and API tier

- `frontend/src/main.tsx` initializes Mantine, TanStack Query, authentication state, and React Router.
- `frontend/src/App.tsx` exposes login plus protected Overview, Findings, Accounts, Runs, Notifications, Sources, Settings, Audit, and Users views.
- `frontend/src/api/client.ts` sends requests to `/api/v1`, attaches the bearer token from `localStorage`, handles JSON errors, downloads exports, uploads OathNet HTML, and reads run-log SSE responses.
- nginx serves the compiled SPA and proxies `/api/` to `api:8000` with buffering disabled.
- FastAPI mounts two routers under `/api/v1`: `backend/app/api/routers.py` and `backend/app/api/pipeline_routers.py`.

### Application and persistence tier

- `backend/app/domain/` contains pure enums, classifiers, normalization, password masking, deduplication, and legacy parsing.
- `backend/app/repositories/` defines repository protocols and SQLAlchemy implementations.
- `backend/app/services/` contains authentication, triage, reclassification, export, migration, retention, and notification use cases.
- `backend/app/db/models.py` defines 11 core tables: users, API keys, scope rules, sources, pipeline runs, run stages, artifacts, accounts, findings, notifications, and audit events.
- `backend/alembic/versions/0001_initial_schema.py` creates the initial PostgreSQL schema.
- API dependencies create an async SQLAlchemy session per request and resolve the current user from JWT or API key.

### Collection and pipeline tier

- `backend/app/workers/scheduler.py` evaluates enabled source cron expressions every 60 seconds and enqueues deterministic ARQ jobs.
- `backend/app/workers/tasks.py` starts fast and heavy workers, builds the collector registry, runs source jobs, and schedules artifact purging.
- `backend/app/pipeline/runner.py` executes four stages: `fetch`, `process`, `ingest`, and `output`.
- Registered collectors are `web_bs4`, `manual_upload`, `secretline`, and `telegram_channel`.
- `telegram_bot` has no registered collector. `rest_api` exists as a source enum but the Secretline plugin registers under `secretline`.
- Collector observations become normalized `RawObservation` objects. Artifacts become `FetchArtifact` objects and are subject to retention policy.

### Output and operations tier

- `backend/app/publishers/` maps redacted finding/run DTOs to `dwmon`, ECS, or OCSF formats.
- Redis Streams and HTTP webhooks are independently toggleable through `scope_rules.output_settings`.
- `backend/app/enrichers/hibp.py` sends only the first five SHA-1 characters of a password to HIBP.
- `backend/app/services/retention_service.py` encrypts retained small artifacts and records metadata for large or expired artifacts.
- `backend/app/cli.py` provides administrative user creation, legacy CSV migration, checkpoint import, and OpenAPI export.

## Data Flow

### 1. Authentication

1. Browser posts username/password to `POST /api/v1/auth/login`.
2. `AuthService` loads the user from PostgreSQL, checks active state, and verifies the password with Argon2id.
3. API returns an HS256 JWT containing user ID, username, role, issued-at, and expiration claims.
4. Browser stores the token in `localStorage` and sends it as `Authorization: Bearer`.
5. `get_current_user` validates either a JWT or a `dwmon_` API key, loads the active user, and records API-key scopes on request state.
6. `require_roles` applies role and optional API-key scope checks.

### 2. Analyst read and triage

1. React pages query FastAPI through TanStack Query.
2. Routers apply authentication/authorization and construct repository filters.
3. Repositories query PostgreSQL through SQLAlchemy expressions.
4. `FindingOut` returns usernames, domains, source metadata, masked passwords, password length, and SHA-256-derived correlation data; it omits plaintext and ciphertext.
5. Analyst/admin reveal calls `POST /api/v1/findings/{id}/reveal`.
6. `TriageService` decrypts the password with Fernet, writes an audit event, and returns plaintext to the authorized caller.
7. Triage updates, soft deletion, and restoration modify findings and write audit events. Soft deletion requires a reason.

### 3. Source configuration and execution

1. An admin creates or updates a source through `/api/v1/sources`.
2. Source kind, queue, cron expression, catch-up flag, and arbitrary JSON configuration are stored in PostgreSQL.
3. A manual/dry run endpoint constructs `PipelineRunner` inside the API process.
4. Scheduled runs are selected by the scheduler and placed on the fast or heavy ARQ queue.
5. A worker resolves the collector by source kind and passes merged source configuration, checkpoint, and dry-run state to it.
6. Collector output is logged as run stages and metrics in PostgreSQL.

### 4. Fetch and external content processing

- `web_bs4` performs configured HTTP(S) requests, parses HTML with BeautifulSoup/lxml, applies CSS selectors/regexes, and emits observations.
- `manual_upload` parses uploaded OathNet HTML or ULP text entirely in-process and returns the uploaded bytes as an artifact.
- `telegram_channel` uses a Telethon session, serializes session access with `fcntl.flock`, downloads eligible attachments to disk, extracts supported archives with `7z`, scans content with `rg`, and deletes temporary files.
- `secretline` crawls an index, may create and persist an authenticated session, follows supported mirror links, downloads files with `curl` or `megadl`, scans them with `rg`, and deletes downloads.
- External content is converted into `RawObservation` fields containing domain, username, password, source metadata, dates, and optional provenance.

### 5. Process and ingest

1. Pipeline normalizes domains and source URLs.
2. Empty domain/username observations and configured exclusion matches are rejected.
3. A SHA-256 dedupe key is built from username, password, domain, occurrence date, and source label.
4. In-run and database duplicates are suppressed.
5. Password status, identity class, and initial severity are classified.
6. Leaked plaintext passwords may be checked through the HIBP range API.
7. Accounts are upserted by lowercase username.
8. Findings store encrypted plaintext, masked value, length, SHA-256 prefix, HIBP count, provenance, severity, and verification state.
9. Source checkpoints are updated after successful non-dry-run ingestion.

### 6. Output and retention

1. New findings are converted to redacted `FindingEventDTO` objects.
2. Selected mapper creates `dwmon`, ECS, or OCSF JSON.
3. Composite publisher writes to Redis Streams and/or an admin-configured HTTP webhook.
4. P1 candidates create in-app notifications.
5. Run completion events and metrics are persisted.
6. Small artifacts are Fernet-encrypted under the artifact directory with restrictive permissions; larger artifacts are recorded as immediately purged.
7. Fast worker runs a daily purge job for expired retained artifacts.

### 7. Export and migration

- CSV and full XLSX exports decrypt active findings and return plaintext passwords to authorized Admin/Analyst callers with `exports:read`.
- Redacted XLSX masks passwords.
- `dwmon migrate-csv` reads legacy CSV, normalizes rows, encrypts passwords, deduplicates, and stores legacy provenance in `legacy_metadata`.
- `dwmon import-checkpoints` reads legacy JSON checkpoint files and seeds source configuration/checkpoints.

## Entry Points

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

## Trust Boundaries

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

## Privilege Levels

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

## Sensitive Data Inventory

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

## Security-Sensitive Architectural Surfaces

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
