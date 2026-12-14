# Architecture

`dwmon` runs as a set of Docker Compose services backed by PostgreSQL and Redis. The API, scheduler, and workers share one Python package (`backend/app/`) while the web workbench lives in `frontend/` behind Nginx.

## System topology

```mermaid
flowchart LR
    Browser["Browser (Analysts / Admins)"] -->|":3000 HTTPS/HTTP"| UI["ui (Nginx + React SPA)"]
    MCPClient["External MCP Client"] -->|":3000/mcp or :8000/mcp"| UI
    UI -->|"/api/ and /mcp"| API["api (FastAPI + MCP)"]
    MCPClient -.->|":8000/mcp"| API

    API --> PG[("postgres (PostgreSQL 16)")]
    API --> Redis[("redis (Redis 7)")]
    Scheduler["scheduler (cron + purge)"] --> PG
    Scheduler --> Redis
    Worker["worker x2 (ARQ pool)"] --> Redis
    Worker --> PG

    Worker -->|"Telegram MTProto / HTTPS / HIBP"| Ext["External Sources & HIBP"]
    Worker -->|"Unix socket"| Broker["script-broker (HTTPS policy + cookies)"]
    API -->|"Unix socket (dry-run)"| Broker
    Broker -->|"Unix socket"| Sandbox["script-sandbox (no network, uid 10002)"]
    Broker -->|"Allowlisted HTTPS"| Ext
    Worker -->|"Redacted events"| SIEM["Redis Streams / SIEM Webhooks"]
    API -->|"Pinned HTTPS"| LLM["BYOK Chat Completions Provider"]
```

Eight containers make up the stack in `docker-compose.yml`:

- `ui` (port `3000`) serves the built React app and proxies `/api/` and `/mcp` to `api:8000` with `proxy_buffering off` so SSE streams flush immediately. It shares a fixed `ui_proxy` bridge subnet (`172.30.253.0/29`) with `api` so `api` only trusts forwarded headers from `ui`.
- `api` (port `8000`) runs FastAPI for `/api/v1/*`, live run-log SSE, BYOK assistant SSE, and the stateless Streamable HTTP MCP endpoint at `/mcp`.
- `scheduler` wakes every minute, evaluates enabled source cron expressions against the current UTC window, enqueues deterministic ARQ jobs on `dwmon:jobs`, and triggers the daily `04:00 UTC` artifact purge.
- `worker` (`WORKER_REPLICAS`, default `2`, `WORKER_MAX_JOBS=1`) pulls jobs from `dwmon:jobs` via work-stealing. Workers share host-mounted `./data/artifacts`, `./data/scratch`, and `./sessions`.
- `script-broker` and `script-sandbox` isolate scripted collectors across two containers connected by Unix sockets.
- `postgres` (`postgres:16-alpine`) holds all persistent state in `./data/postgres`.
- `redis` (`redis:7-alpine`) stores the ARQ queue, job lease heartbeats, abort signals, login rate limits, and optional Redis Streams output.

## Backend module layout

`backend/app/` separates pure domain rules from database access, orchestration, and transport:

- `domain/`: Pure enums, domain/host classifiers, password status and masking rules, SHA-256 dedupe-key builders, bounded regex helpers, run-log codes, and legacy note parsing. It has no framework, database, or HTTP imports.
- `repositories/`: `Protocol` interfaces plus async SQLAlchemy implementations (`sqlalchemy.py`, `assistant.py`, `quota.py`).
- `services/`: Single-responsibility use cases (`auth_service.py`, `triage_service.py`, `reclassify_service.py`, `export_service.py`, `migration_service.py`, `retention_service.py`, `notification_service.py`, `collector_scripts.py`, `script_cookies.py`, `telegram_sessions.py`, `assistant.py`, `hibp_service.py`, `login_rate_limiter.py`).
- `collectors/`: Plugin protocol (`CollectorPlugin`), explicit registry, and implementations for `telegram_channel`, `web_bs4`, `rest_api`, `scripted`, and `manual_upload`.
- `enrichers/`: `HibpRangeEnricher` (5-char SHA-1 k-anonymity lookup) and `QuotaGuard` circuit breaker.
- `publishers/`: Redacted event mappers (`dwmon`, `ECS`, `OCSF`) and sinks (`RedisStreamPublisher`, `WebhookPublisher`, `CompositePublisher`).
- `pipeline/`: `PipelineRunner` executing the four stages (`fetch`, `process`, `ingest`, `output`).
- `workers/`: ARQ worker entry point (`tasks.py`) and cron loop (`scheduler.py`).
- `script_runtime/`: Host runner (`runner.py`), HTTPS policy broker (`broker.py`), isolated subprocess supervisor (`sandbox.py`), and wire protocol (`protocol.py`).
- `api/` and `mcp/`: FastAPI routers (`routers.py`, `pipeline_routers.py`, `script_routers.py`, `assistant.py`, `run_logs.py`, `deps.py`) and the Streamable HTTP MCP server (`mcp/server.py`).
- `security/`: Fernet encryption (`crypto.py`), Argon2id + HS256 JWT + `dwmon_` API keys (`auth.py`), and connection-level SSRF/DNS-rebinding IP pinning (`ssrf.py`).

## Data model

PostgreSQL holds 16 tables managed by Alembic (`backend/alembic/versions/0001` through `0011`):

| Group | Tables | Purpose |
| --- | --- | --- |
| Identity and auth | `users`, `revoked_jwts`, `api_keys` | Local Argon2id accounts (`admin`, `analyst`, `read_only`), JWT revocation records, SHA-256 hashed scoped API keys |
| Configuration | `scope_rules`, `sources`, `collector_scripts` | Monitored domains, exclusion regexes, retention/SIEM settings, source schedules/checkpoints/quotas, two-admin-approved collector scripts |
| Execution | `pipeline_runs`, `run_stages`, `run_log_events`, `artifacts` | Per-run status/metrics, four stage records, timestamped redacted progress logs, encrypted raw artifact metadata and TTLs |
| Findings | `accounts`, `findings` | Denormalized exposed accounts and deduplicated credential findings (`password_encrypted`, `password_masked`, `password_sha256_prefix`, `hibp_pwned_count`, `verification_status`, `severity`, `deleted_at`) |
| Alerts and audit | `notifications`, `notification_reads`, `audit_events` | P1/error alerts with per-user read state and immutable audit trail |
| AI assistant | `assistant_settings`, `assistant_history` | Fernet-encrypted BYOK provider credentials (`endpoint_url`, `model`, `key_encrypted`, `revision`) and per-user encrypted chat history (last 50 exchanges) |

Two schema rules hold everywhere in the codebase:

1. `findings.admin_notes` is reserved for human analyst comments. Scraper provenance and migrated CSV tokens go into `legacy_metadata` JSONB instead.
2. Triage never hard-deletes findings. Soft deletion sets `deleted_at` and `delete_reason`, updates account aggregates, and writes an `audit_events` row.

## Collection pipeline and worker pool

Every scheduled or manual collection runs through `PipelineRunner` in four stages:

1. `fetch`: Acquires a per-source PostgreSQL advisory lock (`source_run_session`), invokes the registered collector plugin with the source's config, checkpoint, and current `scope_rules`, and persists small raw artifacts encrypted at mode `0600`.
2. `process`: Normalizes domains and URLs, drops entries matching exclusion patterns (under a bounded per-observation regex time budget that fails closed on exhaustion), deduplicates by SHA-256 key, and classifies `password_status`, `identity_class`, and initial `severity`.
3. `ingest`: Upserts `accounts`, inserts new `findings` inside per-row savepoints so one malformed row cannot roll back the batch, runs free HIBP k-anonymity lookups within per-source daily quotas, and writes `critical` notifications for new `p1_candidate` hits.
4. `output`: Publishes redacted finding and run summaries to enabled Redis Streams and SIEM webhooks. Sink failures mark the run `partial` without discarding already-ingested findings.

How workers handle long-running jobs:

- Workers run jobs with a 30-day ARQ ceiling and renew Redis in-progress and cancel leases every 30 seconds (`120s` TTL).
- Cancelling a run (`POST /api/v1/runs/{id}/cancel`) signals ARQ abort for queued or worker jobs and cancels tracked manual tasks on `api`. `PipelineRunner` checks cancellation between stages and before commits.
- `TelegramChannelCollector` coordinates multi-account `.session` files with `fcntl.flock` and yields the lock during `7z` extraction and batched `rg` scans so large archives do not block fast channels. It enforces zip-bomb caps (`20 GiB` / `50k` members), discovers archive passwords from captions, formatted entities, replies, pinned posts, channel descriptions, and config, isolates extraction errors per message (retrying once before marking seen), and retains failed archives via chunked Fernet encryption under your retention limits.
- Admins can clear seen IDs (and optionally `last_run`) per source via `POST /api/v1/sources/{id}/reset-checkpoint`. The endpoint acquires the same source run lock and returns `409 Conflict` while a run is active.

## Scripted collector isolation

Custom Python collectors never run in the `api` or `worker` process and never get direct network access:

1. One admin uploads a script version and a second admin approves it (`collector_scripts`).
2. During a run or dry-run, `HostRunner` connects over `script_runner_sock` to `script-broker`.
3. `script-broker` sends the script over `script_sandbox_sock` to `script-sandbox`.
4. `script-sandbox` runs with `network_mode: none`, `read_only: true`, `init: true`, `pids_limit: 32`, and `mem_limit: 512m`. Its supervisor drops privileges to `10002:10002` with zero capabilities (`CapEff=0`) in a new session, runs the script, and sweeps both the process group and `/proc` for any uid-`10002` survivors on exit.
5. Whenever the script needs a page or file download, it sends a JSON request back to `script-broker`, which enforces the script's allowlisted HTTPS hosts/paths, pins resolved public IPs, attaches any matching read-only cookie from `/run/dwmon-secrets/readonly-cookies.json`, and enforces byte budgets.

## Frontend architecture

`frontend/` is a React 19 + TypeScript + Vite application built with Mantine v7, TanStack Query, TanStack Table, and Mantine Charts.

- `dwmon export-openapi` and `npm run gen:api` generate TypeScript types and enums offline from FastAPI's OpenAPI 3.1 schema into `src/api/schema.generated.d.ts` and `src/api/enums.generated.ts`.
- Filter, pagination, and sort state live in URL search parameters so views are bookmarkable; server data lives in TanStack Query caches.
- Styling relies on semantic CSS variables in `src/styles/theme.css` (`--dw-bg`, `--dw-surface`, `--dw-border`, `--dw-text`, `--dw-accent`, severity tokens) supporting dark mode by default and a persisted light-mode toggle.
- Assistant replies render through a zero-dependency React Markdown component (`src/components/Markdown.tsx`) with GFM table support and no raw HTML injection (`http:`/`https:` links only).

## Security and redaction boundaries

| Boundary | Enforcement |
| --- | --- |
| Password storage & reveal | Fernet encryption in `findings.password_encrypted`; masked everywhere by default; `POST /findings/{id}/reveal` requires `Analyst`/`Admin` RBAC + `findings:reveal` scope and writes `audit_events` |
| Admin lifecycle | HTTP `POST /users` and `PATCH /users/{id}` forbid creating, promoting, or resetting admin accounts; managed solely through host CLI (`dwmon create-admin`, `dwmon reset-password`) |
| Session & key auth | Argon2id password hashes; HS256 JWTs checked against `revoked_jwts` (re-checked during SSE streams); `dwmon_` API keys stored as SHA-256 hashes with explicit scopes (`findings:read`, `accounts:read`, `findings:reveal`, `findings:write`, `exports:read`, `notifications:write`, `admin`) |
| Outbound HTTP (SSRF) | `app/security/ssrf.py` unwraps IPv4-mapped IPv6, requires `ip.is_global`, enforces HTTPS for REST/webhooks/assistant, and pins the validated IP at connection time to block DNS rebinding |
| Untrusted content & regexes | Bounded `regex` (`VERSION0`, max 256 chars, per-observation time budget) for exclusions and `web_bs4`; `rg` patterns validated against option injection; `7z` run with `-snl` (no symlinks) and pre/live/post size caps |
| Runtime secrets | `.env`, `*.session`, PostgreSQL/Redis volumes, retained `.enc` artifacts, and cookie files live strictly in `.gitignore`d host mounts (`600`/`700`); 422 validation handlers strip submitted `input` values so secrets are never echoed |

## AI assistant and MCP server

Both external and built-in AI integrations share the same redacted read layer (`SqlAlchemyAssistantReads`) and never touch `password_encrypted`, `password_sha256_prefix`, `deleted_at IS NOT NULL`, `source.config`, `run_log_events`, `log_excerpt`, `error_summary`, or notification `body`.

### Built-in BYOK assistant (`/api/v1/assistant/*`)

- Admins configure a public HTTPS Chat Completions endpoint, model, and encrypted API key in Settings and can verify streaming via `POST /api/v1/assistant/settings/test`.
- Chat (`POST /api/v1/assistant/chat`) accepts `Admin` and `Analyst` JWT sessions only, rejects pasted credentials in prompts, rate-limits to 10 requests/minute per user, re-verifies JWT validity and provider revision every second while streaming, and scans chunk boundaries to block upstream API-key echo.
- The model gets ten tools: nine read-only tools (`get_system_summary`, `list_sources`, `get_findings_breakdown`, `query_findings`, `get_top_accounts`, `get_source_runs`, `get_run_stages`, `get_quota_status`, `list_notifications`) plus admin-only `draft_source_config`, which returns a preview that requires explicit human dry-run and saving.

### Read-only MCP server (`/mcp`)

- FastAPI mounts `app/mcp/server.py` directly at `/mcp` using `mcp.server.fastmcp.FastMCP` with `stateless_http=True` (`2025-11-25` Streamable HTTP revision), and Nginx proxies `/mcp` on port `3000`.
- The endpoint accepts `Bearer dwmon_...` API keys only and rejects browser JWTs. `findings:read` or `admin` grants all 9 read-only tools (`list_findings`, `list_accounts`, `get_system_summary`, `list_sources`, `get_findings_breakdown`, `get_source_runs`, `get_run_stages`, `get_quota_status`, `list_notifications`); `accounts:read` alone grants `list_accounts`.
- Every tool sets `readOnlyHint=True` and `extra="forbid"` (`additionalProperties: false`), rejecting `reveal_password`, `include_deleted`, and invalid limits.
- Middleware enforces same-host `Origin` validation for browser requests, rate-limits keys to 60 requests per minute (`429` + `Retry-After`), and audits every tool call as `mcp.tool`.
