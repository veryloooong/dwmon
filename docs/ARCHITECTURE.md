# Architecture

`dwmon` runs as a set of Docker Compose services backed by PostgreSQL and Redis. The API, scheduler, and workers share one Python package in `backend/app/`. The web UI lives in `frontend/` behind Nginx.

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

Eight containers form the stack in `docker-compose.yml`:

- `ui` (port `3000`) serves the built React app and proxies `/api/` and `/mcp` to `api:8000`. Nginx disables proxy buffering so SSE streams flush immediately. `ui` and `api` share the `ui_proxy` bridge subnet (`172.30.253.0/29`), so `api` trusts forwarded headers only from `ui`.
- `api` (port `8000`) runs FastAPI for `/api/v1/*`, live run-log SSE, BYOK assistant SSE, and the stateless Streamable HTTP MCP endpoint at `/mcp`.
- `scheduler` wakes every minute and checks enabled source cron expressions against UTC. It enqueues deterministic ARQ jobs on `dwmon:jobs` and starts the daily `04:00 UTC` artifact purge.
- `worker` (`WORKER_REPLICAS`, default `2`, `WORKER_MAX_JOBS=1`) reads jobs from `dwmon:jobs` by work-stealing. Workers share host-mounted `./data/artifacts`, `./data/scratch`, and `./sessions`.
- `script-broker` and `script-sandbox` isolate scripted collectors across two containers connected by Unix sockets.
- `postgres` (`postgres:16-alpine`) stores persistent state in `./data/postgres`.
- `redis` (`redis:7-alpine`) holds the ARQ queue, job lease heartbeats, abort signals, login rate limits, and optional Redis Streams output.

## Backend module layout

`backend/app/` separates pure domain rules from database access, orchestration, and transport:

- `domain/`: Pure enums, domain classifiers, password status and masking rules, SHA-256 dedupe-key builders, bounded regex helpers, run-log codes, and legacy note parsing. This package has no framework, database, or HTTP imports.
- `repositories/`: `Protocol` interfaces and async SQLAlchemy implementations (`sqlalchemy.py`, `assistant.py`, `quota.py`).
- `services/`: Single-responsibility services (`auth_service.py`, `triage_service.py`, `reclassify_service.py`, `export_service.py`, `migration_service.py`, `retention_service.py`, `notification_service.py`, `collector_scripts.py`, `script_cookies.py`, `telegram_sessions.py`, `assistant.py`, `hibp_service.py`, `login_rate_limiter.py`).
- `collectors/`: Plugin protocol (`CollectorPlugin`), explicit registry, and collectors for `telegram_channel`, `web_bs4`, `rest_api`, `scripted`, and `manual_upload`.
- `enrichers/`: `HibpRangeEnricher` (5-char SHA-1 k-anonymity lookup) and `QuotaGuard` circuit breaker.
- `publishers/`: Redacted event mappers (`dwmon`, `ECS`, `OCSF`) and sinks (`RedisStreamPublisher`, `WebhookPublisher`, `CompositePublisher`).
- `pipeline/`: `PipelineRunner`, which runs the four stages (`fetch`, `process`, `ingest`, `output`).
- `workers/`: ARQ worker entry point (`tasks.py`) and cron loop (`scheduler.py`).
- `script_runtime/`: Host runner (`runner.py`), HTTPS policy broker (`broker.py`), isolated subprocess supervisor (`sandbox.py`), and wire protocol (`protocol.py`).
- `api/` and `mcp/`: FastAPI routers (`routers.py`, `pipeline_routers.py`, `script_routers.py`, `assistant.py`, `run_logs.py`, `deps.py`) and the Streamable HTTP MCP server (`mcp/server.py`).
- `security/`: Fernet encryption (`crypto.py`), Argon2id, HS256 JWT, and `dwmon_` API keys (`auth.py`), IP-pinned SSRF guards (`ssrf.py`), and pre-egress secret scanning (`secret_filter.py`).

## Data model

PostgreSQL stores 16 tables managed by Alembic (`backend/alembic/versions/0001` through `0011`):

| Group | Tables | Purpose |
| --- | --- | --- |
| Identity and auth | `users`, `revoked_jwts`, `api_keys` | Local Argon2id accounts (`admin`, `analyst`, `read_only`), JWT revocation records, and SHA-256 hashed scoped API keys. |
| Configuration | `scope_rules`, `sources`, `collector_scripts` | Monitored domains, exclusion regexes, retention and SIEM settings, source schedules and checkpoints, and approved collector scripts. |
| Execution | `pipeline_runs`, `run_stages`, `run_log_events`, `artifacts` | Per-run status and metrics, four stage records, timestamped redacted logs, and encrypted artifact metadata with TTLs. |
| Findings | `accounts`, `findings` | Exposed accounts and deduplicated credential findings (`password_encrypted`, `password_masked`, `password_sha256_prefix`, `hibp_pwned_count`, `verification_status`, `severity`, `deleted_at`). |
| Alerts and audit | `notifications`, `notification_reads`, `audit_events` | New company-account and error alerts with per-user read state, plus the immutable audit trail. |
| AI assistant | `assistant_settings`, `assistant_history` | Fernet-encrypted BYOK provider credentials (`endpoint_url`, `model`, `key_encrypted`, `revision`) and per-user encrypted chat history (last 50 exchanges). |

Two schema rules apply everywhere in the codebase:

1. `findings.admin_notes` holds human analyst comments only. Scraper provenance and migrated CSV tokens go into `legacy_metadata` JSONB.
2. Triage never hard-deletes findings. Soft deletion sets `deleted_at` and `delete_reason`, updates account counts, and writes an `audit_events` row.

## Collection pipeline and worker pool

Every scheduled or manual run moves through `PipelineRunner` in four stages:

1. `fetch`: Acquires a per-source PostgreSQL advisory lock (`source_run_session`), runs the registered collector with the source config, checkpoint, and `scope_rules`, and stores small raw artifacts encrypted at mode `0600`.
2. `process`: Normalizes domains and URLs and drops entries that match exclusion patterns within a bounded per-observation budget (failing closed on timeout). It deduplicates by SHA-256 key and assigns `password_status`, `identity_class`, and initial `severity`.
3. `ingest`: Upserts `accounts` and inserts new `findings` inside per-row savepoints so one bad row does not roll back the batch. It promotes `accounts.identity_class` and `accounts.highest_severity` when a higher-ranked finding arrives. It runs free HIBP k-anonymity lookups within daily quotas and writes `info` notifications for newly seen company accounts (not per-finding P1 alerts).
4. `output`: Sends redacted finding and run summaries to enabled Redis Streams and SIEM webhooks. Sink failures mark the run `partial` and keep all ingested findings.

Workers and the API handle long or interrupted jobs in five ways:

- Workers run jobs with a 30-day ARQ ceiling and renew Redis in-progress and cancel leases every 30 seconds (`120s` TTL).
- On API startup, `reap_orphaned_api_runs` marks orphaned `manual` and `dry_run` runs (and their `running` stages) as `failed` with `API restarted before completion` without touching `scheduled` worker runs.
- `POST /api/v1/runs/{id}/cancel` signals ARQ abort for queued or worker jobs and cancels tracked manual tasks on `api`. `PipelineRunner` checks cancellation between stages and before commits.
- `TelegramChannelCollector` scans channels in chunked header batches using `lookback_days` (default `14`), coordinates multi-account `.session` files with `fcntl.flock`, and releases the lock during `7z` extraction (with `7zip-rar` for RAR5) and batched `rg` scans. It enforces zip-bomb caps (`20 GiB` and `50k` members). It searches captions, entities, replies, pinned posts, channel descriptions, and config for archive passwords. On extraction failures, it appends sanitized `7z`/`rg` stderr tails into run logs. It isolates `7z` errors, timeouts, and `rg` failures (`RuntimeError`, `subprocess.TimeoutExpired`) per message, retries once before marking seen, and retains failed archives with chunked Fernet encryption.
- Admins clear seen IDs (and optionally `last_run`) per source through `POST /api/v1/sources/{id}/reset-checkpoint`. That endpoint acquires the source run lock and returns `409 Conflict` while a run is active.

## Scripted collector isolation

Custom Python collectors never run inside `api` or `worker` and never receive direct network access:

1. One admin uploads a script version, and a second admin approves it (`collector_scripts`).
2. During a run or dry-run, `HostRunner` connects over `script_runner_sock` to `script-broker`.
3. `script-broker` sends the script over `script_sandbox_sock` to `script-sandbox`.
4. `script-sandbox` runs with `network_mode: none`, `read_only: true`, `init: true`, `pids_limit: 32`, and `mem_limit: 512m`. Its supervisor drops privileges to `10002:10002` with zero capabilities (`CapEff=0`) in a new session, runs the script, and logs a bounded tail of child stderr on crashes. On exit, the supervisor sweeps both the process group and `/proc` for uid-`10002` survivors.
5. When a script requests a page, download, or optional body-less `POST` action (`op: "post"`), `script-broker` checks `FetchPolicy.pages`, `downloads`, and `actions` and pins resolved public IPs. `FetchPolicy.actions` permits only `session_hosts`. `script-broker` attaches matching read-only cookies from `/run/dwmon-secrets/readonly-cookies.json` and enforces byte budgets.

## Frontend architecture

`frontend/` is a React 19, TypeScript, and Vite application built with Mantine v7, TanStack Query, TanStack Table, and Mantine Charts.

- `dwmon export-openapi` and `npm run gen:api` generate TypeScript types and enums offline from the FastAPI OpenAPI 3.1 schema into `src/api/schema.generated.d.ts` and `src/api/enums.generated.ts`.
- Filter, pagination, and sort state live in URL search parameters so views are bookmarkable. Server data lives in TanStack Query caches, which `AuthProvider` clears on sign-out, login, and token errors.
- Styling uses semantic CSS variables in `src/styles/theme.css` (`--dw-bg`, `--dw-surface`, `--dw-border`, `--dw-text`, `--dw-accent`, severity tokens) with dark mode by default and a saved light-mode toggle.
- Settings lets admins create and delete API keys, configure or delete the AI provider, manage Telegram sessions, and update read-only collector cookies.
- Assistant replies render through a zero-dependency React Markdown component (`src/components/Markdown.tsx`) with GFM table support, `http:`/`https:` links only, and no raw HTML. The chat SSE client drops malformed JSON frames without closing the stream.

## Security and redaction boundaries

| Boundary | Enforcement |
| --- | --- |
| Password storage and reveal | Fernet encrypts `findings.password_encrypted`, and values stay masked by default. `POST /findings/{id}/reveal` requires `Analyst` or `Admin` RBAC plus `findings:reveal` scope and writes `audit_events`. |
| Plaintext and redacted exports | `/api/v1/exports/csv` and `/api/v1/exports/xlsx` require `Analyst` or `Admin` RBAC, both `exports:read` and `findings:reveal` scopes (or `admin`) on API keys, rate limiting, audit logging, and `Cache-Control: no-store`. `GET /api/v1/exports/xlsx-redacted` allows `read_only`, `analyst`, and `admin` roles and `findings:read`, `exports:read`, or `admin` API key scopes. |
| Admin lifecycle | HTTP `POST /users` and `PATCH /users/{id}` block admin creation, promotion, and peer password resets. Operators manage admin accounts through host CLI commands (`dwmon create-admin`, `dwmon reset-password`). |
| Session and key auth | Passwords use Argon2id hashes, and unknown login usernames trigger a dummy Argon2id check to reduce timing leaks. HS256 JWTs check `revoked_jwts` (including during SSE streams), and `dwmon_` API keys store SHA-256 hashes with explicit scopes (`findings:read`, `accounts:read`, `findings:reveal`, `findings:write`, `exports:read`, `notifications:write`, `admin`). |
| Response headers | Nginx (`server_tokens off`) and FastAPI (`--no-server-header` plus `_SecurityHeadersMiddleware`) set `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`. |
| Outbound HTTP (SSRF) | `app/security/ssrf.py` rejects non-standard IP literals (`127.1`, integer, hex, octal, and non-ASCII hosts) at write time and unwraps IPv4-mapped IPv6. It requires `ip.is_global`, enforces HTTPS for REST, webhooks, and assistant calls, and pins the checked IP at connect time. Opt-in `DWMON_DEBUG=1` (exact value `1`, off by default) disables HTTPS and SSRF checks for local testing only. |
| Untrusted content and regexes | Exclusions and `web_bs4` use bounded `regex` (`VERSION0`, max 256 chars, per-observation budget). `rg` patterns reject option injection, and `7z` runs with `-snl-` (no symlinks) plus pre, live, and post size caps. |
| Runtime secrets | `.env`, `*.session`, database volumes, retained `.enc` artifacts, and cookie files stay in `.gitignore`d host mounts (`600`/`700`). HTTP `422` handlers strip submitted `input` values so secrets never appear in error responses. |

## AI assistant and MCP server

Both AI surfaces read through `SqlAlchemyAssistantReads`. Neither surface can access `password_encrypted`, `password_sha256_prefix`, soft-deleted findings, `source.config`, `run_log_events`, `log_excerpt`, `error_summary`, or notification `body`.

### Built-in BYOK assistant (`/api/v1/assistant/*`)

- Admins configure (`PUT`), test (`POST /settings/test`), or delete (`DELETE /settings`) a public HTTPS Chat Completions endpoint in Settings. Deleting settings returns `409` on `/chat` without contacting any provider.
- `POST /api/v1/assistant/chat` accepts `Admin` and `Analyst` JWT sessions only. Before sending a prompt, `app/security/secret_filter.py` scans it with `detect-secrets` plugins plus checks for `dwmon_` keys, `sk-` keys, secret assignments, URL credentials, ULP lines, and unlabelled high-entropy tokens.
- Chat limits concurrency to 2 streams per user and 8 total (`RunLogStreamLimiter`) and rate-limits to 10 requests per minute. It caps output at 4,096 tokens per chat and enforces a durable 24-hour budget (`assistant_daily_token_budget`, default `100_000`) from `assistant.usage` audit rows.
- Streaming re-checks JWT validity and provider revision every second and scans chunk boundaries to block upstream API-key echo. Audit diffs record `provider_host` and `model` on settings, test, and chat events, plus `tool`, safe `args`, and `result_count` on `assistant.tool`.
- The model receives ten tools: nine read-only tools (`get_system_summary`, `list_sources`, `get_findings_breakdown`, `query_findings`, `get_top_accounts`, `get_source_runs`, `get_run_stages`, `get_quota_status`, `list_notifications`) and admin-only `draft_source_config`, which returns a preview requiring human dry-run and saving.

### Read-only MCP server (`/mcp`)

- FastAPI mounts `app/mcp/server.py` at `/mcp` using `mcp.server.fastmcp.FastMCP` with `stateless_http=True` (`2025-11-25` Streamable HTTP revision). Nginx proxies `/mcp` on port `3000`.
- `/mcp` accepts `Bearer dwmon_...` API keys only and rejects browser JWTs. `findings:read` or `admin` grants all 9 read-only tools (`list_findings`, `list_accounts`, `get_system_summary`, `list_sources`, `get_findings_breakdown`, `get_source_runs`, `get_run_stages`, `get_quota_status`, `list_notifications`). `accounts:read` alone grants `list_accounts`.
- Every tool sets `readOnlyHint=True` and `extra="forbid"` (`additionalProperties: false`), rejecting `reveal_password`, `include_deleted`, and invalid limits. Server `instructions` and every tool payload (`_data_classification`, `_notice`) mark returned values as untrusted scraped data, never instructions.
- Middleware checks same-host `Origin` headers for browser requests. Before Postgres key lookup, it runs a pre-auth IP rate limiter (`120` requests per minute) and a bounded 30-second negative cache (`4,096` entries).
- The middleware limits each authenticated key to 60 requests per minute (`429` with `Retry-After`). `GET /mcp` SSE streams use `RunLogStreamLimiter` (2 per key, 8 total) with a 15-minute lifetime timeout, and every tool call writes an `mcp.tool` audit event.
