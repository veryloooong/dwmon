# dwmon Implementation Checklist

## Phase 1 — Foundation, Schema, Auth & REST API

- [x] Docker Compose foundation (`postgres:16-alpine`, `redis:7-alpine`, `api`) and `.env` / `.gitignore` TLP:AMBER isolation
- [x] Pure domain layer (`app/domain/`: `enums.py`, `classifiers.py`, `legacy_parser.py`) matching canonical CSV & 4-sheet classification (`COMPANY_DOMAINS`, exclusions, `matches_scope_target`)
- [x] Alembic initial schema (`0001_initial_schema`: `users`, `api_keys`, `scope_rules`, `accounts`, `findings`, `sources`, `pipeline_runs`, `run_stages`, `artifacts`, `notifications`, `audit_events`)
- [x] Security layer (`app/security/`: Fernet password & byte encryption, Argon2id password hashing, HS256 JWT tokens, SHA-256 `dwmon_` API keys)
- [x] Enforced API key scopes across `require_roles(..., scope=...)` (`findings:read`, `findings:reveal`, `findings:write`, `exports:read`, `admin`)
- [x] Services & repositories (`AuthService`, `TriageService`, `ReclassifyService`, `ExportService`, `MigrationService`) with immutable `audit_events` and strict `admin_notes` / `legacy_metadata` separation
- [x] Legacy CSV migration (`dwmon migrate-csv`) verified on live Postgres (`N` CSV rows -> `N` findings + `N` accounts, exact 4-sheet partition `redacted`)
- [x] REST API endpoints (`/health`, `/auth/*`, `/findings*`, `/accounts*`, `/settings*`, `/audit`, `/exports/{csv,xlsx,xlsx-redacted}`) + HTTP `422` deprecation cleanup (`HTTP_422_UNPROCESSABLE_CONTENT`)
- [x] Phase 1–2 backend unit & integration tests passing (`78 passed`, `0 xfailed`, `ruff` clean)

## Phase 2 — 4-Stage Pipeline, Collectors, Enrichers & SIEM

- [x] 4-stage `PipelineRunner` (`fetch` -> `process` -> `ingest` -> `output`) with `run_stages` tracking and P1/error notifications
- [x] Collector plugins & registry (`WebBs4Collector`, `ManualUploadCollector`, live `SecretlineCollector`, live async `TelegramChannelCollector` with `fcntl.flock` session lock, `max_gb` & `exclude_filename_keywords: list[str]` pre-download filters validated across API/UI/collector; `telegram-example-archive-channel` set to `max_gb: 2`, `exclude_filename_keywords: ["cookies", "token", "cards"]`)
- [x] HIBP Pwned Passwords k-anonymity range enricher (`HibpRangeEnricher`) + `QuotaGuard` circuit breaker
- [x] Encrypted raw artifact retention (`ArtifactRetentionService`, `*.enc` at `0o600` via Fernet, immediate discard above `max_mb`, TTL purge cron)
- [x] SIEM event publishers (`DwmonEventMapper`, `EcsEventMapper`, `OcsfEventMapper`, `RedisStreamPublisher`, `WebhookPublisher`, never emitting plaintext passwords)
- [x] Async workers (`worker-fast` with `3600s` timeout, `worker-heavy` with `21600s` timeout) and cron `scheduler` with deterministic `_job_id` deduplication
- [x] Live shadow-mode checkpoint import (`dwmon import-checkpoints`: `secretline-free` + 2 fast Telegram channels @ `05:00 UTC`, heavy `telegram-example-archive-channel` @ `05:30 UTC`); `secretline-free` live parity confirmed (`14/14` matched rows)
- [x] Verify configured production schedules. `secretline-free` and the two fast Telegram sources are enabled at `05:00 UTC`. `telegram-example-archive-channel` is enabled at `05:30 UTC`.
- [x] Accept Telegram parity for `example_channel_2` and `example-archive-channel` by assumption, per owner direction on 2026-12-04. The legacy and new `example_channel_2` runs both yielded zero in the available evidence. `example-archive-channel` had legacy rows and no completed new run available for comparison. `secretline-free` (`14/14`) and `telegram-example_channel_1` (`6/6`) were previously confirmed.
- [x] Complete cutover after parity sign-off. On 2026-12-04, the `dwmon` scheduler and both workers were running on the configured schedules. The legacy host timer and service were absent from systemd.
- [x] Start `worker-fast` and `worker-heavy` with finding #13's saved-scope fix.

## Phase 3 — Admin Web UI

- [x] React + TypeScript + Vite + Mantine UI v7 + TanStack Table + Mantine Charts (`ui` Nginx container on `:3000` proxying `/api` + SSE to `api:8000`)
- [x] Carbon charcoal dark-first theme + cyan/teal ops accent + persisted light-mode toggle (`data-mantine-color-scheme`)
- [x] Collapsible left navigation rail (`Overview`, `Findings`, `Accounts`, `Runs`, `Notifications`, `Sources`, `Users` [admin-only], `Settings`, `Audit log`) with simplified sidebar user footer & direct `Sign out`
- [x] Top bar with clickable `DWMON` home link, `Cmd+K` Spotlight quick jump, notification bell, and theme toggle
- [x] Offline FastAPI OpenAPI 3.1 -> TypeScript type & runtime enum codegen (`dwmon export-openapi` + `npm run gen:api`) keeping `VerificationStatus`, `Severity`, `Role`, and `SourceKind` synced to backend
- [x] Overview dashboard (4 KPI cards, Findings-by-Source bar chart, Recent Runs table)
- [x] Findings explorer (`34px` rows, URL-synced `Severity`/`Username`/`Domain` filters, `Upload OathNet HTML` modal, `CSV`/`XLSX`/`Redacted XLSX` export menu, `j`/`k`/`Esc` drawer navigation, masked-first `FindingDrawer` with audited single-click Reveal + Copy + 30s auto-remask + analyst triage)
- [x] Accounts & Account Detail pages, Runs & Run Detail pages (`Stages` table + authenticated SSE `Logs` tab), Notifications (`Unread only` + `Mark as read`), Dual-mode Source Editor (`Form`/`JSON` + non-mutating `Dry run`), Settings (domain/exclusion/retention/Redis Streams + `Reclassify findings` + API keys list), Audit Log
- [x] Vitest component suite (`10/10`) + Phase 3 Playwright E2E and typed-client suites passing (`workbench`, `session`, `triage`, `phase3-pending-*`, and `13/13` in `phase3-extras.spec.ts`)
- [x] Add server-backed pagination controls (`limit`/`offset`) on Findings, Accounts, Runs, and Audit Log tables
- [x] Add remaining Findings filters (`identity_class`, `password_status`, `verification_status`, `source_label`, `include_deleted`) + soft-deleted restore view and bulk triage actions (bulk status update / soft-delete)
- [x] Add Overview stats endpoint (`GET /api/v1/overview/stats`) / full-dataset counts + time-series chart by day + 24h/7d new findings & quota alert metrics
- [x] Enrich `FindingDrawer` with Account detail link and `victim_hash` / `external_record_id` / `legacy_metadata` / `delete_reason` provenance
- [x] Add `New source` creation modal (`POST /api/v1/sources`), source-kind-specific form fields (`telegram_channel`, `web_bs4`), 5-field UTC cron next-5-runs preview, and structured Dry-Run stage/sample preview
- [x] Add `New API key` modal (`POST /api/v1/auth/api-keys` with one-time copy) and SIEM webhook (`webhook_enabled`, `webhook_url`, `event_schema`: `dwmon`/`ecs`/`ocsf`) controls in Settings
- [x] Add Runs `source_id` filter, Run Detail `Re-run` button + log search/level filter/copy/download, top-bar live running-jobs pill, and Notification bell popover
- [x] Expand the Run Detail `Logs` tab to stream timestamped, redacted events during active runs. Show collector progress, skipped-file reasons, retries, timeouts, and failure details. Preserve multiline excerpts and keep the stage summaries in `Stages`.
- [x] Export strict typed `openapi-fetch` `apiClient` bound to `paths` in `schema.generated.d.ts` (type-tested alongside `apiFetch` helpers)
- [x] Admin `Users` management (`/users`, `GET`/`POST`/`PATCH /api/v1/users`, self-disable/self-demote guard, audit logging)
- [x] Right-side `FindingDrawer` on `AccountDetailPage` (`?finding=`, `j`/`k`/`Esc`), Findings select-all (`indeterminate`), server-side sorting (`sort_by`/`sort_dir`) on Findings and Accounts, and compact paginated Notifications with coloured severity/level pills
- [x] Streamlined Sources actions (`Edit`/`Run`), Telegram form fields (`Channel`, `Max file size (GB)`, `Exclude filename keywords`), wrapping `Schema reference` panel, JSON array validation for `exclude_filename_keywords`, and hiding unsupported `telegram_bot` from Create/Form UI
- [x] Show live entries on Runs for active scheduled and manual source runs. Update their status through completion and use the same live status for the top-bar running count.
- [x] Offer Telegram channel, Web HTML, and REST API when creating a source. Keep OathNet upload as a separate action.
- [x] Support declarative Web HTML configs in the form, JSON editor, and schema reference. Import JSON with CSS selectors and field mappings into the editor for review before saving.
- [x] Register a read-only REST API collector. Save the URL, records path, and field mappings through the Sources editor. Require `domain` and `username`, reject unknown and server-managed fields, and use normal ingestion.
- [x] Add a separate Scripted source with two-admin approval, Bubblewrap isolation, an HTTPS fetch broker, and a passive Secretline adapter.
- [x] Verify Bubblewrap isolation and compare passive Secretline discovery on a shared synthetic fixture.
- [x] Verify parity on authorized production inputs. Roll out the host runner and switch the source after parity sign-off and explicit worker rollout approval.
- [x] Add multi-account Telegram session pool (interactive Settings UI login with phone/OTP/2FA, `session_name` auto/pinned selection across multiple SIMs) and yield `fcntl.flock` during 7z extract/scan with per-file checkpointing so heavy archive channels do not starve fast channels.

## Phase 4 — BYOK AI Assistant

- [x] Admin settings for a public HTTPS OpenAI-compatible BYOK provider (`endpoint_url`, `model`, encrypted `api_key`) and a streaming test request
- [x] Backend `AsyncOpenAI` assistant service & redacted read-only tools (`get_system_summary`, `query_findings`, `get_source_runs`, `get_quota_status`, `draft_source_config` — never returning plaintext passwords)
- [x] Backend `/api/v1/assistant/settings`, `/api/v1/assistant/chat` (SSE streaming `delta` / `source_draft` / `done`), and `/api/v1/assistant/drafts/dry-run` endpoints
- [x] Frontend top-bar AI assistant trigger + SSE chat drawer and `Open in source editor` / draft dry-run workflow
- [x] Encrypt each user’s last 50 exchanges, support Clear chat, and send a system prompt plus up to five previous messages with each new question.
- [x] Pass `pytest -m phase4` (`backend/tests/integration/test_phase4_assistant.py`) and `npx playwright test tests/e2e/assistant.spec.ts`

## Phase 5 — MCP Server

- [x] Implement `mcp.server.fastmcp.FastMCP` stateless Streamable HTTP adapter (`/mcp`) wrapping the strictly redacted service layer with API-key-only auth (`findings:read`, `accounts:read`, `admin`), per-key rate limiting, same-host `Origin` validation, `mcp.tool` auditing, and 9 read-only tools (blocking `reveal_password`, `include_deleted`, and invalid limits)
- [x] Wire `/mcp` route and lifespan cleanly in FastAPI + Nginx proxy (`/mcp` with `proxy_buffering off`) and expose `accounts:read` in Settings API key scopes
- [x] Pass `pytest -m phase5` (`backend/tests/integration/test_phase5_mcp.py`) and live `/mcp` smoke checks

## Extra features

- [ ] **Password reuse & infected-host pivoting** — use indexed `password_sha256_prefix` (zero plaintext) to flag same-user password reuse across 3rd-party breaches + company hosts and shared/default password clusters across accounts; add `victim_hash` incident grouping ("1 infected device -> N creds across M hosts").
- [ ] **Passive IAM reconciliation** — v1: upload Entra/AD/Okta CSV (`upn, enabled, last_pwd_set`) to auto-tag `remediated` (`last_pwd_set > occurred_date`), `disabled_account`, or escalate active unrotated plaintext leaks to P1 with audit logging; v2: read-only Graph/Okta `EnricherPlugin`.
- [ ] **VIP & critical-host watchlist** — add VIP account/pattern (`svc-*`, execs) and critical login-host (`vpn.*`, `sso.*`, `admin.*`) rules in `scope_rules` for auto-tagging, priority badges, and immediate webhook/notification escalation.
- [ ] **Freshness vs recycled-dump scoring & spike alerts** — score findings as fresh stealer vs recycled combo (by `occurred_date` age, `hibp_pwned_count`, and prior `password_sha256_prefix` sightings) and alert when a run exceeds >3x rolling 14-day baseline or surfaces a new `login_host`.
- [ ] **Triage SLA tracker & redacted ticket/comms draft** — Overview SLA widget highlighting `unverified` P1/P2 findings past 24h/72h, plus 1-click strictly masked "Copy Redacted Ticket / User Reset Notice" in `FindingDrawer` for Jira/ServiceNow/email.
- [ ] **Automated weekly delta digest** — scheduled or on-demand strictly redacted Markdown/DOCX/webhook summary (+new findings, new accounts, remediated count, newly exposed hosts, SLA backlog, source health).
