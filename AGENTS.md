# AGENTS.md — `dwmon` Automated Dark Web Monitoring Platform

**TLP:AMBER · Authorized passive monitoring · Owner: security team**

Read this file before writing code, changing schemas, running collectors, or handling output. `dwmon` is the reproducible, containerized successor to the legacy `dark-web-monitoring` workspace.

---

## 1. Scope & Non-Negotiable Safety Rules

- **Authorized domains (`COMPANY_DOMAINS`):** Managed in PostgreSQL `scope_rules` (editable in UI Settings with audit logging). Confirm any new domain or source with the owner.
- **Never test credentials:** Never attempt logins, replay sessions, or test leaked passwords against any endpoint (internal or third-party). Establish validity only via internal IAM logs, password-reset state, and account-owner confirmation. Unvalidated findings may be `p1_candidate`; confirmed severity remains `p2` or lower until IAM evidence proves validity.
- **Passive collection only:** Read-only Telegram public channels/bots and clearnet/Tor passive collection are allowed. No darknet registration, no paid services, no interaction with threat actors. External-user notification belongs to the security team.
- **Secrets & TLP:AMBER data isolation:**
  - **Code belongs in git; sensitive data never does.** `.env`, `tg.session`, Postgres/Redis volumes, retained raw artifacts, and CSV/XLSX exports live strictly in mounted runtime directories excluded by `.gitignore`.
  - Never print, screenshot, log, or commit API keys, bearer tokens, session cookies, or `DWMON_ENCRYPTION_KEY`.
- **Password handling & redaction boundary:**
  - Encrypt plaintext passwords at rest in PostgreSQL (`password_encrypted`).
  - Mask passwords by default in the UI and REST API (`abc*****`). Any plaintext `reveal` action requires `Analyst`/`Admin` RBAC and writes an immutable `audit_events` record.
  - **Never** emit plaintext passwords to Redis Streams, SIEM webhooks, notifications, application logs, AI/LLM tool outputs, or MCP tools.
- **Soft-delete & auditability:** Never hard-delete findings. Triage removals set `deleted_at` with a required reason and log to `audit_events`.

---

## 2. Engineering Standards (TDD & SOLID)

Follow **Test-Driven Development (TDD)** and **SOLID** design strictly across every phase:

1. **TDD first:** Write failing unit/integration tests before implementing production logic for domain classifiers, parsers, API routes, pipeline stages, publishers, and UI components.
2. **SOLID module boundaries (`backend/app/`):**
   - `domain/`: Pure entities, enums, scope/password classifiers, and dedupe-key builders. **Zero** framework, DB, or HTTP imports.
   - `repositories/`: Abstract `Protocol` interfaces + SQLAlchemy async implementations.
   - `services/`: Single-responsibility use-case services (`IngestService`, `TriageService`, `ReclassifyService`, `ExportService`, `AuthService`, `RetentionService`, `NotificationService`) receiving dependencies via injection.
   - `collectors/`, `enrichers/`, `publishers/`: `Protocol`-based plugin interfaces (`CollectorPlugin`, `EnricherPlugin`, `EventPublisher`, `EventMapper`) with explicit registries so new sources or SIEM schemas can be added without modifying core orchestration.
3. **Clean schema discipline:**
   - Normalized `accounts` + `findings` + `sources` + `pipeline_runs` + `run_stages` + `artifacts` + `scope_rules` + `notifications` + `audit_events`.
   - `findings.admin_notes` is **strictly reserved for human analyst comments**—never write scraper provenance, HIBP strings, or migration metadata into `admin_notes` (migrated legacy tokens belong in `legacy_metadata` JSONB).
4. **Frontend standards (`frontend/`):**
   - React + TypeScript + Vite + **Mantine UI v7** + **TanStack Table** + **Mantine Charts** (no ad-hoc Tailwind utility soup).
   - Dark-first high-density security-ops workbench with a light-mode toggle driven strictly by semantic CSS variables (`surface`, `border`, `text`, `severity`), monospace for domains/usernames/hashes/logs, and zero decorative gradients.
   - Generate API types/client from FastAPI OpenAPI 3.1 (`openapi-typescript` + `openapi-fetch`); keep filter state in URL search params and server state in TanStack Query; cover components/flows with Vitest + Testing Library + Playwright E2E smoke tests.
5. **Reproducibility:** Package and verify everything with Docker Compose (`postgres:16-alpine`, `redis:7-alpine`, `api`, `scheduler`, `worker-fast`, `worker-heavy`, `ui`) and `uv`. Keep heavy archive scratch storage on a disk-backed volume, never RAM-backed `/tmp`.
6. **Conventional Commits:** Use Conventional Commits (`type(scope): summary`, e.g., `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`) for every git commit.

---

## 3. Pipeline & Operational Model

- **Four observable stages per run:** `fetch` → `process` → `ingest` → `output`, tracked in `run_stages`.
- **Decoupled workers:** `worker-fast` handles APIs, Secretline, and fast Telegram channels; `worker-heavy` handles multi-GB Telegram archives with disk-backed scratch. Telethon access to `tg.session` is serialized via `fcntl.flock` with `cryptg` MTProto acceleration; stagger heavy Telegram channel crons after fast channels so multi-GB downloads do not block fast channels.
- **Worker uptime.** Keep `worker-fast` and `worker-heavy` running during code fixes. Restart or recreate a running worker only when the owner explicitly requests a worker rollout.
- **Registered collectors & pre-download filters:** Worker registry wires `web_bs4`, `manual_upload`, `rest_api` (`SecretlineCollector`), and `telegram_channel` (`TelegramChannelCollector`). `telegram_bot` has no registered collector yet and is hidden from source creation/form editing and disabled for `Run` in the UI. Telegram channel configs support `max_gb` and `exclude_filename_keywords` (`list[str]`), enforced as string arrays across the API schema, UI JSON editor, and collector.
- **Artifact retention:** Large archives scan-and-delete immediately; small raw artifacts (`<= artifact_retention_max_mb`) are retained encrypted/`600` until `artifact_retention_ttl_days` expires.
- **Enrichment:** Auto-run free HIBP Pwned Passwords k-anonymity check on new plaintexts during `ingest`; metered OSINT enrichers stay quota-gated with `429`/`403` circuit breakers.

---

## 4. Phased Delivery Roadmap

1. **Phase 1 — Foundation, Schema, Auth & REST API:** Docker Compose (`postgres`, `redis`, `api`), Alembic schema, TDD domain classifiers, Fernet encryption, multi-user RBAC + API keys, `dwmon migrate-csv` (cleanly normalizing legacy `dark-web-monitoring` CSV rows), REST + CSV/XLSX export endpoints.
2. **Phase 2 — 4-Stage Pipeline, Collectors, Enrichers & SIEM Outputs:** `scheduler`, `worker-fast`, `worker-heavy`, migrated Telegram/Secretline + declarative `web_bs4` + `manual_upload` plugins, HIBP enricher, artifact retention job, toggleable Redis Streams + HTTP Webhooks (`dwmon` / `ECS` / `OCSF` schemas).
3. **Phase 3 — Admin Web UI:** React + TypeScript + Vite + Mantine UI v7 + TanStack Table UI (Overview, Runs & Logs with SSE, compact paginated Notifications, Findings & Account Detail `FindingDrawer` with `j`/`k` drawer and server-side sorting, Dual-mode Source & Schedule Manager with Telegram form fields, `Schema reference`, and Dry-Run, admin Users management, Settings & Audit Log).
4. **Phase 4 — BYOK AI Assistant:** Built-in `AsyncOpenAI` client (OpenAI-compatible `base_url` + encrypted key), SSE chat drawer, strictly redacted query tools + `draft_source_config` preview/dry-run flow.
5. **Phase 5 — MCP Server:** `fastmcp` Streamable HTTP adapter wrapping the redacted service layer for external AI harnesses.

---

## 5. Security Scanning

For when you need to scan the codebase for vulnerabilities, refer to [SAST.md](./SAST.md) for how to conduct a thorough scan. The document explicitly states to use subagents and you should do so. If your instructions include different kinds of subagents, choose one at your own discretion.
