# dwmon

`dwmon` is a self-hosted, containerized passive dark web credential monitoring platform. It collects credential exposures from configured sources, classifies and deduplicates them against monitored domains, enriches plaintext passwords via HIBP k-anonymity, and exposes a redacted web workbench, SIEM outputs, a BYOK AI assistant, and a read-only MCP server.

For full setup instructions, see the [Installation Guide](docs/INSTALLATION.md).

## Safety and redaction model

- **Passive collection only:** `dwmon` never tests credentials, replays sessions, or attempts logins against target endpoints. Validity is tracked through analyst triage (`unverified`, `verified_valid`, `verified_invalid`, `remediated`, `false_positive`).
- **Encrypted at rest, masked by default:** Plaintext passwords are encrypted with Fernet in PostgreSQL (`password_encrypted`). The UI, REST API, assistant, and MCP server return masked passwords (`abc*****`) by default.
- **Audited reveal and soft-delete:** Revealing a plaintext password requires `Analyst` or `Admin` RBAC and writes an immutable `audit_events` entry. Findings are never hard-deleted; triage removals set `deleted_at` with a required reason and audit record.
- **No plaintext leaks downstream:** Redis Streams, SIEM webhooks (`dwmon`, `ECS`, `OCSF`), notifications, run logs, AI assistant tools, and MCP tools never emit plaintext passwords.
- **CLI-only admin lifecycle:** Admin accounts cannot be created, promoted, or password-reset over HTTP. Use `dwmon create-admin` and `dwmon reset-password` on the host.

## Features

- **Four-stage pipeline (`fetch` -> `process` -> `ingest` -> `output`):** Observable per-stage metrics, live SSE run logs, incremental checkpointing, per-source reset-checkpoint control, and clean run cancellation.
- **Collectors:**
  - `telegram_channel`: Async Telethon collector with `cryptg`, parallel chunked downloads, multi-session pool with `fcntl.flock` coordination, zip-bomb guards, multi-source archive password discovery, per-message extraction failure isolation, and encrypted failed-archive retention.
  - `web_bs4`: Declarative CSS-selector HTML scraper with bounded regex and pagination limits.
  - `rest_api`: Read-only HTTPS JSON API collector with SSRF/DNS-rebinding IP pinning.
  - `scripted`: Two-admin-approved Python adapters executed inside a network-less, non-root sandbox (`script-sandbox`) talking through an HTTPS allowlisted fetch broker (`script-broker`) with hot-reloaded read-only cookies.
  - `manual_upload`: Direct ULP and saved HTML uploads from the UI or API.
- **Enrichment and retention:** Automatic free HIBP Pwned Passwords k-anonymity checks with per-source daily quotas and circuit breakers; Fernet-encrypted small raw artifacts (`<= max_mb`) purged daily at `04:00 UTC`.
- **Admin Web UI:** Dark-first Mantine v7 + TanStack Table workbench (Overview, Findings explorer with keyboard navigation and bulk triage, Accounts, Runs & live SSE logs, per-user Notifications, Sources & cron scheduler, Users, Settings, and Audit Log).
- **BYOK AI Assistant:** Admin-configured HTTPS OpenAI-compatible Chat Completions endpoint with encrypted per-user chat history, streaming Markdown/table replies, strictly redacted read-only tools, and human-reviewed source config drafts.
- **Read-only MCP Server (`/mcp`):** Stateless Streamable HTTP (`2025-11-25`) endpoint authenticated with scoped `dwmon_` API keys (`findings:read`, `accounts:read`, `admin`), same-host `Origin` enforcement, per-key rate limiting, and `mcp.tool` auditing.

## Architecture

| Service | Port | Role |
| --- | --- | --- |
| `ui` | `3000` | Nginx serving the React workbench and proxying `/api/` and `/mcp` to `api:8000` |
| `api` | `8000` | FastAPI REST API, SSE streams, BYOK assistant, and `/mcp` server |
| `scheduler` | internal | Cron job enqueueing and daily `04:00 UTC` artifact TTL purge |
| `worker` | internal | Stateless ARQ worker pool (`WORKER_REPLICAS`, default `2`) consuming `dwmon:jobs` |
| `script-broker` | internal | HTTPS fetch broker enforcing host/path policies and read-only session cookies |
| `script-sandbox` | internal | `network_mode: none`, read-only container running untrusted scripts as uid `10002` |
| `postgres` | internal | PostgreSQL 16 (`./data/postgres`) |
| `redis` | internal | Redis 7 (`./data/redis`) for queues, heartbeats, rate limits, and Streams |

## Quick start

```bash
cp .env.example .env
chmod 600 .env
# Populate POSTGRES_PASSWORD, DATABASE_URL, DWMON_ENCRYPTION_KEY, and DWMON_JWT_SECRET in .env
mkdir -p data/postgres data/redis data/artifacts data/scratch data/script-broker-scratch secrets sessions
chmod 700 data/artifacts secrets sessions

docker compose up -d --build
docker compose exec api uv run alembic upgrade head
docker compose exec api uv run dwmon create-admin --username admin --role admin
```

Open `http://localhost:3000`, sign in, and configure your monitored domains under **Settings**. See [docs/INSTALLATION.md](docs/INSTALLATION.md) for key generation commands, Telegram session login, SIEM outputs, BYOK assistant setup, and MCP client configuration.

## Testing and development

See [TESTING.md](TESTING.md) for full backend (`pytest`, Phase 4 assistant, Phase 5 MCP, `ruff`) and frontend (`vitest`, TypeScript checks, Playwright E2E) commands.

## Documentation

- [docs/INSTALLATION.md](docs/INSTALLATION.md) — full installation, configuration, and operations guide
- [TESTING.md](TESTING.md) — unit, integration, contract, and browser test instructions
- [AGENTS.md](AGENTS.md) — engineering standards, safety rules, and pipeline model
- [TODO.md](TODO.md) — completed roadmap across Phases 1–5
- [SAST.md](SAST.md) — security review workflow
