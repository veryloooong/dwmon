# dwmon

`dwmon` is a self-hosted credential monitoring tool built on Docker Compose. It pulls exposed credentials from configured sources, matches and deduplicates them against your monitored domains, and checks plaintext passwords against HIBP using k-anonymity. Results go to a redacted web UI, optional SIEM sinks, a BYOK chat assistant, and a read-only MCP endpoint.

## Safety and redaction

`dwmon` collects passively. It never tests credentials, replays sessions, or attempts logins against target sites. Analysts track validity through triage statuses (`unverified`, `verified_valid`, `verified_invalid`, `remediated`, `false_positive`).

PostgreSQL stores plaintext passwords encrypted with Fernet (`password_encrypted`). The UI, REST API, assistant, and MCP server return masked values (`abc*****`) by default. Revealing a password requires an `Analyst` or `Admin` account and writes an `audit_events` record. Triage never hard-deletes rows; it sets `deleted_at` with a required reason and logs the removal.

Downstream outputs never carry plaintext passwords. That covers Redis Streams, SIEM webhooks (`dwmon`, `ECS`, `OCSF`), notifications, run logs, assistant tools, and MCP tools.

Admin accounts cannot be created, promoted, or reset over HTTP. Manage them from the host with `dwmon create-admin` and `dwmon reset-password`.

## What is included

### Pipeline

Each run moves through four stages (`fetch` -> `process` -> `ingest` -> `output`) with per-stage metrics, live SSE logs, incremental checkpoints, per-source checkpoint resets, and in-flight cancellation.

### Collectors

- `telegram_channel`: Async Telethon collector using `cryptg` for parallel chunked downloads across a multi-session pool coordinated with `fcntl.flock`. It checks archives for zip bombs, discovers archive passwords from surrounding messages and config, isolates extraction errors per message, and retains failed archives encrypted under your retention limits.
- `web_bs4`: Declarative HTML scraper configured with CSS selectors, bounded regex matching, and pagination caps.
- `rest_api`: Read-only HTTPS JSON collector with connection-level IP pinning to prevent SSRF and DNS rebinding.
- `scripted`: Python adapters approved by two admins and executed in a network-less container (`script-sandbox`, uid `10002`) behind an HTTPS fetch broker (`script-broker`) with hot-reloaded read-only cookies.
- `manual_upload`: Direct ULP text and saved HTML uploads from the UI or API.

### Enrichment, UI, assistant, and MCP

New plaintexts run through free HIBP Pwned Passwords k-anonymity lookups with per-source daily quotas and circuit breakers. Small raw artifacts (`<= max_mb`) are stored encrypted with Fernet and purged daily at `04:00 UTC`.

The web UI uses Mantine v7 and TanStack Table in a dark-first layout (with a light-mode toggle). It covers Overview stats, Findings with keyboard navigation and bulk triage, Accounts, Runs and live SSE logs, per-user Notifications, Sources with cron schedules, Users, Settings, and the Audit Log.

Admins can connect an HTTPS OpenAI-compatible Chat Completions endpoint in Settings for the built-in assistant. Chat history is encrypted per user, replies render Markdown and tables as they stream, read tools return only redacted fields, and drafted source configs require human review before saving or dry-running.

External AI clients can connect over stateless Streamable HTTP (`2025-11-25`) at `/mcp` using scoped `dwmon_` API keys (`findings:read`, `accounts:read`, `admin`). The endpoint enforces same-host `Origin` checks, rate-limits per key, and audits every tool call as `mcp.tool`.

## Services

| Service | Port | Role |
| --- | --- | --- |
| `ui` | `3000` | Nginx serving the React UI and proxying `/api/` and `/mcp` to `api:8000` |
| `api` | `8000` | FastAPI REST API, SSE streams, BYOK assistant, and `/mcp` server |
| `scheduler` | internal | Cron job enqueueing and daily `04:00 UTC` artifact TTL purge |
| `worker` | internal | Stateless ARQ worker pool (`WORKER_REPLICAS`, default `2`) consuming `dwmon:jobs` |
| `script-broker` | internal | HTTPS fetch broker enforcing host/path policies and read-only session cookies |
| `script-sandbox` | internal | `network_mode: none`, read-only container running untrusted scripts as uid `10002` |
| `postgres` | internal | PostgreSQL 16 (`./data/postgres`) |
| `redis` | internal | Redis 7 (`./data/redis`) for queues, heartbeats, rate limits, and Streams |

## Quick start

Run the install script to check Docker and Python, generate `.env` with fresh secrets, create runtime directories, build and start the stack, and apply migrations:

```bash
./install.sh --init-env
docker compose exec -it api uv run dwmon create-admin --username admin --role admin
```

If you prefer manual setup:

```bash
cp .env.example .env
chmod 600 .env
# Populate POSTGRES_PASSWORD, DATABASE_URL, DWMON_ENCRYPTION_KEY, and DWMON_JWT_SECRET in .env
mkdir -p data/postgres data/redis data/artifacts data/scratch data/script-broker-scratch secrets sessions
chmod 700 data/artifacts data/script-broker-scratch secrets sessions
sudo chown 10001:10001 data/script-broker-scratch

docker compose up -d --build
docker compose exec api uv run alembic upgrade head
docker compose exec api uv run dwmon create-admin --username admin --role admin
```

Open `http://localhost:3000`, sign in, and set your monitored domains in **Settings**.

## Further reading

- [docs/USAGE.md](docs/USAGE.md): day-to-day analyst and admin guide covering scope, sources, severities, triage, notifications, exports, live terminal streaming (`scripts/watch-findings.sh`), assistant, and MCP.
- [docs/INSTALLATION.md](docs/INSTALLATION.md): full setup, secret generation, Telegram sessions, SIEM webhooks, BYOK assistant, MCP client config, upgrades, and backups.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): system topology, backend layers, database schema, worker pipeline, script sandbox, and security boundaries.
- [TESTING.md](TESTING.md): backend (`pytest`, Phase 4, Phase 5, `ruff`) and frontend (`vitest`, TypeScript, Playwright) test commands.
- [AGENTS.md](AGENTS.md): engineering rules, module boundaries, and pipeline details.
- [TODO.md](TODO.md): delivery checklist across Phases 1–5.
- [SAST.md](SAST.md): security review workflow.
