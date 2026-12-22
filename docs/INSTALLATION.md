# Installation Guide

Follow these steps to bring up a working `dwmon` instance on Docker Compose with PostgreSQL, Redis, workers, and optional Telegram, SIEM, AI assistant, and MCP integrations.

## Prerequisites

- Linux host with Docker Engine and Docker Compose v2 (`docker compose version`)
- `openssl` and Python 3 for generating secrets
- Disk-backed storage for `./data/` (archive extraction scratch space should never sit on RAM-backed `/tmp`)
- Telegram API credentials (`TG_API_ID`, `TG_API_HASH` from `https://my.telegram.org`) if you want `telegram_channel` collectors

## Quick install

To automate steps 1 through 4 (checking Docker and Python, generating or validating `.env`, creating runtime directories, starting Docker Compose, and running migrations):

```bash
./install.sh --init-env
```

Pass `--dry-run` to check prerequisites and `.env` without starting containers, or `--no-build` to reuse existing images. Then continue at [step 5](#5-create-the-initial-admin-account) to create the initial admin user.

## 1. Clone and create runtime directories

Database files, artifacts, cookies, and Telegram sessions stay on the host outside Git (all ignored by `.gitignore`):

```bash
git clone <repository-url> dwmon
cd dwmon

mkdir -p data/postgres data/redis data/artifacts data/scratch data/script-broker-scratch secrets sessions
chmod 700 data/artifacts data/script-broker-scratch secrets sessions
sudo chown 10001:10001 data/script-broker-scratch
```

`docker-compose.yml` mounts `./secrets` read-write into `api` and read-only into `script-broker` for scripted collector cookies, and mounts `./data/script-broker-scratch` into `script-broker` (which runs as UID/GID `10001`).

## 2. Configure `.env`

Copy `.env.example` and restrict permissions before editing:

```bash
cp .env.example .env
chmod 600 .env
```

Generate the required secrets:

```bash
# 32-byte URL-safe base64 Fernet key (DWMON_ENCRYPTION_KEY)
python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'

# 32-byte random hex JWT signing secret (DWMON_JWT_SECRET)
openssl rand -hex 32

# Strong PostgreSQL password (POSTGRES_PASSWORD)
openssl rand -hex 24
```

Set at least these values in `.env`:

```ini
POSTGRES_USER=dwmon
POSTGRES_PASSWORD=<generated-postgres-password>
POSTGRES_DB=dwmon
DATABASE_URL=postgresql+asyncpg://dwmon:<generated-postgres-password>@postgres:5432/dwmon

REDIS_URL=redis://redis:6379/0

DWMON_ENCRYPTION_KEY=<generated-fernet-key>
DWMON_JWT_SECRET=<generated-jwt-secret>
```

Optional `.env` settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `TG_API_ID`, `TG_API_HASH` | empty | Telegram API credentials for `telegram_channel` collection and Settings session login |
| `WORKER_REPLICAS` | `2` | Number of stateless ARQ `worker` containers |
| `WORKER_MAX_JOBS` | `1` | Max concurrent jobs per worker container |
| `DWMON_UI_PROXY_SUBNET` | `172.30.253.0/29` | Internal bridge subnet between `ui` and `api` (override if it overlaps a host network) |
| `DWMON_UI_PROXY_IP` | `172.30.253.2` | Fixed IP for `ui` inside `ui_proxy` (trusted by `api` `FORWARDED_ALLOW_IPS`) |
| `DWMON_API_PROXY_IP` | `172.30.253.3` | Fixed IP for `api` inside `ui_proxy` |
| `DWMON_DEBUG` | unset (off) | Set to `1` only for local testing to turn off outbound HTTPS and SSRF checks. Never set this value in production. |

Never commit `.env`, `*.session`, or anything under `data/`, `secrets/`, or `sessions/`.

## 3. Build and start the stack

```bash
docker compose up -d --build
docker compose ps
```

Check that `postgres` and `redis` are `healthy` and `api`, `ui`, `scheduler`, `worker`, `script-broker`, and `script-sandbox` are `Up`.

## 4. Run database migrations

Run Alembic migrations before signing in (and after any pull that adds files under `backend/alembic/versions/`):

```bash
docker compose exec api uv run alembic upgrade head
```

Check the health endpoint:

```bash
curl -fsS http://127.0.0.1:8000/api/v1/health
# {"status":"ok"}
```

## 5. Create the initial admin account

Create admin accounts and reset admin passwords from the host CLI:

```bash
docker compose exec -it api uv run dwmon create-admin --username admin --role admin
```

Enter a password of at least 8 characters when prompted. To reset a user's password later and revoke their active JWT sessions:

```bash
docker compose exec -it api uv run dwmon reset-password --username admin
```

## 6. First-login setup in the UI

Open `http://<host>:3000`. In production, put a TLS-terminating reverse proxy in front of port `3000` and keep port `8000` restricted to localhost or internal networks.

1. In **Settings**, replace the sample entries under **Company domains** with your authorized domains, add any false-positive regexes under **Exclusion patterns**, and set artifact retention (`max MB` and `days`).
2. Still in **Settings**, toggle **Redis Streams SIEM event publishing** or enable an HTTPS SIEM webhook (`dwmon`, `ECS`, or `OCSF` schema). To watch collected redacted findings live in a terminal window without exposing Redis on the host, run `./scripts/watch-findings.sh` (it connects to the internal Redis stream through `docker compose exec api`). To test SIEM webhooks on a local machine, set `DWMON_DEBUG=1` in `.env`, recreate `api` and `worker`, and run `python3 scripts/webhook-receiver.py`. This standard-library Python HTTP listener binds to the `dwmon_default` Docker bridge gateway by default and prints each received event. Never enable `DWMON_DEBUG=1` in production.
3. In **Users**, add `analyst` or `read_only` accounts for your team.

For day-to-day triage, source management, notifications, and assistant usage, see [USAGE.md](USAGE.md).

## 7. Optional integrations

### Telegram sessions (multi-account pool)

1. Add `TG_API_ID` and `TG_API_HASH` to `.env`, then recreate `api` and `worker`:
   ```bash
   docker compose up -d api worker
   ```
2. Open **Settings -> Telegram Sessions -> Add session**.
3. Enter a session slug (such as `tg` or `tg-sim2`), your E.164 phone number, the OTP code, and your 2FA password if enabled. `dwmon` writes each session atomically with mode `0600` under `./sessions/` and serializes worker access with `fcntl.flock`.
4. When creating a `Telegram channel` source under **Sources**, leave **Telegram session** on `Auto (any free session)` to pull from the pool, or pin a specific session slug.

### Scripted collector cookies

For approved scripted collectors that need a read-only site cookie, add or remove per-host cookies under **Settings -> Scripted Collector Cookies**. Values are write-only in the UI, and `script-broker` reloads them on each run. `FetchPolicy.actions` also lets a scripted collector send optional body-less `POST` requests to approved routes on `session_hosts`. A second admin must approve the script version before it runs.

### BYOK AI assistant

1. Open **Settings -> AI assistant provider**.
2. Enter the full public HTTPS Chat Completions URL (for example `https://api.openai.com/v1/chat/completions`), the model name, and your API key.
3. Click **Test connection** to verify streaming works, then **Save provider**. `dwmon` encrypts the key with Fernet and never returns it in API responses.
4. Use the chat icon in the top bar to open the Assistant drawer (`Admin` and `Analyst` roles).

`ASSISTANT_DAILY_TOKEN_BUDGET` (default `100000`) caps one user's assistant tokens over a rolling 24 hours, counted from `assistant.usage` audit rows. `/api/v1/assistant/chat` answers 429 when the cap is reached, with the same message as the 10-per-minute chat limit. The value is read at API start, so apply a change with `docker compose up -d --no-deps api`.

### MCP server (`/mcp`)

`dwmon` serves a read-only stateless Streamable HTTP MCP endpoint (`2025-11-25`) at `http://<host>:3000/mcp` (through Nginx) and `http://<host>:8000/mcp`:

1. Open **Settings -> API Keys -> New API key**.
2. Grant `findings:read` (all 9 read-only MCP tools) and/or `accounts:read` (`list_accounts` only), then copy the `dwmon_...` token once.
3. Point your MCP client at `/mcp` with that bearer token:

```json
{
  "mcpServers": {
    "dwmon": {
      "type": "http",
      "url": "http://localhost:3000/mcp",
      "headers": {
        "Authorization": "Bearer dwmon_<your-api-key>"
      }
    }
  }
}
```

Connections require a `dwmon_` API key; browser JWTs are rejected. Browser requests must match the request `Host` header, keys are limited to 60 requests per minute, and every tool call writes an `mcp.tool` entry to **Audit log**.

## 8. Legacy CSV migration (optional)

To import a legacy 7-column CSV (`domain,username,password,date,source,validity,notes`), mount or copy the file into `api` and dry-run it first:

```bash
docker compose exec api uv run dwmon migrate-csv /path/to/leaked-credentials.csv --dry-run
docker compose exec api uv run dwmon migrate-csv /path/to/leaked-credentials.csv
```

## 9. Upgrades and worker rollouts

After pulling new commits:

```bash
git pull
docker compose exec api uv run alembic upgrade head
```

Rebuild only the services that changed. If long-running Telegram jobs are active, update `api` and `ui` without touching `worker`:

```bash
docker compose up -d --build --no-deps api ui
```

Roll out `worker` and `scheduler` once active jobs finish:

```bash
docker compose up -d --build --no-deps worker scheduler
```

## 10. Backups

Back up PostgreSQL alongside `.env`. `DWMON_ENCRYPTION_KEY` decrypts stored passwords, provider keys, chat history, and retained artifacts; if you lose it, you cannot recover encrypted fields.

```bash
docker compose exec -T postgres pg_dump -U dwmon -Fc dwmon > dwmon-backup-$(date -u +%Y%m%d).dump
chmod 600 dwmon-backup-*.dump
```

## Troubleshooting

### Subnet collision on startup

If Docker reports an IP pool overlap for `172.30.253.0/29`, set `DWMON_UI_PROXY_SUBNET`, `DWMON_UI_PROXY_IP`, and `DWMON_API_PROXY_IP` in `.env`, then run `docker compose up -d`.

### API exits immediately on startup

Run `docker compose logs api`. The API exits on startup if `DWMON_ENCRYPTION_KEY` is not a valid Fernet key or `DWMON_JWT_SECRET` is missing or shorter than 32 bytes as hex.

### Re-scanning already-seen items for a source

Open **Sources -> Edit** on the source and click **Checkpoint -> Reset seen** (check **Also reset last_run** to clear the catch-up window too). Active runs return `409 Conflict` until they finish or are cancelled.

### Service logs

```bash
docker compose logs -f api worker scheduler
```
