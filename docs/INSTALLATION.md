# Installation Guide

This guide covers deploying `dwmon` with Docker Compose, initializing PostgreSQL, bootstrapping the first admin account, and configuring optional integrations (Telegram, scripted collector cookies, SIEM outputs, BYOK AI assistant, and MCP clients).

## Prerequisites

- Linux host with Docker Engine and Docker Compose v2 (`docker compose version`)
- `openssl` and Python 3 (for generating secrets)
- Disk-backed storage for `./data/` (archive extraction scratch space should never sit on RAM-backed `/tmp`)
- Optional: Telegram API credentials (`TG_API_ID`, `TG_API_HASH` from `https://my.telegram.org`) if you plan to run `telegram_channel` collectors

## 1. Clone and prepare runtime directories

Runtime data, secrets, database files, artifacts, and Telegram sessions live on the host outside Git (all ignored by `.gitignore`):

```bash
git clone <repository-url> dwmon
cd dwmon

mkdir -p data/postgres data/redis data/artifacts data/scratch data/script-broker-scratch secrets sessions
chmod 700 data/artifacts secrets sessions
```

If you plan to run the `script-broker` service with read-only cookies, `./secrets` is mounted into `api` (read-write) and `script-broker` (read-only).

## 2. Configure `.env`

Copy `.env.example` and lock down permissions before editing:

```bash
cp .env.example .env
chmod 600 .env
```

Generate the required cryptographic secrets:

```bash
# 32-byte URL-safe base64 Fernet key (DWMON_ENCRYPTION_KEY)
python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'

# 32-byte random hex JWT signing secret (DWMON_JWT_SECRET)
openssl rand -hex 32

# Strong PostgreSQL password (POSTGRES_PASSWORD)
openssl rand -hex 24
```

Edit `.env` and fill in at minimum:

```ini
POSTGRES_USER=dwmon
POSTGRES_PASSWORD=<generated-postgres-password>
POSTGRES_DB=dwmon
DATABASE_URL=postgresql+asyncpg://dwmon:<generated-postgres-password>@postgres:5432/dwmon

REDIS_URL=redis://redis:6379/0

DWMON_ENCRYPTION_KEY=<generated-fernet-key>
DWMON_JWT_SECRET=<generated-jwt-secret>
```

Optional settings in `.env`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `TG_API_ID`, `TG_API_HASH` | empty | Telegram API credentials for `telegram_channel` collection and Settings session login |
| `WORKER_REPLICAS` | `2` | Number of stateless ARQ `worker` containers |
| `WORKER_MAX_JOBS` | `1` | Max concurrent jobs per worker container |
| `DWMON_UI_PROXY_SUBNET` | `172.30.253.0/29` | Internal bridge subnet between `ui` and `api` (override if it overlaps a host network) |
| `DWMON_UI_PROXY_IP` | `172.30.253.2` | Fixed IP for `ui` inside `ui_proxy` (trusted by `api` `FORWARDED_ALLOW_IPS`) |
| `DWMON_API_PROXY_IP` | `172.30.253.3` | Fixed IP for `api` inside `ui_proxy` |

Never commit `.env`, `*.session`, or anything under `data/`, `secrets/`, or `sessions/`.

## 3. Build and start the stack

```bash
docker compose up -d --build
docker compose ps
```

Verify that `postgres` and `redis` report `healthy` and `api`, `ui`, `scheduler`, `worker`, `script-broker`, and `script-sandbox` are `Up`.

## 4. Run database migrations

Apply all Alembic migrations before first login (and after any upgrade that adds a migration under `backend/alembic/versions/`):

```bash
docker compose exec api uv run alembic upgrade head
```

Confirm the health endpoint responds:

```bash
curl -fsS http://127.0.0.1:8000/api/v1/health
# {"status":"ok"}
```

## 5. Create the initial admin account

Admin creation and admin password resets are restricted to the host CLI:

```bash
docker compose exec -it api uv run dwmon create-admin --username admin --role admin
```

Enter a password of at least 8 characters when prompted. To reset any user's password later (and revoke their active JWT sessions):

```bash
docker compose exec -it api uv run dwmon reset-password --username admin
```

## 6. First-login configuration in the UI

Open `http://<host>:3000` (put a TLS-terminating reverse proxy in front of port `3000` for production use, and restrict port `8000` to localhost or internal networks):

1. **Monitored scope (`Settings`):** Replace the default sample domains under **Company domains** with your authorized domains, add any false-positive regexes under **Exclusion patterns**, and adjust artifact retention (`max MB` and `days`).
2. **SIEM outputs (`Settings`):** Toggle Redis Streams publishing or configure an HTTPS webhook endpoint (`dwmon`, `ECS`, or `OCSF` schema).
3. **Additional users (`Users`):** Admins can create `analyst` and `read_only` users in the UI. Additional `admin` accounts must be created via `dwmon create-admin`.

## 7. Optional integrations

### Telegram sessions (multi-account pool)

1. Set `TG_API_ID` and `TG_API_HASH` in `.env` and recreate `api` and `worker`:
   ```bash
   docker compose up -d api worker
   ```
2. In the UI, go to **Settings -> Telegram Sessions -> Add session**.
3. Enter a session slug (for example `tg` or `tg-sim2`), your E.164 phone number, the OTP code, and optional 2FA password. Sessions are written atomically with mode `0600` to `./sessions/` and shared across workers via `fcntl.flock`.
4. Under **Sources -> New source -> Telegram channel**, leave **Telegram session** on `Auto (any free session)` to pool across all signed-in sessions, or pin a specific session slug.

### Scripted collector cookies

For approved scripted collectors that require a read-only authenticated site cookie, admins can add or remove per-host cookies under **Settings -> Scripted Collector Cookies**. Cookie values are write-only in the UI and hot-reloaded by `script-broker` on each run.

### BYOK AI assistant

1. Go to **Settings -> AI assistant provider**.
2. Enter the full public HTTPS Chat Completions URL (for example `https://api.openai.com/v1/chat/completions`), the model name, and your API key.
3. Click **Test connection** to verify streaming works, then **Save provider**. Keys are stored Fernet-encrypted and never echoed back.
4. Click the chat icon in the top bar to open the Assistant drawer (`Admin` and `Analyst` roles).

### MCP server (`/mcp`)

`dwmon` exposes a read-only stateless Streamable HTTP MCP server (`2025-11-25`) at both `http://<host>:3000/mcp` (via Nginx) and `http://<host>:8000/mcp`:

1. Go to **Settings -> API Keys -> New API key**.
2. Select `findings:read` (grants all 9 read-only MCP tools) and/or `accounts:read` (grants `list_accounts` only). Copy the `dwmon_...` token once.
3. Configure your MCP client with the endpoint URL and bearer header:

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

MCP connections require a `dwmon_` API key (browser JWTs are rejected), enforce same-host `Origin` checks for browser requests, rate-limit to 60 requests/minute per key, and log every tool call to **Audit log** (`mcp.tool`).

## 8. Legacy CSV migration (optional)

To import a legacy 7-column CSV (`domain,username,password,date,source,validity,notes`), mount or copy the file into the `api` container and dry-run first:

```bash
docker compose exec api uv run dwmon migrate-csv /path/to/leaked-credentials.csv --dry-run
docker compose exec api uv run dwmon migrate-csv /path/to/leaked-credentials.csv
```

## 9. Upgrades and zero-disruption worker rollouts

After pulling new code:

```bash
git pull
docker compose exec api uv run alembic upgrade head
```

Rebuild only the services affected by the update. When long-running Telegram jobs are active, update `api` and `ui` without restarting `worker`:

```bash
docker compose up -d --build --no-deps api ui
```

Roll out `worker` and `scheduler` when no long-running jobs are in flight:

```bash
docker compose up -d --build --no-deps worker scheduler
```

## 10. Backups

Back up PostgreSQL and `.env` (specifically `DWMON_ENCRYPTION_KEY`, which is required to decrypt stored passwords, provider keys, chat history, and retained artifacts):

```bash
docker compose exec -T postgres pg_dump -U dwmon -Fc dwmon > dwmon-backup-$(date -u +%Y%m%d).dump
chmod 600 dwmon-backup-*.dump
```

If `DWMON_ENCRYPTION_KEY` is lost, encrypted fields cannot be recovered.

## Troubleshooting

- **Subnet collision on startup:** If Docker reports an IP pool overlap for `172.30.253.0/29`, set `DWMON_UI_PROXY_SUBNET`, `DWMON_UI_PROXY_IP`, and `DWMON_API_PROXY_IP` in `.env` and run `docker compose up -d`.
- **API exits immediately on startup:** Check `docker compose logs api`. Both `DWMON_ENCRYPTION_KEY` (valid Fernet key) and `DWMON_JWT_SECRET` (at least 32 bytes as hex) are validated fail-closed at startup.
- **Re-scanning already-seen items for a source:** Open **Sources -> Edit** on the source and use the **Checkpoint -> Reset seen** button (optionally checking **Also reset last_run**). Active runs return `409 Conflict` until finished or cancelled.
- **Inspecting service logs:**
  ```bash
  docker compose logs -f api worker scheduler
  ```
