# Using dwmon

This guide explains how analysts and admins use `dwmon` after installation. For deployment steps, see [INSTALLATION.md](INSTALLATION.md). For system internals, see [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. Roles and safety rules

`dwmon` has three user roles:

- `admin`: manages users, scope rules, sources, API keys, AI provider settings, Telegram sessions, cookies, and triage.
- `analyst`: triages findings, reveals masked passwords, runs exports, manages notifications, and uses the AI assistant.
- `read_only`: views findings, accounts, runs, notifications, and audit logs. This role cannot reveal passwords or change state.

Follow two safety rules during every investigation:

1. Never test leaked passwords, replay sessions, or attempt logins on any site. Confirm credential validity only through IAM logs, password-reset state, or account owners.
2. Never hard-delete findings. Triage removals set `deleted_at`, require a reason, and write an audit row.

## 2. Configure scope and outputs

Open `http://<host>:3000` and sign in as an `admin`. Go to **Settings**.

1. Enter your authorized domains in **Company domains**. `dwmon` uses this list to classify company accounts and company hosts.
2. Add regex patterns for known false positives in **Exclusion patterns**.
3. Set **Artifact retention MB** (`1` to `2048`) and **Artifact retention days** (`1` to `3650`). Large archives scan and delete right away. Small raw files stay encrypted until the daily `04:00 UTC` purge.
4. Toggle **Redis Streams SIEM event publishing** to emit redacted finding and run events to Redis.
5. Toggle **Enable SIEM webhook**, enter a public HTTPS **Webhook URL**, and choose an **Event schema** (`dwmon`, `ECS`, or `OCSF`).
6. Click **Save settings**.

If you change **Company domains** after ingesting data, click **Reclassify findings**. That job recalculates identity classes and severities for existing rows.

## 3. Add, test, and run sources

Open **Sources** to manage collectors. `dwmon` supports five source kinds:

- `telegram_channel`: downloads and scans messages and archives from a Telegram channel using your session pool in **Settings -> Telegram Sessions**. It fetches message headers in chunked batches using `lookback_days` (default `14`) and stops cleanly at `max_run_minutes`. It supports RAR5 archives with `7zip-rar` and writes sanitized `7z` or `rg` stderr tails to run logs when extraction fails.
- `web_bs4`: scrapes HTML pages using CSS selectors, bounded regex filters, and page limits.
- `rest_api`: queries a read-only HTTPS JSON endpoint with IP pinning.
- `scripted`: runs a Python collector approved by two admins inside `script-sandbox` (`network_mode: none`). In **Collector scripts**, paste Python code or upload a `.py` file, then copy the version UUID into the source config. Approved scripts can also call policy-gated, body-less `POST` routes (`op: "post"`) listed in `FetchPolicy.actions`.
- `manual_upload`: ingests uploaded ULP text files or saved HTML pages from the UI or API.

Follow this workflow for each new source:

1. Click **New source** and fill in the form or JSON config.
2. Click **Dry run**. A dry run scans the source, prints a redacted sample of up to 20 rows, and writes nothing to findings, notifications, or SIEM outputs.
3. Open **Runs** and inspect the four stages (`fetch`, `process`, `ingest`, `output`) and live SSE logs.
4. Return to **Sources**, set a cron schedule if needed, enable the source, and click **Run**.

You can cancel an active run from **Runs** or reset a source checkpoint from **Sources** when you need to rescan older messages.

If Telegram rate-limits a session during a large download, the run log reports `Telegram rate limit (wait <N>s)`. Wait until that cooldown ends before running the source again.

## 4. Understand severities and triage findings

`dwmon` assigns an initial severity during `ingest`:

| Severity | Automatic rule |
| --- | --- |
| `p1_confirmed` | Never assigned automatically. An analyst promotes a finding after IAM logs, reset state, or owner confirmation proves the password still works. |
| `p1_candidate` | Plaintext password (`>= 6` characters) for a `company_email` or `company_local` identity on a company host or a sensitive host (`identity`, `ssoauth`, `payroll`, `partner`, `portal`, `sso`, `adfs`, `admin`, `login.microsoftonline.com`, `github.com`, `id.atlassian.com`). |
| `p2` | Plaintext password for a company identity on a non-sensitive external site, or for a `tenant_variant` email such as `*.onmicrosoft.com`. |
| `p3` | Partial password (masked `*`, hash, or ciphertext) for any identity, or plaintext password for a `third_party` or `external_site` identity. |
| `info` | No usable password (blank, `?`, or shorter than 6 characters). |

To triage findings:

1. Open **Findings** and filter by severity, verification status, identity class, domain, username, or source.
2. Click a row to open the detail drawer. Press `j` and `k` to move through rows.
3. Click **Reveal password** (`analyst` or `admin` only) if you need the plaintext for an IAM review. Every reveal writes a `password.reveal` audit row.
4. Update **Verification status** (`unverified`, `verified_valid`, `verified_invalid`, `remediated`, `false_positive`) and **Severity** (for example, promote to `p1_confirmed`).
5. Add analyst context in **Admin notes**. `dwmon` keeps this field for humans and never writes scraper metadata into it.
6. Use **Soft delete** with a required reason to hide a false positive from active views.
7. Select multiple rows to apply bulk triage actions.

Open **Accounts** to inspect all findings grouped under one username or email, along with its first-seen date, last-seen date, and highest severity.

## 5. Monitor notifications

The notification bell in the top bar tracks two event types:

- **New company accounts (`info`)**: fires once when a scheduled or manual run sees a `company_email`, `company_local`, or `tenant_variant` account for the first time. Repeat findings for existing accounts do not fire duplicate alerts.
- **Pipeline errors (`error`)**: fires when a run fails during `fetch`, `ingest`, or `output`, or when repeated fetch failures pause scheduled retries.

Dry runs and manual uploads do not emit notifications. `dwmon` tracks read state per user, so clicking **Mark as read** or **Mark all as read** clears only your own unread count.

## 6. Export data

Open **Findings** to export filtered rows as CSV or XLSX.

- Redacted XLSX exports (`GET /exports/xlsx-redacted`) keep passwords masked (`abc*****`). They allow `read_only`, `analyst`, and `admin` roles, and API keys with `findings:read`, `exports:read`, or `admin` scopes.
- Plaintext CSV and XLSX exports require an `analyst` or `admin` session. API keys need `admin`, or both `exports:read` and `findings:reveal` scopes.
- Every export writes an audit row and returns `Cache-Control: no-store`.

## 7. Watch collected findings in a terminal

When you enable **Redis Streams SIEM event publishing**, `dwmon` publishes redacted finding events to `dwmon:events:findings` and run summaries to `dwmon:events:runs`. Redis stays internal to Docker with no host port exposed.

Use `scripts/watch-findings.sh` to watch collected findings live in any terminal window. The script runs inside the `api` container through `docker compose exec`, reads recent entries from `dwmon:events:findings`, and streams new redacted events as workers ingest them.

```bash
# Show the last 10 findings, then follow new events live
./scripts/watch-findings.sh

# Include run completion summaries from dwmon:events:runs
./scripts/watch-findings.sh --runs

# Skip history and show only new findings
./scripts/watch-findings.sh --tail 0

# Output raw JSON lines for jq or another tool
./scripts/watch-findings.sh --json
```

Press `Ctrl+C` to stop the stream.

### Test SIEM webhooks locally

For local webhook testing only, set `DWMON_DEBUG=1` (exact value `1`, off by default) to allow HTTP and private-network webhook URLs. Do not enable this flag in production.

Run `scripts/webhook-receiver.py` on the host. It listens on the `dwmon_default` Docker bridge gateway and prints received webhook events:

```bash
python3 scripts/webhook-receiver.py
```

### Event payload reference

Each event contains redacted fields only. It never includes plaintext or encrypted passwords.

**Transport format**

- **Redis Streams:** `dwmon` writes to `dwmon:events:findings` and `dwmon:events:runs` with `maxlen=50000`. Each entry has two string fields: `event_type` and `payload` (the JSON string below). For `ECS` events, `event_type` falls back to `"event"`. For `OCSF` findings, `event_type` uses `type_name`.
- **HTTP Webhook:** `dwmon` sends a `POST` request with `Content-Type: application/json` and the JSON object directly as the body. It uses a 15-second timeout and expects a `2xx` response.

**`dwmon` schema (v1.0)**

Finding event (`dwmon.finding.created`):

```json
{
  "event_id": "11111111-1111-4111-8111-111111111111",
  "event_type": "dwmon.finding.created",
  "schema_version": "1.0",
  "timestamp": "2026-01-15T12:00:00+00:00",
  "run_id": "22222222-2222-4222-8222-222222222222",
  "finding": {
    "id": "33333333-3333-4333-8333-333333333333",
    "account_id": "44444444-4444-4444-8444-444444444444",
    "domain": "monitored.example",
    "login_host": "login.monitored.example",
    "source_url": "https://login.monitored.example/",
    "username": "alice@monitored.example",
    "email_domain": "monitored.example",
    "identity_class": "company_email",
    "password_status": "leaked",
    "password_masked": "Sup*********",
    "hibp_pwned_count": 42,
    "occurred_date": "2026-01-10",
    "retrieved_at": "2026-01-15T11:59:58+00:00",
    "source_label": "Telegram: channel drop",
    "raw_source_file": "channel_2026-01-10_101",
    "verification_status": "unverified",
    "severity": "p1_candidate",
    "admin_notes": null
  }
}
```

Run event (`dwmon.run.completed`):

```json
{
  "event_id": "55555555-5555-4555-8555-555555555555",
  "event_type": "dwmon.run.completed",
  "schema_version": "1.0",
  "timestamp": "2026-01-15T12:00:01+00:00",
  "run_id": "22222222-2222-4222-8222-222222222222",
  "source_name": "example-channel",
  "status": "succeeded",
  "metrics": {
    "fetched": 10,
    "rejected": 2,
    "new_rows": 1,
    "dupes": 7,
    "p1_candidates": 1
  },
  "error_summary": null
}
```

**`ECS` schema (8.11)**

Finding event:

```json
{
  "@timestamp": "2026-01-15T11:59:58+00:00",
  "ecs": {"version": "8.11"},
  "event": {
    "kind": "alert",
    "category": ["threat", "authentication"],
    "type": ["info"],
    "action": "dwmon.finding.created"
  },
  "user": {
    "name": "alice@monitored.example",
    "email": "alice@monitored.example",
    "domain": "monitored.example"
  },
  "url": {
    "domain": "monitored.example",
    "full": "https://login.monitored.example/"
  },
  "dwmon": {
    "finding_id": "33333333-3333-4333-8333-333333333333",
    "identity_class": "company_email",
    "password_status": "leaked",
    "password_masked": "Sup*********",
    "hibp_pwned_count": 42,
    "severity": "p1_candidate",
    "verification_status": "unverified",
    "source_label": "Telegram: channel drop"
  }
}
```

Run event:

```json
{
  "@timestamp": "2026-01-15T12:00:01+00:00",
  "ecs": {"version": "8.11"},
  "event": {
    "kind": "event",
    "action": "dwmon.run.completed",
    "outcome": "succeeded"
  },
  "dwmon": {
    "run_id": "22222222-2222-4222-8222-222222222222",
    "source_name": "example-channel",
    "metrics": {
      "fetched": 10,
      "rejected": 2,
      "new_rows": 1,
      "dupes": 7,
      "p1_candidates": 1
    }
  }
}
```

**`OCSF` schema (Detection Finding `class_uid: 2004`)**

Finding event (`severity_id`: `p1_confirmed=5`, `p1_candidate=4`, `p2=3`, `p3=2`, `info=1`):

```json
{
  "class_uid": 2004,
  "category_uid": 2,
  "activity_id": 1,
  "type_name": "dwmon.finding.created",
  "time": 1768478398000,
  "severity_id": 4,
  "finding_info": {
    "uid": "33333333-3333-4333-8333-333333333333",
    "title": "Exposed credential for alice@monitored.example on monitored.example"
  },
  "actor": {
    "user": {
      "name": "alice@monitored.example",
      "email_addr": "alice@monitored.example"
    }
  },
  "unmapped": {
    "identity_class": "company_email",
    "password_status": "leaked",
    "password_masked": "Sup*********",
    "hibp_pwned_count": 42,
    "source_label": "Telegram: channel drop",
    "verification_status": "unverified"
  }
}
```

Run event: uses the `dwmon` v1.0 run event format shown above.

## 8. Use the AI assistant and MCP

### Built-in assistant

If an admin configured an HTTPS OpenAI-compatible provider in **Settings**, `admin` and `analyst` users can open the chat drawer from the top bar.

- Ask questions about findings, accounts, sources, runs, notifications, quotas, and scope settings.
- Tool outputs are strictly redacted and never include plaintext passwords or raw source secrets.
- Before sending a message to the provider, `dwmon` blocks prompts that contain credentials, API keys, or known stored password hashes.
- Admins can ask the assistant to draft a source configuration. Review the preview before saving or dry-running it, because the assistant cannot save, run, or change sources on its own.

### External MCP clients

External AI clients connect to the read-only Streamable HTTP MCP endpoint at `http://<host>:3000/mcp` (or `:8000/mcp`).

1. Open **Settings -> API Keys -> New API key**.
2. Grant `findings:read` for all nine read-only MCP tools, or `accounts:read` for `list_accounts` only.
3. Copy the `dwmon_...` token once and configure your MCP client with `Authorization: Bearer dwmon_<token>`.

`/mcp` rejects browser JWTs, limits each key to 60 requests per minute, and logs every call as `mcp.tool`.

## 9. Review the audit log

Open **Audit log** to inspect immutable security and triage records. Logged actions include `password.reveal`, finding status and note edits, soft-deletes, exports, scope and user changes, API key creation and deletion, `assistant.tool`, `assistant.usage`, and `mcp.tool`.
