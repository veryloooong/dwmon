# Running the dwmon tests

Tests use fake records, local test accounts, and in-process substitutes for external services. Run browser tests against a disposable local UI. Playwright intercepts API calls and blocks requests to other origins.

## Existing backend

```sh
cd backend
uv run --locked pytest -q
```

The Phase 1 and 2 suite passes in the default run. It checks API key scopes for password reveal and Fernet encryption at rest for retained artifacts.

## Postgres and Redis lock tests

Two integration suites skip unless live database URLs are provided:

- `DWMON_TEST_POSTGRES_URL`: exercises PostgreSQL transaction advisory locks for concurrent last-admin protection ([`backend/tests/integration/test_admin_user_lock.py`](backend/tests/integration/test_admin_user_lock.py)).
- `DWMON_TEST_REDIS_URL`: exercises shared Redis login throttling across multiple API instances ([`backend/tests/integration/test_login_throttling.py`](backend/tests/integration/test_login_throttling.py)).

```sh
cd backend
DWMON_TEST_POSTGRES_URL="postgresql+asyncpg://dwmon:testpass@127.0.0.1:5432/dwmon_test" \
DWMON_TEST_REDIS_URL="redis://127.0.0.1:6379/15" \
uv run --locked pytest -m "" -q
```

## Phase 3 admin UI

```sh
cd frontend
npm ci
npm run test:types
npm test
npx playwright install chromium
```

`npm test` runs the Finding Drawer and UTC cron preview tests.

Start the UI with `npm run dev` in a separate terminal. Playwright uses that frontend and supplies test responses to its API calls.

```sh
npm run test:e2e -- workbench.spec.ts session.spec.ts triage.spec.ts phase3-pending
```

For a different local port, set `DWMON_UI_TEST_URL`. To use a Chromium executable you already have, set `DWMON_TEST_CHROMIUM`.

Run the Phase 4 chat drawer contract separately with `npm run test:e2e -- assistant.spec.ts`.

## Phase 3 feature contracts

The full Phase 3 run already includes these checks. To focus on the later Phase 3 features, run the browser and type contract suite or select the matching backend tests.

```sh
# From frontend/ with the local UI running
DWMON_PHASE3_PENDING=1 npm run test:e2e

# From backend/
uv run --locked pytest -m phase3_pending -q
```

The browser tests use the existing REST routes for pagination, finding filters, restore, source and key creation, settings, and run controls. The later Phase 3 checks also cover the following behavior.

- Bulk triage calls the update or delete endpoint for each selected finding.
- `GET /api/v1/overview/stats` returns active finding totals, UTC daily and per-source counts, and rolling counts for the past 24 hours and 7 days. It also returns active quota circuits and running jobs.
- The cron preview shows the next five occurrences in UTC. The dry-run preview gets stage rows from the run stages endpoint and redacted samples from `metrics.sample` in the dry-run response.
- The typed-client check compiles valid calls against the `apiClient` export. TypeScript must reject invalid routes, query types, payloads, and attempts to read plaintext fields on redacted responses.

## Phase 4 and 5 backend contracts

```sh
cd backend
uv run --locked pytest -m phase4 -q
uv run --locked pytest -m phase5 -q
```

The default backend test run skips both suites. Phase 4 uses a simulated provider and a synthetic collector. Phase 5 runs in-process against `/mcp` with scoped `dwmon_` API keys.

| Surface | Contract |
| --- | --- |
| Assistant settings | Admin-only `GET` and `PUT /api/v1/assistant/settings`. Writes accept `endpoint_url`, `model`, and `api_key`. Enter the full public HTTPS URL that accepts Chat Completions requests. Responses report `key_configured` and omit the key. Saving settings starts a new provider context. |
| Provider test | Admin-only `POST /api/v1/assistant/settings/test` uses the same fields to send a fixed sample prompt. The test checks streaming and leaves settings and history intact. |
| Chat | Admin and analyst sessions only. `POST /api/v1/assistant/chat` accepts a `message` and returns JSON payloads in SSE events named `delta`, `source_draft`, `error`, and `done`. Tests intercept the provider's OpenAI-compatible Chat Completions stream at the HTTP transport. |
| History | `GET /api/v1/assistant/history` returns the signed-in user's last 50 exchanges. `DELETE` clears them. The provider receives a system prompt, up to five prior messages from the current provider configuration and the new message. |
| Limits | Each user can send 10 chat requests and 10 draft previews per minute. Chat accepts up to 4,000 characters and allows five provider rounds within 90 seconds. |
| Source drafts | `draft_source_config` returns a preview with `name`, `kind`, and `config`. An admin explicitly runs the preview with `POST /api/v1/assistant/drafts/dry-run`, without creating a source or findings. |
| MCP | API-key-authenticated stateless Streamable HTTP at `/mcp` (`2025-11-25` transport revision). Exposes 9 strictly read-only redacted tools (`list_findings`, `list_accounts`, `get_system_summary`, `list_sources`, `get_findings_breakdown`, `get_source_runs`, `get_run_stages`, `get_quota_status`, `list_notifications`), enforces `Origin` and per-key rate limits, and audits calls as `mcp.tool`. |

Update the contract tests when you intentionally change an interface.
