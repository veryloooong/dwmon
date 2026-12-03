# Running the dwmon tests

The tests use synthetic records, synthetic local users, and in-process substitutes for external services. The browser tests intercept API requests and block requests to other origins. Point them at a disposable local UI.

## Existing backend

```sh
cd backend
uv run --locked pytest -q
```

The default run covers the Phase 1–2 suite (all passing, including API key scope enforcement on password reveal and Fernet encryption at rest for retained artifacts).

## Phase 3 admin UI

```sh
cd frontend
npm ci
npm run test:types
npm test
npx playwright install chromium
```

`npm test` runs the Finding Drawer tests in Vitest with Testing Library.

Start the UI with `npm run dev` in a separate terminal. Playwright exercises the running frontend and intercepts API requests with synthetic responses.

```sh
npm run test:e2e -- workbench.spec.ts session.spec.ts triage.spec.ts
```

Set `DWMON_UI_TEST_URL` to target a different local port. Set `DWMON_TEST_CHROMIUM` to use an existing Chromium executable.

Run the Phase 4 chat drawer contract separately with `npm run test:e2e -- assistant.spec.ts`.

## Pending Phase 3 contracts

These tests cover the unchecked Phase 3 items in [TODO.md](TODO.md). They are opt-in and report failures until the features are implemented.

```sh
# From frontend/ with the local UI running
DWMON_PHASE3_PENDING=1 npm run test:e2e

# From backend/
uv run --locked pytest -m phase3_pending -q
```

The browser tests reuse the existing REST endpoints for pagination, finding filters, restore, source creation, key creation, settings, and run controls. The tests propose these contracts where TODO.md leaves the interface open:

- Bulk triage applies the existing finding update or delete endpoint to each selected finding.
- `GET /api/v1/overview/stats` provides active finding totals, UTC daily and per-source counts, rolling 24-hour and 7-day counts, active quota circuits, and running jobs.
- The cron preview shows the next five UTC occurrences. The dry-run preview reads stage rows from the existing run stages endpoint and redacted sample rows from `metrics.sample` in the dry-run response.
- The typed-client check compiles calls against a proposed `apiClient` export. It checks valid calls and requires TypeScript to reject invalid routes, query types, payloads, and access to plaintext fields on redacted responses.

## Phase 4 and 5 backend contracts

```sh
cd backend
uv run --locked pytest -m phase4 -q
uv run --locked pytest -m phase5 -q
```

These suites run explicitly as each phase is implemented. They currently fail because the assistant and MCP endpoints are still pending. The roadmap specifies the capabilities. The following endpoint and tool shapes are proposals captured by the tests.

| Surface | Proposed contract |
| --- | --- |
| Assistant settings | Admin-only `GET` and `PUT /api/v1/assistant/settings`. Accept `base_url`, `model`, and `api_key` on write. Report `key_configured` without returning the key. |
| Chat | Authenticated `POST /api/v1/assistant/chat` with a `message`. Return JSON payloads in SSE events named `delta`, `source_draft`, `error`, and `done`. Provider traffic uses an OpenAI-compatible Chat Completions stream intercepted at the HTTP transport. |
| Source drafts | `draft_source_config` emits a preview with `name`, `kind`, and `config`. Explicit admin `POST /api/v1/assistant/drafts/dry-run` runs the preview without creating a source or findings. |
| MCP | Authenticated Streamable HTTP at `/mcp`, tested with the [2025-11-25 transport revision](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). The proposed initial catalog comprises `list_findings` and `list_accounts`, which return paginated redacted records. |

Adjust these contracts alongside any intentional interface changes when implementing the phases.
