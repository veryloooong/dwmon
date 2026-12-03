# Running the dwmon tests

The tests use synthetic records, synthetic local users, and in-process substitutes for external services. The browser tests intercept API requests and block requests to other origins. Point them at a disposable local UI.

## Existing backend

```sh
cd backend
uv run --locked pytest -q
```

The default run includes the Phase 1–2 suite. Two strict expected failures record gaps in the current implementation:

- `test_findings_read_key_cannot_reveal_password` expects a key scoped to `findings:read` to receive HTTP 403 from the reveal route.
- `test_retained_artifact_is_encrypted_at_rest` expects retained files to omit the original plaintext bytes.

Run either with `--runxfail -k <test_name>` to see its underlying failure. After fixing a gap, remove its expected-failure mark.

## Phase 3 and the Phase 4 chat UI

```sh
cd frontend
npm ci
npm run test:types
npm test
npx playwright install chromium
DWMON_UI_TEST_URL=http://127.0.0.1:5173 npm run test:e2e
```

`npm test` runs the Finding Drawer contract in Vitest with Testing Library. The proposed component is the named `FindingDrawer` export at `src/components/FindingDrawer.tsx`. Its tests pass the selected finding, reveal permission, a reveal callback, and a close callback.

Playwright expects a running frontend and supplies synthetic responses through browser interception. The accessible selectors define the proposed names for the login form, workbench views, and chat controls. `workbench.spec.ts` covers Phase 3 and `assistant.spec.ts` covers the Phase 4 chat drawer. Run either file by passing its name after `npm run test:e2e --`. `DWMON_TEST_CHROMIUM` can point to an existing Chromium executable.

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
