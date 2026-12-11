# Delta audit — XSS, client-side injection and frontend security

Scope: `git diff daf1257..HEAD` (audit baseline 2026-12-04 → HEAD `7bef1b7`, 64 commits, 137 files). Static review only: no browser automation, no network, no package installation, no runtime data, `.env`, session files or cookie jars were read. Read-only on application code.

Known findings from the December audit are in `sast/TRACKER.md` and `sast/final-report.md`; none are restated here except where the delta is a regression or an incomplete fix. The baseline XSS report (`sast/xss-results.md`) recorded five defence-in-depth observations D1–D5 that are **not** among the 35 tracked findings; they are referenced below by their D-numbers.

**Bottom line: no XSS or client-side injection vulnerability was introduced by the delta.** The delta adds zero HTML/JS/URL sinks to application code: `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, `insertAdjacentHTML`, `eval`, `new Function`, `window.open`, `setTimeout(string)`, `<a href>` from data, `<iframe srcDoc>`, markdown/HTML renderers and `bypassSecurityTrust*` are all still absent from `frontend/src` (the only `dangerouslySetInnerHTML` in the tree is inside `@mantine/core` internals, fed by literal style values — baseline observation, unchanged). Every untrusted value the delta newly renders (SSE log lines, run findings, collector-script source and policy, script-cookie hosts, Telegram session names, dry-run samples, source configs) is a React text child or a controlled `<input value>`.

Two Low findings and one carried-over hardening gap are recorded. The delta also **fixes** baseline observation D3 (SSE frame injection), see "Improved by the delta".

---

## Findings

### XSS-D01 Unguarded `JSON.parse` of an SSE `data:` frame kills the log stream and renders a raw JavaScript error

- Severity: Low · Confidence: Medium · Status: new
- Location: `frontend/src/api/client.ts:120-134` (parser), `frontend/src/api/client.ts:168` (call site), `frontend/src/pages/RunDetailPage.tsx:117-125`, `:158`, `:166`, `:179` (surfacing), `frontend/src/pages/RunDetailPage.tsx:516-520` (render)
- Evidence:
  ```ts
  // frontend/src/api/client.ts:120-134
  function parseRunLog(data: string): RunLogLine {
    if (data.startsWith("{")) {
      const event = JSON.parse(data) as { timestamp: string; stage: string; level: string; message: string }
      ...
  // frontend/src/api/client.ts:168
  onLine(parseRunLog(pending.join("\n")))
  ```
  ```ts
  // frontend/src/pages/RunDetailPage.tsx:157-159
  const err = streamErr ?? statusErr
  setLogError(err instanceof Error ? err.message : "Failed to stream logs")
  ```
- Attack path: `parseRunLog` is called from inside the read loop with no `try/catch`. Any `data:` frame whose payload begins with `{` but is not valid JSON throws a `SyntaxError` out of `streamRunLogs`; the `finally` block cancels the reader, the reconnect loop in `RunDetailPage` treats it as a retryable stream error, retries up to five times, and then renders `err.message` (a raw `SyntaxError` string) in the log panel. Not reachable from the current backend — `backend/app/api/run_logs.py:24-32` always emits a single `json.dumps` line — but the raw-text branch of the same parser is already exercised by the project's own fixture (`frontend/tests/e2e/workbench-fixture.ts:186-187` emits `data: [stage] {log_excerpt}`), so any future emitter, proxy or collector that writes free text into the stream makes this reachable. The rendered value is a React text child, so this is **not** script execution.
- Impact: denial of the live run-log / audit-trail panel for the viewing analyst (the panel ends in an error state and stops following the run), plus raw engine error text in the UI. No session theft, no privilege change, no data exfiltration.
- Remediation: wrap the parse and fall back to the raw-text branch, e.g. `let event: {...} | null = null; try { event = JSON.parse(data) } catch { /* not a JSON frame */ }; if (event) {...} return { level: ..., text: data }`. One `try/catch`, no new abstraction.

### XSS-D02 React Query cache survives sign-out; the delta added new admin-only cached datasets and only user-scoped the notification keys

- Severity: Low · Confidence: High · Status: new (the logout path itself is unchanged; the delta expanded what is cached and partially addressed the key scoping)
- Location: `frontend/src/auth/AuthContext.tsx:57-70` (logout clears only the token and `user`), `frontend/src/main.tsx:26-33` (module-level `QueryClient`, `staleTime: 10_000`, never cleared), `frontend/src/api/notifications.ts:6-12` (the only user-scoped key), `frontend/src/pages/SettingsPage.tsx:39-60` (`["settings"]`, `["api-keys"]`, `["script-cookies"]`, `["telegram-sessions"]`), `frontend/src/components/CollectorScriptsModal.tsx:37,55` (`["collector-scripts"]`, `["collector-scripts", selected]`), `frontend/src/pages/RunDetailPage.tsx:42,50,60,68` (`["run", runId]`, `["sources"]`, `["run-stages", runId]`, `["run-findings", …]`)
- Evidence:
  ```ts
  // frontend/src/auth/AuthContext.tsx:57-70
  const logout = useCallback(async () => {
    const token = getStoredToken()
    if (token) { const { response } = await apiClient.POST("/api/v1/auth/logout", {...}) ... }
    if (getStoredToken() === token) { setStoredToken(null); setUser(null) }
  }, [])
  ```
  ```ts
  // frontend/src/main.tsx:26-33
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 10_000 } } })
  ```
- Attack path: sign-out removes the bearer token and the in-memory `user`, and `ProtectedRoute` (`frontend/src/App.tsx:19-31`) navigates to `/login`, but the module-level `QueryClient` is never cleared and no page reload occurs. A second person signing in on the same browser tab within the 10-second `staleTime` window mounts the same query keys and is served the previous user's cached payloads **without a refetch** — including the admin-only `["api-keys"]`, `["script-cookies"]` (cookie hosts and lengths), `["telegram-sessions"]`, `["collector-scripts"]` (uploaded script source) and `["run-findings", …]` datasets the delta added. After the stale window a background refetch replaces them with the new user's data, so the exposure is bounded at ~10 s, and it requires physical/shared access to a signed-in browser.
- Impact: brief disclosure of the previous operator's data (including admin-only script source, API-key metadata, session names and credential findings) to the next user of the same browser session. No cross-origin exposure, no privilege escalation.
- Remediation: call `queryClient.clear()` in `logout()` (and after a successful `login()`), or key every query by `user?.id`. `queryClient.clear()` in the existing `logout` callback is the minimal complete fix.

---

## Carried-over hardening gaps (baseline D1/D2/D4 — not new, not among the 35 findings)

These were already recorded in `sast/xss-results.md` and are restated only because the delta edited the file that would carry the fix and added new browser-reachable surfaces. They are not delta regressions.

- **D1 — no `Content-Security-Policy` anywhere.** `frontend/nginx.conf` was modified by the delta (`:8` `resolver`, `:11-12` variable upstream, `:15` XFF overwrite) and still contains no `add_header` of any kind; `backend/app/main.py` registers no header middleware. The delta adds new high-value browser surfaces (script upload/approval, write-only cookie entry, interactive Telegram login with OTP/2FA, the live log panel), so the cost of a future injection is now higher. Suggested header is unchanged from the baseline report (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`).
- **D2 — no `X-Content-Type-Options: nosniff`, `X-Frame-Options`/`frame-ancestors`, or `Referrer-Policy`.** Same location. With no framing control, an attacker page can iframe the workbench and overlay-click the delta's new admin actions (`Approve reviewed version`, `Revoke`, `Remove` session, `Save cookie`). The bearer token is in `localStorage`, not a cookie, so a framed page cannot read responses cross-origin; the residual risk is unintended action execution only.
- **D4 — JWT in `localStorage`** (`frontend/src/api/client.ts:5-17`). Unchanged by the delta. The new SSE client deliberately uses `fetch` + `ReadableStream` rather than `EventSource` so the token travels in an `Authorization` header (`frontend/src/api/client.ts:141-145`) and never in a query string — that is the correct choice and is recorded here only as severity context for D1.

---

## Improved by the delta

- **Baseline D3 (SSE frame injection) is fixed.** The server now emits `json.dumps`-encoded single-line frames (`backend/app/api/run_logs.py:24-32`), so a `log_excerpt` containing `\n` can no longer inject additional SSE frames, and the client parser was rewritten to a spec-shaped frame reader that ignores comment/heartbeat lines and honours `event: done` (`frontend/src/api/client.ts:151-183`).
- **`X-Forwarded-For` is now overwritten rather than appended** (`frontend/nginx.conf:15`), removing client-supplied XFF from the login-throttle key path.
- **`ui` was moved off the default Docker network** onto a dedicated `/29` (`docker-compose.yml:157-168`); nginx can no longer reach PostgreSQL or Redis.
- **Notifications are user-scoped in the query cache** (`frontend/src/api/notifications.ts:6-12`, `frontend/src/pages/NotificationsPage.tsx:27`, `frontend/src/components/AppShellLayout.tsx:92-95`).
- **Collector-script upload errors are deliberately not rendered** (`frontend/src/components/CollectorScriptsModal.tsx:80-85`) because a validation response may echo uploaded script text; the backend additionally strips `input` from every 422 (`backend/app/main.py:58-64`).

---

## Checked and clean

Sink inventory over the whole delta (`git diff daf1257..HEAD -- frontend/`):

| Check | Result |
|---|---|
| `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML` | 0 in `frontend/src` (delta adds none) |
| `eval`, `new Function`, `setTimeout`/`setInterval` with a string | 0 (`window.setTimeout(resolve, ms)` at `RunDetailPage.tsx:80` is a function reference) |
| `<a href>` / `component="a"` built from data, `window.open`, `javascript:`/`data:` URIs | 0 anchors in `frontend/src`; the only `src=` values are the static `/favicon.svg` (`LoginPage.tsx:42`, `AppShellLayout.tsx:182`) |
| Markdown / HTML renderer, `rehype-raw`, `marked`, `dompurify` | not present in `frontend/package.json` or the lockfile |
| Mantine components rendering raw HTML | none used; `<Code block>` at `CollectorScriptsModal.tsx:106,124,125` escapes its children |
| Blob-URL downloads | `downloadExport` (`client.ts:88-107`) and `handleDownloadLogs` (`RunDetailPage.tsx:242-252`) are pre-existing; `href` is always a browser-generated `blob:` URL and `download` is a constant or a `runId` fragment that browsers sanitise |
| `document.cookie`, `postMessage`, `window.name`, `location.*` reads | 0 |
| `console.*` in `frontend/src` | 0 (no token, error or stack is ever written to the console) |
| Post-login navigation | fixed `navigate("/", { replace: true })` (`LoginPage.tsx:21`); no `next`/`redirect`/`from` parameter is read anywhere — no open redirect |
| CSRF | no cookies are used for auth (bearer header only, `client.ts:21-29`, `:62-71`); `apiClient` sets no `credentials`, so the new `PATCH /notifications/read-all` and `POST /auth/logout` are not CSRF-reachable |
| Token in URL | never; `streamRunLogs` sends `Authorization` (`client.ts:141-145`), no `EventSource`, no query-string token |
| SSE error text | `ApiError.message` originates from `formatDetail` (`client.ts:39-60`), which only accepts the JSON `detail` field; an HTML error body fails `resp.json()` and falls back to `HTTP <status>` — no stack trace or server HTML reaches the DOM |
| 422 echo of secrets | `input` stripped server-side (`backend/app/main.py:58-64`); every new `HTTPException(detail=str(exc))` in the cookie and Telegram routes carries a fixed message (`backend/app/services/script_cookies.py:19-34`, `backend/app/services/telegram_sessions.py:63-73,289,316`) |
| Untrusted strings reaching a `style`/`styles`/`className` prop | none; all style props are literals or `var(--dw-*)` (`SeverityPill.tsx:10,37` map to hardcoded tables) |
| Prototype-key lookups on API strings | `SEVERITY_META[severity]`, `STATUS_COLORS[status]`, `SCHEMA_REFERENCE_BY_KIND[editing.kind]` degrade to a fallback or an invalid CSS value; no crash and no injection path found |
| Server-rendered HTML / file serving | none; `media_type` appears only for `text/event-stream`, `text/csv` and XLSX with `Content-Disposition: attachment` (`backend/app/api/pipeline_routers.py:684`, `backend/app/api/routers.py:722-765`). The uploaded OathNet HTML is never served back, so there is no stored-XSS vector |
| SSE authorisation | `require_roles(ADMIN, ANALYST, scope=("findings:read","admin"))` still enforced at `backend/app/api/pipeline_routers.py:676` and re-validated per poll for browser JWTs (`backend/app/api/run_logs.py:51-54`) — no regression of #17 or #18 |
| New static asset | `frontend/public/favicon.svg` is developer-authored, contains no `<script>`, `href` or `on*` attribute, and is served from the same origin by nginx |
| Dependency supply chain | `frontend/package-lock.json` (`lockfileVersion 3`, 297 packages) resolves **only** to `registry.npmjs.org`; the only `hasInstallScript` entries are `esbuild` and `fsevents`. `npm ci` in `frontend/Dockerfile:7` keeps the build reproducible |

---

## Dependency hygiene (static only — no registry or advisory access)

Commit `943164a` raised `react-router-dom` 7.6.0 → 7.18.7, `postcss` 8.5.3 → 8.5.34, `vite` 6.3.5 → 6.4.6 and `vitest` 3.2.6 → 5.1.2, removing `tinypool`, `cac`, `pathe`, `siginfo`, `stackback` and the old `@vitest/*` 3.x tree from the lockfile.

Resolved versions of the packages that historically carried advisories in this stack, read from the lockfile:

| Package | Version | Note |
|---|---|---|
| `esbuild` | 0.25.12 | above the 0.25.0 dev-server CORS fix |
| `rollup` | 4.69.3 | above the 4.22.4 DOM-clobbering fix |
| `postcss` | 8.5.34 | above the 8.4.31 line-return fix |
| `nanoid` | 3.3.20 | no advisory identified |
| `semver` | 6.3.2 | above the 6.3.1 ReDoS fix |
| `ws` | 8.23.1 | no advisory identified |
| `jsdom` | 26.1.0 (dev) | no advisory identified |
| `cookie` | 1.1.1 (via `react-router`) | above the 0.7.0 fix |
| `lodash` | 4.18.1 (runtime, via `recharts@2.15.3`) | above 4.17.21 |

**No known-vulnerable direct dependency could be identified statically.** Unverified: `vitest@5.1.2`, `chai@6.3.0`, `magic-string@1.4.5`, `es-module-lexer@2.3.2` and `lodash@4.18.1` are versions outside the range this review can reason about offline; `npm audit` was not run (no network). `recharts@2.15.3` is the only dependency that pulls a large general-purpose library (`lodash`) into the runtime bundle — a supply-chain surface, not a vulnerability.

---

## Unverified

- The exact `proxy_pass` semantics of `frontend/nginx.conf:11-12`. With a variable and no URI part, nginx is expected to forward the **raw** `$request_uri` instead of the normalised URI, so the API now receives un-normalised paths (e.g. `/api/v1/..%2f..%2fx`). I traced that this fails closed — every route is mounted under `/api/v1` (`backend/app/api/routers.py:64`, `pipeline_routers.py:57`, `script_routers.py:16`, `pipeline_routers.py:810`) and Starlette does not collapse `..`, so such a request 404s — but this was not confirmed against a running nginx/uvicorn pair.
- Whether any deployment reaches the UI through a reverse proxy that already injects CSP or framing headers.
- `X-Frame-Options`/clickjacking impact on the new admin buttons was reasoned from the absence of headers in the repo, not observed in a browser.
