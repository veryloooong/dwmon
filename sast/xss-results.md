# XSS Analysis Results: dwmon

**Repository:** `/home/ubuntu/Downloads/dwmon`
**Revision assessed:** `6584f13`
**Assessment type:** Static, read-only. No production code modified, no collectors run, no external services contacted, no `.env`/session/runtime artifact contents inspected.

---

## Executive Summary

- Sink sites analyzed: **6**
- Vulnerable: **0**
- Likely Vulnerable: **0**
- Not Vulnerable: **6**
- Needs Manual Review: **0**

**No Cross-Site Scripting vulnerabilities were identified.**

The application's architecture is structurally resistant to XSS: the backend is a pure JSON API with no server-side HTML rendering layer, and the frontend is React 19 with no use of any HTML-injection sink in application code. All attacker-influenceable data (usernames, domains, source URLs, breach names, admin notes, audit diffs, run log excerpts, collector dry-run samples, notification titles/bodies) is rendered exclusively as React text children, which React escapes by default.

Two defense-in-depth gaps are recorded below. Neither is an exploitable XSS finding on its own.

---

## Methodology

### Phase 1 — Sink-site reconnaissance

Searched the full repository for every sink class in the skill's catalogue.

**Server-side (Python / FastAPI):** zero matches for any HTML-rendering sink.

| Pattern searched | Matches in `backend/app/` |
|---|---|
| `HTMLResponse`, `PlainTextResponse` | 0 |
| `mark_safe`, `Markup(`, `\|safe`, `autoescape` | 0 |
| `render_template_string`, Jinja2/Django template rendering | 0 |
| `template.HTML` / `template.JS` / `template.URL` | 0 |
| `html_safe`, `@Html.Raw` | 0 |
| HTML string concatenation / f-string HTML building (`f"<`, `"<div"`, `+ "</"`) | 0 |
| `StaticFiles` mount, `FileResponse`, artifact-serving endpoint | 0 |

The backend has no template engine and constructs no HTML. All responses are `application/json`, `text/csv`, XLSX, or `text/event-stream`.

**Client-side (React 19 / TypeScript / Mantine 7):** zero matches in application source for any HTML-injection or JS-execution sink.

| Pattern searched | Matches in `frontend/src/` |
|---|---|
| `dangerouslySetInnerHTML` | 0 |
| `innerHTML`, `outerHTML` | 0 |
| `document.write`, `document.writeln` | 0 |
| `insertAdjacentHTML` | 0 |
| `eval(`, `new Function(` | 0 |
| `setTimeout`/`setInterval` with a string argument | 0 (all are function references) |
| `v-html`, `bypassSecurityTrust*` | 0 |
| jQuery `.html()`, `.append()`, `$.parseHTML` | 0 (jQuery not a dependency) |
| `postMessage` listeners, `window.name`, `document.referrer`, `document.URL`, `document.cookie` | 0 |
| `location.search` / `location.hash` reads | 0 (URL state is read only via React Router's `useSearchParams`) |
| `<img>`, `<iframe>`, `<object>`, `<embed>`, `srcDoc` | 0 |
| Markdown / HTML rendering libraries (e.g. `react-markdown`, `marked`, `rehype-raw`) | 0 (not in `package.json`) |
| DOM writes via `useRef` (`ref.current.innerHTML`, `.setAttribute`, `.src`, `.href`) | 0 |

### Phase 2 — Taint analysis

All six candidate sink sites identified in Phase 1 were traced back to their origin. Each is classified below.

### Phase 3 — Merge

Consolidated into this report. Intermediate recon/batch files were not persisted.

---

## Findings

### [NOT VULNERABLE] Blob-URL download link in export helper

- **File**: `frontend/src/api/client.ts` (lines 85–104)
- **Function**: `downloadExport()`
- **XSS type considered**: DOM-based (`href` assignment)
- **Sink call**: `link.href = URL.createObjectURL(blob)` (line 98)
- **Taint trace**: `fetch("/api/v1/exports/{kind}")` → `resp.blob()` → `URL.createObjectURL(blob)` → `link.href`. The `href` value is a browser-generated `blob:` URL, not an attacker-supplied string. The `kind` argument is a hardcoded TypeScript union literal (`"csv" | "xlsx" | "xlsx-redacted"`), not user input. `link.download` is set from a hardcoded filename constant.
- **Reason**: A `blob:` URL is always same-origin and cannot carry a `javascript:` scheme. The `javascript:` URI vector is structurally impossible at this sink. The element is created, clicked, and removed without ever being rendered.

### [NOT VULNERABLE] Blob-URL download link in run-log export

- **File**: `frontend/src/pages/RunDetailPage.tsx` (lines 90–100)
- **Function**: `handleDownloadLogs()`
- **XSS type considered**: DOM-based (`href` assignment)
- **Sink call**: `a.href = URL.createObjectURL(blob)` (line 94)
- **Taint trace**: `filteredLines` (SSE log lines, attacker-influenceable content) → `new Blob([...], {type: "text/plain;charset=utf-8"})` → `URL.createObjectURL()` → `a.href`.
- **Reason**: The log content is placed into a `Blob` object, which is opaque to the DOM parser. `URL.createObjectURL` always returns a `blob:` URL on the current origin; the log text is never parsed as HTML and cannot form a `javascript:` URI. `a.download` uses `runId` (a UUID-typed path parameter validated server-side) inside a filename string only.

### [NOT VULNERABLE] SSE run-log stream rendered into `<pre>`

- **File**: `frontend/src/pages/RunDetailPage.tsx` (lines 224–230); stream source `frontend/src/api/client.ts` (lines 112–144); server `backend/app/api/pipeline_routers.py` (lines 292–310)
- **Function**: `streamRunLogs()` → `RunDetailPage` render
- **XSS type considered**: Stored (second-order) — `run_stages.log_excerpt` is derived from untrusted external collector content
- **Sink call**: `{filteredLines.join("\n")}` as a JSX child of `<pre role="log">`
- **Taint trace**: External Telegram/web/Secretline content → collector → `run_stages.log_excerpt` (PostgreSQL) → `GET /api/v1/runs/{id}/logs` (`text/event-stream`, `data: [stage] status=... {log_excerpt}`) → `streamRunLogs` `onLine` callback → `logLines` state → `filteredLines.join("\n")` → JSX text child.
- **Reason**: JSX children are escaped by React; a text child inside `<pre>` produces a text node, never parsed as HTML. No `dangerouslySetInnerHTML` is involved. Server response content type is `text/event-stream`, which browsers do not render as HTML.

### [NOT VULNERABLE] Checkbox `indeterminate` property set via ref callback

- **Files**: `frontend/src/pages/FindingsPage.tsx` (lines 299–301); `frontend/src/components/FindingDrawer.tsx` (lines 87–96, `useRef` used only for request sequencing and timers)
- **Function**: TanStack Table `col.display` header cell
- **XSS type considered**: DOM property assignment
- **Sink call**: `el.indeterminate = someVisibleSelected && !allVisibleSelected`
- **Reason**: The assigned value is a boolean derived from client-side selection state. `indeterminate` is a non-string, non-URL property with no HTML-parsing or script-execution semantics. The `useRef` instances in `FindingDrawer` are plain mutable values (`activeIdRef`, `requestSeqRef`, `timerRef`) and never reference DOM nodes.

### [NOT VULNERABLE] Mantine CSS-variable `<style>` injection (library internals)

- **Files**: `frontend/dist/assets/index-n0PKKt3D.js` (built bundle, lines 57/60/91/92/304); originating from `@mantine/core@7.17.8`
- **XSS type considered**: Stored/DOM-based — Mantine's `CssVariables`/`InlineStyles` components emit `<style dangerouslySetInnerHTML={{__html: ...}}>` built from theme values and component style props
- **Sink call**: `dangerouslySetInnerHTML={{ __html: ... }}` (Mantine internals; not application code)
- **Taint trace**: Every Mantine style prop in `frontend/src/` was audited. All style props (`style={{...}}`, `w=`, `h=`, `p=`, `m=`, `mx=`, `my=`, `mt=`, `mb=`, `fw=`, `fz=`, `bg=`, `c=`, `bd=`) resolve to string literals, `var(--dw-*)` CSS variable references, or numeric constants. The two dynamic values found are `SeverityPill`'s `meta.color` / `color` (`frontend/src/components/SeverityPill.tsx`, lines 12 and 37), which come from the hardcoded `SEVERITY_META` / `STATUS_COLORS` lookup tables or a hardcoded `var(--dw-text-muted)` fallback — never from API data.
- **Reason**: No attacker-controlled value reaches a Mantine CSS-variable style prop. The `dangerouslySetInnerHTML` calls execute inside library code with library-controlled inputs. No application-level sink exists.

### [NOT VULNERABLE] React Router `<Link to={...}>` with dynamic path segments

- **Files**: `frontend/src/pages/RunsPage.tsx:89`, `frontend/src/pages/OverviewPage.tsx:203`, `frontend/src/pages/AccountsPage.tsx:131`, `frontend/src/components/FindingDrawer.tsx:217`, `frontend/src/components/AppShellLayout.tsx:152,298`, `frontend/src/pages/RunDetailPage.tsx:105`, `frontend/src/pages/AccountDetailPage.tsx:81`
- **XSS type considered**: DOM-based (`javascript:` URI in rendered `href`)
- **Sink call**: `<Link to={...}>` → React Router `useHref` → rendered `href`
- **Taint trace**: All `to` values are either hardcoded route literals (`"/"`, `"/runs"`, `"/accounts"`, `"/findings?severity=p1_candidate"`) or template literals interpolating an entity `id` from an API response (`/runs/${r.id}`, `/accounts/${acc.id}`). Those `id` fields are `UUID`-typed in the backend response schemas (`PipelineRunOut`, `AccountOut`, `FindingOut`) and are validated as `UUID` path parameters by FastAPI, so they cannot contain arbitrary characters, let alone a `javascript:` scheme. No `to` value is derived from a query parameter, hash fragment, or stored free-text field.
- **Reason**: No attacker-controlled string can reach a `to` prop. React Router additionally resolves `to` against the current location, so a relative path cannot become a `javascript:` scheme.

---

## Coverage Notes

The following attacker-influenceable surfaces were explicitly traced to their render sites and confirmed to be React text children (auto-escaped) or non-rendered values:

| Data | Render site | Verdict |
|---|---|---|
| `findings.username`, `domain`, `login_host`, `source_url`, `source_label`, `raw_source_file`, `breach_name`, `victim_hash`, `external_record_id` | `FindingDrawer.tsx:213, 299–315` | Text children — safe. Note `source_url` is rendered as **text, not as an `<a href>`**, which eliminates the `javascript:` URI vector entirely. |
| `findings.legacy_metadata` (JSONB, migrated legacy tokens) | `FindingDrawer.tsx:320` | `JSON.stringify(...)` into a text child — safe |
| `findings.admin_notes`, `delete_reason` | `FindingDrawer.tsx:327, 379` | `<textarea value=...>` / text child — safe |
| Revealed plaintext password | `FindingDrawer.tsx:263` | `<code>` text child — safe |
| `run_stages.log_excerpt`, `pipeline_runs.error_summary` | `RunDetailPage.tsx:156`, `RunsPage.tsx:102`, `SourcesPage.tsx:624` | Text children — safe |
| `run_stages.metrics` | `RunDetailPage.tsx:155` | `JSON.stringify(...)` text child — safe |
| Dry-run redacted samples (`domain`, `username`, `password_masked`) | `SourcesPage.tsx:644–646` | Text children — safe |
| `notifications.title`, `notifications.body`, `notifications.level` | `AppShellLayout.tsx:228–235`, `NotificationsPage.tsx` | `<Text>` children — safe |
| `audit_events.actor`, `action`, `target_type`, `diff` | `AuditLogPage.tsx:44–49` | Text children / `JSON.stringify` — safe |
| `sources.config` (arbitrary admin JSON) | `SourcesPage.tsx:583–591` | `<Textarea value=...>` — safe |
| `output_settings.webhook_url` | `SettingsPage.tsx:224` | `<TextInput value=...>` — safe |
| Error messages from `HTTPException(detail=str(exc))` | `client.ts:39–60` `formatDetail` → `ApiError` → `<Text>` | JSON response, rendered as text — safe |
| URL search-param filter state | `useSearchParams` in `FindingsPage`, `AccountsPage`, `RunsPage`, `NotificationsPage`, `AccountDetailPage` | Consumed as query-string values sent to the API; never passed to a DOM/HTML sink |

---

## Defense-in-Depth Observations (not XSS findings)

These are hardening gaps, not vulnerabilities. They are recorded because they govern the blast radius of any future XSS and because they are cheap to close.

### D1. No Content-Security-Policy anywhere in the stack
- **Locations**: `frontend/nginx.conf` (entire file, 21 lines — no `add_header` directives), `backend/app/main.py` (no middleware registered), `frontend/Dockerfile`, `backend/Dockerfile`, `docker-compose.yml`.
- **Impact**: There is no secondary control limiting script execution. This does not create an XSS, but it means any future DOM injection would be fully exploitable with no mitigation. Given that the application renders high-value credential data and stores its JWT in `localStorage` (see D4), a CSP is the appropriate compensating control.
- **Recommendation**: Add a response header at the nginx edge, e.g. `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`. Mantine emits inline `<style>` blocks, so `style-src` requires `'unsafe-inline'` unless a nonce is threaded through `MantineProvider`; `script-src 'self'` is achievable without relaxation.

### D2. No `X-Content-Type-Options: nosniff` on API responses carrying untrusted content
- **Locations**: `backend/app/main.py` (no middleware), `frontend/nginx.conf`.
- **Relevant responses**: `GET /api/v1/runs/{run_id}/logs` (`text/event-stream`, `backend/app/api/pipeline_routers.py:310`) carries `run_stages.log_excerpt`, which is derived from untrusted external Telegram/web/Secretline content. `GET /api/v1/exports/csv` (`text/csv`, `backend/app/api/routers.py:539–542`) contains decrypted plaintext passwords plus external content, though it is correctly protected by `Content-Disposition: attachment`.
- **Impact**: No current browser sniffs `text/event-stream` or `text/csv` as HTML, so this is not exploitable today. Without `nosniff`, the safety margin depends entirely on browser content-type-sniffing behavior.
- **Recommendation**: Add `X-Content-Type-Options: nosniff` (and `X-Frame-Options: DENY` / `frame-ancestors 'none'`) globally at the nginx edge.

### D3. SSE frame injection in run-log stream (correctness issue, not XSS)
- **Location**: `backend/app/api/pipeline_routers.py:306–307`
- **Detail**: `line = f"[{st.stage}] status={st.status} {st.log_excerpt or ''}"` is emitted as `f"data: {line}\n\n"` without stripping newlines from `log_excerpt`. A `log_excerpt` containing `\n` can inject additional SSE frames.
- **Impact**: The frontend (`client.ts:134–139`) splits on `\n`, keeps only lines prefixed `data:`, and renders them as text in `<pre>`. No HTML parsing occurs, so this is **not XSS**. It is a log-integrity/correctness issue.
- **Recommendation**: Strip or escape `\r`/`\n` in `log_excerpt` before SSE emission.

### D4. JWT stored in `localStorage` (amplifies any future XSS)
- **Location**: `frontend/src/api/client.ts:5–17` (`TOKEN_KEY = "dwmon_access_token"`).
- **Impact**: Not an XSS. Recorded for severity context: if an XSS were ever introduced, the bearer token would be immediately readable and exfiltrable, and the token is also injectable into outbound requests via the `apiClient` `onRequest` hook. No `httpOnly` cookie option is in use.
- **Recommendation**: Consider an `httpOnly`, `SameSite=Strict` session cookie if the API-key and bearer-token flows can be reconciled; otherwise ensure D1 (CSP) is in place.

### D5. FastAPI interactive docs exposed on the published API port
- **Locations**: `backend/app/main.py:26` (`FastAPI(...)` with no `docs_url`/`redoc_url`/`openapi_url` override); `docker-compose.yml:46–47` publishes `8000:8000`.
- **Impact**: `/docs`, `/redoc`, and `/openapi.json` are reachable unauthenticated on port 8000. FastAPI's Swagger UI page loads its JavaScript bundle from a third-party CDN (`cdn.jsdelivr.net`), which is a supply-chain surface rather than an application XSS. nginx only proxies `/api/`, so these paths are not reachable through the UI port.
- **Recommendation**: Disable in production (`docs_url=None, redoc_url=None, openapi_url=None`) or restrict access.

---

## Conclusion

No XSS vulnerabilities were found. Both rendering tiers are structurally safe: the backend produces no HTML, and the frontend contains no HTML-injection or JavaScript-execution sink in application code. The only `dangerouslySetInnerHTML` occurrences in the repository are inside `@mantine/core` library internals, fed exclusively by literal style values, and are not reachable with attacker-controlled data.

The recommended follow-up work is defensive hardening (D1 and D2 in particular) rather than vulnerability remediation.
