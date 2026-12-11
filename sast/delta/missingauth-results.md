# Delta SAST — Missing Authentication / Broken Function-Level Authorization / IDOR

- Repository: `/home/ubuntu/Downloads/dwmon`
- Scope: `git diff daf1257..HEAD` (`7bef1b7`), 64 commits, 137 files
- Focus: routes added or changed in the delta; `sast/architecture-delta.md` §2, §3.6, §4, §7 (items 5, 8, 9, 10)
- Method: static review only. No live testing, no docker, no network. `.env`, `tg.session`, cookie jars and real secret values were not read.
- Baseline: the 35 findings in `sast/final-report.md` / `sast/TRACKER.md` are **not** re-reported. Where a delta change touches one, it is labelled `incomplete fix of #N` / `regression of #N` with a statement of what is new.

## Summary

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 1 |
| Low | 4 |
| Informational | 1 |
| **Total** | **6** |

No missing authentication and no unauthenticated data access was found on any delta route. Every route added in the delta carries a `require_roles` / `session_admin` / `get_current_user` dependency, and the two `get_optional_user` call sites (`POST /collector-scripts/{id}/approve`, `POST /findings/{id}/reveal`) both re-check role and API-key scope explicitly before acting. The findings below are authorization-lifetime, object-ownership, ordering, and resource-bound issues rather than absent gates.

---

### DA-01 SSE run-log stream has no concurrency cap and no lifetime bound (resource exhaustion)

- **Severity:** Medium · **Confidence:** High · **Status:** new
- **Location:** `backend/app/api/pipeline_routers.py:665-686`; `backend/app/api/run_logs.py:39-96`; `backend/app/repositories/sqlalchemy.py:333-341`

**Evidence**

```python
# backend/app/api/pipeline_routers.py:676-686
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "admin"))),
    ...
    return StreamingResponse(
        run_log_events(request.app.state.session_factory, run_id, jwt_claims=getattr(request.state, "jwt_claims", None)),
```

```python
# backend/app/api/run_logs.py:48-62
    while True:
        async with factory() as session:          # session #1 per iteration
            ...
            stages = await runs.list_stages(run_id)
        events = await log_repo.list_after(run_id, cursor, _BATCH_SIZE)   # session #2 per iteration
```

```python
# backend/app/repositories/sqlalchemy.py:333-341
    async def list_after(self, run_id, cursor, limit):
        async with self._factory() as session:    # second pooled session
```

`_POLL_SECONDS = 1` (`run_logs.py:15`). There is no per-principal or global stream counter, no maximum stream duration, and no cap on the number of concurrent `StreamingResponse` generators. The loop only terminates when the run leaves `{running, queued}` or the run row disappears (`run_logs.py:57-58`, `:84-91`). nginx allows 3600 s per connection (`frontend/nginx.conf:16-17`), and the API is additionally published directly on host port 8000 (`docker-compose.yml:54-55`), where no proxy read timeout applies.

**Attack path**

- Principal: `analyst` (lowest role permitted on this route), or any API key with `findings:read`.
- Prerequisites: one run in `queued`/`running` state (a scheduled cron run is enough); `GET /api/v1/runs` is readable by the same principal to obtain a `run_id`.
- Steps: open N concurrent `GET /api/v1/runs/{run_id}/logs` connections with `Accept: text/event-stream` and hold them. Each stream costs 2 pooled DB sessions and 3 queries per second. With N ≈ pool size, the shared SQLAlchemy pool is saturated and every other API route (including `/auth/login` and `/auth/me`) starts failing.

**Impact**

Availability of the whole API, not just the log stream. The endpoint is reachable by the second-lowest role and by read-only-scoped API keys, so the blast radius is disproportionate to the privilege required. `run_log_events` is otherwise well behaved: client disconnect cancels the generator through Starlette's `listen_for_disconnect` task group, and all emitted strings are `ProgressCode`-formatted integers or `safe_failure` class strings (`backend/app/domain/run_logs.py:44-53`, `backend/app/services/run_log_failures.py:10-33`) — no credential material is at risk.

**Remediation**

Minimal fix: add a Redis counter `dwmon:sse:{user_id}` with a TTL, incremented on stream open and decremented on close, and reject with `429` above a small per-user cap (e.g. 3). Additionally cap the generator's wall-clock lifetime (e.g. 15 min) and let the frontend reconnect — `RunDetailPage.tsx:106` already reconnects on stream end. The 1 s DB poll is the underlying cost; replacing it with a Redis pub/sub notification or `LISTEN/NOTIFY` would remove the polling load entirely, but that is a larger change.

---

### DA-02 API-key callers of the SSE run-log stream are never re-authorised mid-stream (incomplete fix of #18)

- **Severity:** Low · **Confidence:** High · **Status:** incomplete fix of #18
- **Location:** `backend/app/api/run_logs.py:39-54`; `backend/app/api/pipeline_routers.py:683`; `backend/app/api/deps.py:73-92`

**Evidence**

```python
# backend/app/api/pipeline_routers.py:683
        run_log_events(request.app.state.session_factory, run_id, jwt_claims=getattr(request.state, "jwt_claims", None)),
```

```python
# backend/app/api/run_logs.py:51-54
            if jwt_claims is not None:
                user = await get_active_jwt_user(session, UUID(jwt_claims.sub), jwt_claims)
                if user is None or user.role not in {Role.ADMIN.value, Role.ANALYST.value}:
                    return
```

```python
# backend/app/api/deps.py:78-81
        request.state.api_key_scopes = set(scopes)
        return user
    request.state.api_key_scopes = None
```

`request.state.jwt_claims` is only ever set on the JWT branch (`deps.py:91`). For an API key, `getattr(request.state, "jwt_claims", None)` returns `None`, so the re-validation block is skipped for the entire life of the stream. The connect-time gate (`require_roles` at `pipeline_routers.py:676`) is the only check an API-key caller ever passes.

**What is new relative to #18**

#18's fix ("active JWT-authenticated log streams recheck authorization", `sast/TRACKER.md`) covered browser sessions only. The delta introduced API-key scope enforcement on this route (`scope=("findings:read","admin")`), which makes the route reachable by non-session principals for the first time, and those principals get no mid-stream re-check.

**Attack path**

- Principal: holder of an API key with `findings:read` (or `admin`) issued to an `analyst` or `admin` user.
- Prerequisites: the stream is open against a long-running run.
- Steps: an administrator revokes the key (`DELETE /auth/api-keys/{key_id}`), deactivates the owning user (`PATCH /users/{id}` with `active: false`), or demotes them to `read_only`. The open stream continues emitting progress and stage excerpts until the run terminates. The same gap applies to `notifications:write`/`findings:write` key holders whose role is downgraded mid-run.

**Impact**

A revoked credential keeps a read channel open for the remaining lifetime of a run (up to `max_run_minutes`, default Telegram budget notwithstanding, or up to 21 600 s of broker `timeout_seconds`). Content is limited to `ProgressCode` integers, `run_stages.log_excerpt`, and `safe_failure` class strings — no plaintext credentials, no source config, no notification bodies. This is a control-lifetime defect, not a data-disclosure defect. It also means the delta's own revocation machinery (`revoked_jwts`, `jwt_version`) is bypassable by simply not presenting a JWT.

**Remediation**

Two equally small options:

1. Capture the raw bearer in `stream_run_logs` and re-run the same resolution in the loop: if the caller presented an API key, call `AuthService.verify_api_key_with_scopes` each iteration and return on `None` or on a role/scope mismatch. This mirrors `get_active_jwt_user` exactly.
2. Reject API keys on this route, matching the `session_admin` pattern already used for script review (`backend/app/api/script_routers.py:33-36`). The UI is the only consumer (`frontend/src/api/client.ts:136-184`), and it always sends a browser JWT.

Option 2 is one line and removes the class of problem.

---

### DA-03 `DELETE /auth/api-keys/{key_id}` has no ownership check; key IDs are enumerable from the audit log

- **Severity:** Low · **Confidence:** High · **Status:** new (route added in the delta; listed as a fix for #5 but shipped without an owner filter)
- **Location:** `backend/app/api/routers.py:245-266`; `backend/app/repositories/sqlalchemy.py:64-71`

**Evidence**

```python
# backend/app/api/routers.py:251-255
    repo = SqlAlchemyApiKeyRepository(session)
    row = await repo.get_by_id(key_id)          # no user_id filter
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    await repo.delete(row)
```

```python
# backend/app/repositories/sqlalchemy.py:64-71
    async def get_by_id(self, key_id: UUID) -> ApiKey | None:
        return await self._s.get(ApiKey, key_id)

    async def list_for_user(self, user_id: UUID) -> list[ApiKey]:
        res = await self._s.execute(select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc()))
```

`list_for_user` is owner-scoped; `get_by_id` is not. The listing route (`routers.py:210-215`) therefore only shows the caller's own keys, but the delete route accepts any key UUID in the system. The owner-scoping control is cosmetic: `GET /api/v1/audit` (`routers.py:666-679`, admin-only) returns `target_id` for every `api_key.create` event (`routers.py:228-240`), so an admin can enumerate every API key UUID belonging to every other admin.

**Attack path**

- Principal: `admin` (session or `admin`-scoped API key).
- Prerequisites: at least one other administrator has issued an API key.
- Steps: `GET /api/v1/audit?limit=500` → collect `items[].target_id` where `action == "api_key.create"` → `DELETE /api/v1/auth/api-keys/{target_id}` for each. Each deletion writes an `api_key.revoke` audit row attributing the action to the caller, so it is visible, but it is not prevented.

**Impact**

Cross-principal revocation of another administrator's integration credentials — an availability and integrity hit on a peer admin's automation, executed through a route that presents itself as self-service (`GET /auth/api-keys` returns only the caller's own keys). No key material is disclosed; the raw key is returned exactly once at creation (`routers.py:225-226`).

**Remediation**

Add the ownership predicate to the repository call site:

```python
row = await repo.get_by_id(key_id)
if row is None or row.user_id != user.id:
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
```

Returning 404 (not 403) keeps key UUIDs unconfirmable. If cross-admin revocation is intended, state it and drop the owner-scoped `list_for_user` instead — the two routes currently contradict each other.

---

### DA-04 `BoundedUploadRoute` drains and spools the request body to disk before authentication is evaluated

- **Severity:** Low · **Confidence:** High · **Status:** new
- **Location:** `backend/app/api/bounded_upload.py:14-47`; applied at `backend/app/api/script_routers.py:161-163` and `backend/app/api/pipeline_routers.py:59`, `:743`

**Evidence**

```python
# backend/app/api/bounded_upload.py:18-45
        async def handle(request: Request) -> Response:
            too_large = HTTPException(413, "Upload request exceeds 1 MiB")
            declared_size = request.headers.get("content-length")
            if declared_size is not None:
                ...
                if int(declared_size) > MAX_UPLOAD_REQUEST_BYTES:
                    raise too_large

            scratch = Path(request.app.state.settings.scratch_dir)
            await run_in_threadpool(scratch.mkdir, parents=True, exist_ok=True, mode=0o700)
            with TemporaryFile(dir=scratch) as body:
                remaining = 0
                async for chunk in request.stream():      # full body drained here
                    ...
                return await handler(Request(request.scope, receive=receive))   # auth resolved inside
```

`handler` is `APIRoute.get_route_handler()`'s app, which is where FastAPI runs `solve_dependencies` — i.e. where `session_admin` (`script_routers.py:33-36`) and `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")` (`pipeline_routers.py:747`) are evaluated. The wrapper drains `request.stream()` into a `TemporaryFile` under `settings.scratch_dir` and `mkdir`s that directory first. The `Content-Length` pre-check at `:20-25` is skipped entirely for chunked transfer encoding (no `Content-Length` header), so the body is always fully consumed before the 401/403 is produced.

**Attack path**

- Principal: **unauthenticated**.
- Prerequisites: network reach to the API. `docker-compose.yml:54-55` publishes `8000:8000` on the host in addition to the nginx path, so the proxy is not a required hop.
- Steps: `curl -X POST http://host:8000/api/v1/collector-scripts -H 'Transfer-Encoding: chunked' --data-binary @1MiB.bin` in a loop, with no `Authorization` header. Every request causes a `mkdir` on `scratch_dir`, up to 1 MiB of `run_in_threadpool` writes and a `seek`, and only then a 401.

**Impact**

Unauthenticated CPU, threadpool and disk-I/O consumption against the API process. Amplification is poor (attacker sends 1 MiB, server writes 1 MiB) and the `TemporaryFile` is removed on the 401 path, so there is no disk accumulation and no data retention. The `oathnet` route is the same shape. This is an authentication-ordering defect rather than a data-exposure one; the 1 MiB `MAX_UPLOAD_REQUEST_BYTES` cap (`bounded_upload.py:10`) keeps it bounded.

**Remediation**

Resolve authentication before buffering. The smallest change is a guard at the top of `handle` that rejects a missing/invalid credential before touching `request.stream()`:

```python
if not request.headers.get("authorization", "").lower().startswith("bearer "):
    raise HTTPException(401, "Missing credentials")
```

That removes the unauthenticated case entirely and leaves the authenticated behaviour unchanged. A stricter version calls `session_admin` / `require_roles` inside the wrapper so an analyst is also rejected before spooling; note the existing `test_script_review_requires_an_admin_browser_session` (`backend/tests/integration/test_collector_script_controls.py:19-41`) must keep returning 403 for `viewer` / `analyst` / `admin-api-key`.

---

### DA-05 Run-level `error_summary` discloses the cancelling administrator's username to `read_only` principals (incomplete fix of #17)

- **Severity:** Low · **Confidence:** High · **Status:** incomplete fix of #17
- **Location:** `backend/app/api/pipeline_routers.py:623` (writer); `backend/app/api/pipeline_routers.py:205` and `:591-600` (reader); `backend/app/api/pipeline_routers.py:655-662` (contrast)

**Evidence**

```python
# backend/app/api/pipeline_routers.py:623
    run.error_summary = f"Cancelled by {user.username}"
```

```python
# backend/app/api/pipeline_routers.py:594
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope=("findings:read", "admin"))),
```

```python
# backend/app/api/pipeline_routers.py:658  (stages — correctly narrowed)
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "admin"))),
```

`POST /runs/{run_id}/cancel` is a **new** delta route (`pipeline_routers.py:603`). It writes an operator username into `run.error_summary`, and `GET /runs/{run_id}` returns `error_summary` to `read_only`. The parallel `stage.log_excerpt` write at `:628-632` is not affected because `/runs/{id}/stages` was correctly restricted to `ADMIN`/`ANALYST` by #17's fix — but the run-level field was not.

**What is new relative to #17**

#17 restricted `GET /runs/{id}/stages` and `GET /runs/{id}/logs` to `ADMIN` and `ANALYST`. `GET /runs` and `GET /runs/{id}` deliberately remain open to `READ_ONLY`. Before the delta, `error_summary` only ever held `safe_failure` class strings (`backend/app/services/run_log_failures.py:10-33`), so nothing sensitive crossed that boundary. The delta's new cancel path is the first writer of operator-authored text into a `read_only`-readable field.

**Attack path**

- Principal: `read_only`.
- Prerequisites: an administrator cancels a run.
- Steps: `GET /api/v1/runs?limit=200` → read `items[].error_summary`. Every cancelled run yields `"Cancelled by <admin-username>"`.

**Impact**

Enumeration of administrator usernames by the lowest-privileged role. `read_only` users cannot call `GET /users` (`routers.py:269-275`) or `GET /audit` (`routers.py:666-679`), so this is the only path from a `read_only` session to admin account names, and it feeds credential-stuffing and phishing targeting. Volume is low (one username per cancelled run), but it is a clean, unauthenticated-adjacent boundary crossing.

**Remediation**

Do not put the actor in a `read_only`-readable field. Change `pipeline_routers.py:623` to a fixed string (`run.error_summary = "Cancelled by an administrator"`) and keep the actor in the audit row, which is already written at `:633-641` with `actor=user.username`. The same applies to the `stage.log_excerpt` append at `:628-632` — leave it, since stages are `ADMIN`/`ANALYST`-only, but a one-word change keeps the two fields consistent.

---

### DA-06 `admin`-scoped API keys are unrestricted full-admin credentials that can self-propagate

- **Severity:** Informational · **Confidence:** High · **Status:** new
- **Location:** `backend/app/api/deps.py:108-120`; `backend/app/api/routers.py:218-242`; `backend/app/services/auth_service.py:9-11`, `:66-85`

**Evidence**

```python
# backend/app/api/deps.py:114-117
        api_key_scopes = getattr(request.state, "api_key_scopes", None)
        if api_key_scopes is not None:
            if not allowed_scopes or not any(s in api_key_scopes for s in allowed_scopes):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient API key scope")
```

`any(s in api_key_scopes for s in allowed_scopes)` means the single `admin` scope satisfies every `require_roles` tuple in the codebase, including `PATCH /users/{user_id}` (`routers.py:311`), `PATCH /settings` (`routers.py:625`), `POST /sources` (`pipeline_routers.py:438`), `PUT /script-cookies/{host}` (`pipeline_routers.py:850`), and `POST /telegram-sessions/login/start` (`pipeline_routers.py:945`). `POST /auth/api-keys` (`routers.py:221`) requires only `scope="admin"`, so an `admin`-scoped key can mint further `admin`-scoped keys with arbitrary expiry. The only surfaces that reject API keys are script review (`script_routers.py:33-36`) and logout (`routers.py:199-201`).

**Attack path**

- Principal: holder of an `admin`-scoped API key (an integration, a CI job, a copy-pasted curl).
- Prerequisites: the key leaks — from a log, a config management system, a shell history, or a proxy. No second factor, no session binding, no user confirmation.
- Steps: `PATCH /api/v1/users/{victim_admin_id}` with `{"password": "<attacker-chosen>"}` → this rotates `jwt_version` (`auth_service.py:53-55`), invalidating every browser session the victim holds; then `POST /api/v1/auth/login` with the new password; then `POST /api/v1/auth/api-keys` with `{"scopes": ["admin"]}` for persistence. Alternatively `POST /api/v1/telegram-sessions/login/start` to bind an attacker-controlled Telegram account into the collector pool, or `PUT /api/v1/script-cookies/{host}` to plant a session cookie the broker will replay to a third-party site.

**Impact**

An `admin`-scoped API key is equivalent to full account takeover of every administrator plus persistent re-entry. Note that a session-authenticated admin already has these powers, so this is not a privilege escalation within the model — it is a statement that the delta's API-key scope system provides no containment for the `admin` scope, while the finer-grained scopes (`findings:read`, `findings:reveal`, `findings:write`, `exports:read`, `notifications:write`) do. The owner accepted admin-to-admin password resets (`sast/TRACKER.md`, "Admin-to-Admin account changes"), so this is a scope-granularity observation rather than a defect against the accepted model.

**Remediation**

Split `admin` into the operations it currently conflates — `users:write`, `settings:write`, `sources:write`, `script_cookies:write`, `telegram:write` — and add them to `ALLOWED_API_KEY_SCOPES` (`auth_service.py:9-11`) and the frontend scope picker (`frontend/src/pages/SettingsPage.tsx:30-33`). Cheaper interim option: block API keys on `PATCH /users/{user_id}` the way `session_admin` blocks script review, since account takeover is the only irreversible step in the chain.

---

## Checked and clean

**Every delta route carries an authorization dependency.** Exhaustive scan of `Depends(` in `backend/app/api/*.py` (excluding `get_session` / `get_cipher` / `get_app_settings` / `get_auth_service` / `get_jwt_repository` / `_get_source_run_session` / `get_jwt_provider`) shows no delta route with a missing or empty guard. The only unauthenticated routes in the whole app are `GET /health` (`routers.py:67`) and `POST /auth/login` (`routers.py:151`), both pre-existing and intentional. Unauthenticated OpenAPI/docs exposure was accepted by the owner as #31.

**Both `get_optional_user` call sites re-check authorization explicitly.**
- `POST /collector-scripts/{version_id}/approve` (`script_routers.py:117-144`): `user is None` → audited 401; `Role(user.role) != Role.ADMIN or api_key_scopes is not None` → audited 403. Then `get_version` is called with an already-validated admin, so the `session_admin` dependency is not bypassed. `uploader_id == user.id` and `script_digest(version.code) != body.sha256` → 409. The conditional `UPDATE ... WHERE id AND status='draft' AND sha256` at `:134-138` is race-safe, and `code` is immutable after insert (no route mutates it), so the out-of-transaction digest read at `:130` cannot be raced. Covered by `backend/tests/integration/test_collector_script_controls.py`.
- `POST /findings/{finding_id}/reveal` (`routers.py:439-497`): anonymous → audited `password.reveal_denied` 401; non-`ADMIN`/`ANALYST` or API key without `findings:reveal` → audited 403; soft-deleted → audited 409 via `TriageService.reveal_password` (`backend/app/services/triage_service.py:40-52`).

**`require_roles` scope semantics did not regress.** `deps.py:108-120` now accepts a tuple with `any(...)` matching; the pre-delta `scope is None` path already denied API keys (`"*" not in scopes and (scope is None or ...)` → 403), so routes without a `scope=` argument still reject every API key. No route relies on the removed `*` wildcard.

**API-key scope and lifetime enforcement.** `AuthService.verify_api_key_with_scopes` (`auth_service.py:87-99`) checks `expires_at` (tz-normalised), rejects inactive users, and returns the stored scope list; `create_api_key` validates against `ALLOWED_API_KEY_SCOPES` with a non-empty requirement. `request.state.api_key_scopes` is set on every authenticated request (`deps.py:78`, `:81`), so `session_admin` and `_has_admin_config_access` can never see an unset attribute.

**SSE stream content and mid-stream JWT re-validation.** `run_log_events` re-checks expiry, `active`, `jwt_version`, and the `revoked_jwts` digest every poll for JWT callers, and re-checks the role against `{ADMIN, ANALYST}` (`run_logs.py:51-54`, `deps.py:44-47`, `repositories/jwt.py:16-22`). Emitted content is `ProgressCode.format()` with integer-only arguments (`domain/run_logs.py:44-53`), `run_stages.log_excerpt` (all writers produce counts or enum lines: `pipeline/runner.py:313`, `:345`, `:475`, `:556`, `:571`; collectors at `manual_upload.py:94`, `rest_api.py:116`, `scripted.py:147`, `telegram_channel.py:518`, `web_bs4.py:70`), and `safe_failure` class strings. No plaintext password, no source config, no notification body reaches the stream. Client disconnect cancels the generator through Starlette's task group. `stream_run_logs` correctly `rollback()`s the request-scoped session and passes `app.state.session_factory` to the generator, because FastAPI finalises `yield` dependencies before the streaming body is sent.

**Notification endpoints and `0007_notification_reads.py`.** `list_notifications` (`pipeline_routers.py:689-707`) is open to all three roles — the owner explicitly accepted the shared alert feed in `sast/TRACKER.md` ("Notification audience"). Read state is per user: `SqlAlchemyNotificationRepository._is_read` correlates `notification_reads` on `(notification_id, user_id)` (`repositories/sqlalchemy.py:413-417`), `mark_read` inserts with `ON CONFLICT DO NOTHING` on that composite key (`:433-447`), and `mark_all_read` uses `INSERT ... FROM SELECT ... WHERE ~is_read` (`:448-460`). A caller can only ever mutate their own read state — no IDOR. Mutation requires `ADMIN`/`ANALYST` plus the dedicated `notifications:write` scope (`pipeline_routers.py:712`, `:728`); `read_only` correctly gets 403. Every acknowledgement writes an audit row, including the bulk path (`pipeline_routers.py:716-720`, `:735-738`). The composite PK + `ON DELETE CASCADE` FKs in `backend/alembic/versions/0007_notification_reads.py` are correct. All four behaviours are asserted in `backend/tests/integration/test_notification_reads.py`.

**Scripted-collector cookie management is admin-only and secret-free.** `GET/PUT/DELETE /script-cookies` (`pipeline_routers.py:831-892`) all require `require_roles(Role.ADMIN, scope="admin")`. `ScriptCookieOut` exposes only `host`, `cookie_length`, `updated_at` (`pipeline_routers.py:817-820`) — there is no read-back path for cookie values anywhere in the API, and the store itself only returns `CookieSummary` (`script_cookies.py:92-97`). Audit diffs record `host` + `cookie_length` only (`pipeline_routers.py:858-865`, `:883-890`). `host` reaches `normalize_cookie_host` (`script_cookies.py:16-20`), a strict public-domain regex with a 253-char bound — no path traversal, no SSRF target. The `RequestValidationError` handler strips `input` so a submitted cookie is never echoed in a 422 (`backend/app/main.py:56-64`); `test_invalid_script_upload_does_not_echo_submitted_code` covers the analogous script case. CSRF is not applicable: the API is bearer-token only, though the token lives in `localStorage` (`frontend/src/api/client.ts:5-17`) — an XSS concern outside this finding class.

**Telegram interactive login is admin-only and secret-free.** `GET/POST/DELETE /telegram-sessions*` (`pipeline_routers.py:924-1040`) all require `require_roles(Role.ADMIN, scope="admin")`. `TelegramSessionOut` exposes only `name`, `is_default`, `in_use`, `updated_at` (`:895-899`); `TelegramLoginStepOut` adds only `login_id` + `status` (`:914-917`). OTP and 2FA password are never persisted — they live only in the request body and in the in-memory `_PendingLogin` (`telegram_sessions.py:108-118`) with a 300 s TTL and a cap of 8 concurrent (`:144`, `:221-222`, `:255`). `login_id` is `secrets.token_urlsafe(18)` (`:227`), i.e. 144 bits. Error paths return exception class names, never Telegram error text or credentials (`:233-246`, `:300-311`, `:319-327`). Session files are `0600` with atomic `os.replace` (`:346-354`), `validate_session_name` blocks separators, dots, and the reserved `auto` (`:59-66`), and `delete_session` refuses while a worker holds the flock (`:366-378`). `DELETE /telegram-sessions/login/{login_id}` and `/verify` are not bound to the initiating admin — see DA-06's note; both actors are admins and `login_id` is unguessable, so no non-admin reach exists.

**`routers.py` delta.** Users PATCH (`routers.py:307-361`) takes `pg_advisory_xact_lock` then re-reads the actor with `populate_existing` before applying any change, so a concurrent demotion is caught; self-deactivation and self-demotion are refused, and the last-active-admin guard is evaluated against a fresh `list_users()`. `UserOut` is a four-field whitelist (`schemas.py:23-28`) — `password_hash` and `jwt_version` are never serialised. `auth/logout` (`:192-207`) requires `request.state.jwt_claims`, so API keys get 403, and revokes by `token_digest` with an audit row. Login throttling keys on `request.client.host` (`:158`) — the `FORWARDED_ALLOW_IPS` trust assumption is flagged in `sast/architecture-delta.md` §7 item 4 and belongs to the throttle/DoS class, not here. `GET /findings` denies `include_deleted` to `read_only` with 403 (`:391-395`) and `GET /findings/{id}` returns 404 for a soft-deleted row to `read_only` (`:434`); `list_by_account` defaults `include_deleted=False` (`repositories/sqlalchemy.py:213-219`), so `GET /accounts/{id}` never leaks soft-deleted findings to anyone. Exports are `ADMIN`/`ANALYST` + `exports:read`, row-capped, rate-limited, and audited (`:706-766`).

**`pipeline_routers.py` delta — source create/update, run trigger, dry-run, redaction round-trip.** `POST /sources`, `PATCH /sources/{id}`, `POST /sources/{id}/test`, and `POST /sources/{id}/run` all require `require_roles(Role.ADMIN, scope="admin")` (`:438`, `:467`, `:532`, `:550`). `GET /sources` allows `READ_ONLY` but passes `include_config=False`, emptying `config`, `checkpoint`, and `quota_state` (`:338-341`, `:431`), and `_has_admin_config_access` (`:299-305`) additionally requires the `admin` scope for API-key admins — so a `findings:read` key belonging to an admin still sees an empty config. Per-kind key allowlists (`:62-82`) are enforced before any persistence (`:441`, `:498`), and `scripted` sources require an approved version at bind time and again on enable (`:384-400`, `:508-512`). Object IDs are UUIDs, there is no tenancy in this application, and no route accepts a caller-supplied owner field — no IDOR surface.

The `_restore_redacted_config` round-trip (`:325-335`) is sound on adversarial input: a sensitive key whose proposed value is the literal `***REDACTED***` is restored from `previous` **only** when the key exists in `previous`, and is otherwise dropped from the result entirely — a crafted payload cannot set a sensitive key to the sentinel, and cannot read the stored value back, because the only response path is `_serialize_source`, which re-redacts. Nested dicts recurse with the matching `previous` sub-dict. A non-sensitive key sent as the literal string is stored verbatim, which is harmless. `_redact_sensitive_config` (`:308-317`) covers the exact set `{api_id, api_hash, session_path, headers, cookies, authorization}` plus substrings `{secret, password, api_key, token}` at every nesting depth; no allowlisted config key holds a secret inside a list (`exclude_filename_keywords` is a list of filenames; `ScriptBinding` carries `version_id`/`sha256`; `RestSourceConfig` is `url`/`records_path`/`fields` only — `backend/app/collectors/rest_api.py:25-28`), so the "secrets in lists are not redacted" gap is not reachable. Audit diffs use the same redactor (`:417`, `:504-505`), so `GET /audit` cannot be used to recover a stored `api_hash` or `headers`. The forced `include_config=True` at `:460` and `:525` is only reached after the admin + `admin`-scope gate.

**Frontend gates match the API, and no gate is client-only.** `App.tsx:20-31` guards `/settings`, `/audit`, and `/users` with `adminOnly`, and `AppShellLayout.tsx:117` hides the same three nav items — the server-side `require_roles` is authoritative in every case, so a crafted request bypasses nothing. `SettingsPage.tsx` gates the `api-keys`, `script-cookies`, and `telegram-sessions` queries on `isAdmin` (`:47`, `:53`, `:59`) and wraps all three panels in `isAdmin &&` (`:456`, `:505`, `:575`); the script-cookie modal is write-only and only ever renders `host`, `cookie_length`, `updated_at` (`:50-58`, `:509+`). `CollectorScriptsModal.tsx:127-129` hides Approve when `uploader_id === user.id`, mirroring the server check, and renders the uploaded source inside `<Code>` (React-escaped). `SourcesPage.tsx:410-419`, `:445-463`, `:482` gate Create/Edit/Run/Collector-scripts on `isAdmin`; the OathNet upload button is gated on `canTriage` (`:405`), matching the `ADMIN`/`ANALYST` + `findings:write` server gate. `AppShellLayout.tsx:264` and `MarkAllNotificationsButton.tsx:18` gate read-state mutations on `canTriage`, matching `require_roles(ADMIN, ANALYST, scope="notifications:write")`. `RunDetailPage.tsx:293`, `:305` gate Cancel and rerun on `isAdmin`, matching `require_roles(ADMIN, scope="admin")`; the SSE log panel correctly uses `fetch` + `ReadableStream` rather than `EventSource` so the bearer header is sent (`client.ts:136-184`), and no token is placed in a query string anywhere. `AuthContext.tsx:57-70` calls `POST /auth/logout` with `keepalive`, and the 403-for-API-keys branch is unreachable from the UI.

**No route in the delta performs an ownership check it should, beyond DA-03.** Findings, accounts, runs, notifications, sources, collector scripts, script cookies, and Telegram sessions have no per-user ownership model in this single-tenant application; the gates are role-based and the owner has accepted the shared-notification model. `PATCH /notifications/{id}/read` returns the notification body for any `notification_id`, but `GET /notifications` already returns the same content to the same roles, so no additional disclosure. `GET /runs` is readable by `read_only` and exposes `metrics.sample` for dry runs — `domain` + `username` + `password_masked`, built with the same `mask_password` used by `FindingOut.password_masked` (`pipeline/runner.py:493-499`), which `read_only` can already read through `GET /findings`. No escalation.
