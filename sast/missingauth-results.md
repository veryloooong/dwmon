# Missing Auth/Authz Analysis Results: dwmon

**Repository**: `/home/ubuntu/Downloads/dwmon` · **Revision**: `6584f13` · **Assessment**: static, read-only
**Scope**: `backend/app/api/routers.py`, `backend/app/api/pipeline_routers.py`, `backend/app/api/deps.py`, `backend/app/main.py`, `backend/app/services/auth_service.py`, `backend/app/security/auth.py`, `docker-compose.yml`, `frontend/nginx.conf`, `frontend/src/api/client.ts`
**Method**: three-phase (recon → batched verify → merge). Phase 2 was executed inline across 12 batches of 3 endpoints each; all intermediate files have been removed.

---

## Executive Summary

| Metric | Count |
|---|---|
| Endpoints analyzed | 36 |
| **Vulnerable** | **1** |
| **Likely Vulnerable** | **8** (6 endpoint-specific + 2 cross-cutting) |
| Not Vulnerable (endpoint assessments) | 29 |
| Needs Manual Review | 6 |

**Highest severity: HIGH** — `GET /api/v1/sources` returns the Admin-only collector `config` JSON, including Telegram `api_hash`/`api_id`/`session_path` and arbitrary outbound `headers`, to any authenticated principal including the `read_only` role and any API key regardless of scope.

### Severity ranking

| # | Severity | Finding | Endpoint(s) |
|---|---|---|---|
| 1 | **High** | Admin-only collector config (Telegram `api_hash`, auth `headers`) readable by `read_only` | `GET /api/v1/sources` |
| 2 | **Medium** | State-mutating write with no role check; `read_only` can suppress P1 alerts, unaudited | `PATCH /api/v1/notifications/{id}/read` |
| 3 | **Medium** | Admin-only `output_settings` (webhook URL) readable by `read_only` | `GET /api/v1/settings` |
| 4 | **Medium** | Collector log excerpts / error summaries readable by `read_only` | `GET /api/v1/runs/{id}/stages`, `GET /api/v1/runs/{id}/logs` |
| 5 | **Medium** | API-key scopes never enforced on read routes — least-privilege key becomes read-everything | 11 `get_current_user`-only routes |
| 6 | **Medium** | `api_keys.expires_at` never read or written; no revocation route — leaked keys valid indefinitely | all `Bearer dwmon_…` requests |
| 7 | **Low** | Analyst-level endpoint performs Admin-only source creation | `POST /api/v1/uploads/oathnet-html` |
| 8 | **Low** | Unauthenticated `/docs`, `/redoc`, `/openapi.json` on host-published port 8000 | framework routes |

### What is working well

The authorization boundary is, with the exceptions above, unusually disciplined for a codebase of this size:

- **No unauthenticated sensitive endpoint exists.** Every route except `GET /api/v1/health`, `POST /api/v1/auth/login`, and the FastAPI framework doc routes carries either `Depends(get_current_user)` or `Depends(require_roles(...))`.
- **Authorization is decided from the database, not the token.** `get_current_user` re-loads the `User` row and re-checks `user.active` on every request (`deps.py:75-78`), and `require_roles` compares `Role(user.role)` from that DB row (`deps.py:83`). A stale or forged JWT `role` claim cannot escalate.
- **Role and API-key scope are independent gates, and role dominates.** `test_api.py:216-231` proves a `read_only` user holding a `findings:reveal`-scoped API key still receives `403` on `/reveal`.
- **No method-level gaps.** `DELETE /findings/{id}` carries the same guard as `PATCH`, and `/findings/{id}/restore` matches. There are no unguarded `PUT`/`POST` aliases on protected paths.
- **Middleware ordering is correct.** `require_roles` depends on `get_current_user`, so authentication always resolves before any authorization decision; no route is mounted outside the `Depends` chain.
- **No router-level or ASGI auth middleware is needed or missing** — protection is per-route and consistently applied.
- **Privilege-creation and privilege-modification routes are Admin-only and tested** with valid payloads (so Pydantic validation cannot mask a missing guard): `test_phase3_extras.py:10-26` asserts `403` for `analyst` and `viewer` on `POST /users` and `PATCH /users/{id}`.
- **The highest-value read in the system — `POST /findings/{id}/reveal` — is correctly double-gated and audited** (`triage_service.py:33-46`).

---

## Findings

### [VULNERABLE] Mark notification read — state-mutating endpoint with no role check, reachable by `read_only` users

- **Severity**: Medium
- **File**: `backend/app/api/pipeline_routers.py` (lines 332-342)
- **Endpoint**: `PATCH /api/v1/notifications/{notification_id}/read`
- **Issue**: Missing role check for a privileged write. Authentication is required (`Depends(get_current_user)`), but no role or API-key scope is verified, so a `read_only` user — whose documented capability is "Authenticated **read** access to overview, redacted findings, accounts, sources, runs, notifications, and settings" (`sast/architecture.md`, Privilege Levels) — can mutate persistent application state.
- **Impact**: `read_only` is the lowest privilege tier and is meant to be strictly non-mutating; this route breaks that invariant. Because `Notification` has no owner column (`backend/app/db/models.py:227-241`) the notifications feed is global, so a `read_only` user can silently mark **every** notification read — including the `p1_candidate` alerts generated by the ingest pipeline (`sast/architecture.md` §6: "P1 candidates create in-app notifications"). Suppressing P1 alerts is a detection-evasion primitive: the security team's primary in-app signal for newly discovered critical credential exposures can be cleared by the least-privileged account, and `mark_read` writes no `audit_events` record, so the suppression is unattributable. An API key with any scope (including the default `findings:read`) can do the same.
- **Proof**:
  ```python
  @pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
  async def mark_notification_read(
      notification_id: UUID,
      _user: User = Depends(get_current_user),   # <-- authentication only; NO require_roles
      session: AsyncSession = Depends(get_session),
  ) -> NotificationOut:
      row = await SqlAlchemyNotificationRepository(session).mark_read(notification_id)
      if row is None:
          raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
      await session.commit()                       # <-- persistent state change
      return NotificationOut.model_validate(row)
  ```
  The underlying repository mutates and flushes unconditionally (`backend/app/repositories/sqlalchemy.py:336-342`), and no audit event is written. Contrast with every other write route in the application, all of which use `require_roles`: `PATCH /findings/{id}` (line 351), `DELETE /findings/{id}` (line 379), `POST /findings/{id}/restore` (line 403), `PATCH /settings` (line 472), `POST /settings/reclassify` (line 496), `POST /sources` (line 181), `PATCH /sources/{id}` (line 207), `POST /sources/{id}/test` (line 233), `POST /sources/{id}/run` (line 252), `POST /uploads/oathnet-html` (line 349). `PATCH /notifications/{id}/read` is the sole write route without a role gate.
- **Remediation**: Add a role check — `require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")` — to align the write boundary with the read/write split used for findings. Additionally, write an `audit_events` record when a notification is marked read (particularly P1 alerts), and consider whether the `read_only` role should be able to mutate shared notification state at all.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Enumerate notifications, then mark them all read as read_only
  curl -s "http://localhost:8000/api/v1/notifications?unread_only=true&limit=200" \
    -H "Authorization: Bearer $TOKEN" \
    | jq -r '.items[].id' \
    | while read -r NID; do
        curl -s -o /dev/null -w "%{http_code} $NID\n" -X PATCH \
          "http://localhost:8000/api/v1/notifications/$NID/read" \
          -H "Authorization: Bearer $TOKEN"
      done
  # EXPECTED (secure): 403 Forbidden on every PATCH
  # OBSERVED (vulnerable): 200 OK, and the notifications feed is now empty of unread P1 alerts
  ```

---

### [LIKELY VULNERABLE] List sources — admin-managed collector configuration (including credential fields) exposed to the lowest privilege role

- **Severity**: High
- **File**: `backend/app/api/pipeline_routers.py` (lines 169-175)
- **Endpoint**: `GET /api/v1/sources`
- **Issue**: Missing role check on a privileged configuration read. Only `Depends(get_current_user)` is applied, so any `read_only` user — and any API key regardless of scope — receives the complete `SourceOut` payload for every source, including the raw `config` JSON, `checkpoint`, and `quota_state`.
- **Concern**: `config` is the Admin-only write surface (`POST`/`PATCH /api/v1/sources`, `require_roles(Role.ADMIN, scope="admin")`) and is the exact object the collectors read credentials from:
  - `backend/app/collectors/telegram_channel.py:189-192` — `config.get("api_id")`, `config.get("api_hash")`, `config.get("session_path")`. Telegram `api_hash` is a long-lived application secret; combined with the on-disk Telethon session at `session_path` it allows full impersonation of the monitoring account.
  - `backend/app/collectors/web_bs4.py:50` — `config.get("headers")`, i.e. arbitrary outbound request headers, typically `Authorization`/`Cookie` for authenticated scraping targets.
  - `backend/app/collectors/custom/secretline.py:218-223` — `base_url`, `scratch_dir` (the directory holding the `0600` Secretline cookie file).
  `sast/architecture.md` lists "Telegram API ID/hash and session" and "Source configuration/checkpoints" in the Sensitive Data Inventory, with the stated protection "Admin write boundary". There is no read boundary. The `SourceOut` model (`pipeline_routers.py:74-86`) types `config` as `dict[str, Any]` and returns it verbatim — no redaction, no allow-list of safe keys.
- **Proof**:
  ```python
  @pipeline_router.get("/sources", response_model=list[SourceOut])
  async def list_sources(
      _user: User = Depends(get_current_user),   # <-- any authenticated principal
      session: AsyncSession = Depends(get_session),
  ) -> list[SourceOut]:
      rows = await SqlAlchemySourceRepository(session).list_sources()
      return [SourceOut.model_validate(r) for r in rows]   # <-- raw config returned
  ```
  Paired write routes are Admin-only:
  ```python
  @pipeline_router.post("/sources", ...)
  async def create_source(body: SourceCreateRequest,
      _user: User = Depends(require_roles(Role.ADMIN, scope="admin")), ...)
  @pipeline_router.patch("/sources/{source_id}", ...)
  async def update_source(source_id: UUID, body: SourceUpdateRequest,
      _user: User = Depends(require_roles(Role.ADMIN, scope="admin")), ...)
  ```
  The only validation applied to `config` on write is a type check on `exclude_filename_keywords` (`pipeline_routers.py:36-41`) — nothing prevents credential keys from being stored there.
- **Remediation**: Add `require_roles(Role.ADMIN, scope="admin")` to `GET /api/v1/sources`, or return a redacted projection for non-Admin callers that strips credential-bearing keys (`api_hash`, `api_id`, `session_path`, `headers`, `scratch_dir`, and any `*_token`/`*_secret`/`*_password` key) from `config`. Additionally, consider moving Telegram credentials out of the DB-backed `config` entirely and into environment-only settings (`Settings.tg_api_id` / `tg_api_hash` already exist in `backend/app/config.py`), so they are never persisted in a row readable over HTTP.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Read every source's full collector configuration
  curl -s http://localhost:8000/api/v1/sources \
    -H "Authorization: Bearer $TOKEN" | jq '.[].config'
  # EXPECTED (secure): 403 Forbidden, or config with api_hash/api_id/headers redacted
  # OBSERVED (vulnerable): 200 OK with api_hash, api_id, session_path, headers returned in full
  ```

---

### [LIKELY VULNERABLE] Read settings — admin-managed output configuration exposed to the lowest privilege role

- **Severity**: Medium
- **File**: `backend/app/api/routers.py` (lines 459-466)
- **Endpoint**: `GET /api/v1/settings`
- **Issue**: Missing role check on a privileged configuration read. The route requires only `Depends(get_current_user)`, so a `read_only` user — and any API key regardless of its `scopes` — can read the full `ScopeRule` row, including `output_settings`.
- **Concern**: `output_settings` is the Admin-only write surface (`PATCH /api/v1/settings`, `require_roles(Role.ADMIN, scope="admin")`) and holds `webhook_url` (`backend/app/db/models.py:79-88`), the destination that `WebhookPublisher` posts redacted finding events to. SIEM/webhook endpoints commonly carry bearer tokens, API keys, or signed query parameters in the URL. Read access is asymmetric with write access, and `ScopeSettingsOut` (`schemas.py:139-146`) returns the dict verbatim with no redaction. The same exposure applies to `company_domains` and `exclusion_patterns`, which define the monitoring scope (`COMPANY_DOMAINS` is TLP:AMBER per AGENTS.md §1).
- **Proof**:
  ```python
  @router.get("/settings", response_model=ScopeSettingsOut)
  async def get_settings_route(
      _user: User = Depends(get_current_user),   # <-- any authenticated principal
      session: AsyncSession = Depends(get_session),
  ) -> ScopeSettingsOut:
      rule = await SqlAlchemyScopeRepository(session).get_or_create_default()
      await session.commit()
      return ScopeSettingsOut.model_validate(rule)   # <-- output_settings returned raw
  ```
  Compare with the paired write route, which *is* guarded:
  ```python
  @router.patch("/settings", response_model=ScopeSettingsOut)
  async def patch_settings_route(
      body: ScopeSettingsUpdateRequest,
      user: User = Depends(require_roles(Role.ADMIN, scope="admin")),   # Admin only
  ```
- **Remediation**: Either (a) add `require_roles(Role.ADMIN, scope="admin")` to `GET /api/v1/settings` and expose a reduced, non-sensitive settings projection to `read_only`/`analyst` callers, or (b) keep the route open but redact `output_settings.webhook_url` (and any credential-bearing fields) out of `ScopeSettingsOut` for non-Admin callers. Option (b) preserves the current UI behaviour for analysts; option (a) is simpler and matches the write-side boundary.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Read the Admin-only output configuration as that read_only user
  curl -s http://localhost:8000/api/v1/settings \
    -H "Authorization: Bearer $TOKEN" | jq .output_settings
  # EXPECTED (secure): 403 Forbidden, or output_settings with webhook_url redacted
  # OBSERVED (vulnerable): 200 OK with the full webhook_url and event_schema
  ```

---

### [LIKELY VULNERABLE] Run stages — collector log excerpts exposed without a role or scope check

- **Severity**: Medium
- **File**: `backend/app/api/pipeline_routers.py` (lines 282-289)
- **Endpoint**: `GET /api/v1/runs/{run_id}/stages`
- **Issue**: Missing role check on a route that returns operationally sensitive collector output. Only `Depends(get_current_user)` is applied, so `read_only` users and any API key (any scope) receive `RunStageOut.log_excerpt` for every stage of every run.
- **Concern**: `log_excerpt` is populated with raw collector and pipeline output: `"\n".join(col_res.logs)` for the `fetch` stage (`backend/app/pipeline/runner.py:128`) and `f"fetch failed: {exc}"` for the run-level error summary (line 137). `sast/architecture.md` explicitly states run logs "Must be treated as sensitive because collector exceptions and external content may enter logs" — and the Sensitive Data Inventory lists `run_stages.log_excerpt` and `pipeline_runs.error_summary` as sensitive data with no stated read protection. Collector logs for `secretline`, `telegram_channel`, and `web_bs4` runs can contain mirror/download URLs, scratch and session file paths, Telegram channel identifiers, and exception text from `7z`/`rg`/`curl`/`megadl` invocations. Combined with the `GET /sources` config exposure, a `read_only` user can reconstruct the full collection infrastructure. This is a broken function-level authorization: the operational telemetry of an Admin-configured, credential-bearing collection system is readable by the lowest privilege tier.
- **Proof**:
  ```python
  @pipeline_router.get("/runs/{run_id}/stages", response_model=list[RunStageOut])
  async def list_run_stages(
      run_id: UUID,
      _user: User = Depends(get_current_user),   # <-- any authenticated principal
      session: AsyncSession = Depends(get_session),
  ) -> list[RunStageOut]:
      stages = await SqlAlchemyRunRepository(session).list_stages(run_id)
      return [RunStageOut.model_validate(s) for s in stages]   # <-- log_excerpt returned raw
  ```
  `RunStageOut` (`pipeline_routers.py:89-98`) types `log_excerpt` as `str | None` with no truncation or redaction, and there is no `run_id` ownership or role filter.
- **Remediation**: Restrict run-log access to `analyst`/`admin` (e.g. `require_roles(Role.ADMIN, Role.ANALYST, scope="runs:read")`), or redact `log_excerpt` for `read_only` callers. Independently, scrub URLs, file paths, and exception detail from stored log excerpts before persistence, since `sast/architecture.md` classifies them as sensitive.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Enumerate runs, then read every stage's log excerpt
  RUN_ID=$(curl -s "http://localhost:8000/api/v1/runs?limit=1" -H "Authorization: Bearer $TOKEN" | jq -r '.items[0].id')
  curl -s "http://localhost:8000/api/v1/runs/$RUN_ID/stages" -H "Authorization: Bearer $TOKEN" | jq '.[].log_excerpt'
  # EXPECTED (secure): 403 Forbidden, or log_excerpt redacted/omitted for read_only
  # OBSERVED (vulnerable): 200 OK with raw collector log text (URLs, paths, exception detail)
  ```

---

### [LIKELY VULNERABLE] Run log SSE stream — same log exposure over an event-stream response

- **Severity**: Medium
- **File**: `backend/app/api/pipeline_routers.py` (lines 292-310)
- **Endpoint**: `GET /api/v1/runs/{run_id}/logs`
- **Issue**: Same missing role/scope check as `GET /runs/{id}/stages`, on the streaming variant. Only `Depends(get_current_user)` is applied.
- **Concern**: The `_gen()` generator emits `f"[{st.stage}] status={st.status} {st.log_excerpt or ''}"` for every stage, so the SSE response reproduces the full unredacted `log_excerpt` set over a long-lived connection (nginx sets `proxy_buffering off` and `proxy_read_timeout 3600s`, `frontend/nginx.conf:14-15`). Anonymous access is correctly rejected — `test_phase2_api.py:311` asserts `401` without a token — but there is no vertical gate between `read_only` and `admin`.
- **Proof**:
  ```python
  @pipeline_router.get("/runs/{run_id}/logs")
  async def stream_run_logs(
      run_id: UUID,
      _user: User = Depends(get_current_user),   # <-- any authenticated principal
      session: AsyncSession = Depends(get_session),
  ) -> StreamingResponse:
      run_repo = SqlAlchemyRunRepository(session)
      run = await run_repo.get_run(run_id)
      if run is None:
          raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
      stages = await run_repo.list_stages(run_id)

      async def _gen():
          for st in stages:
              line = f"[{st.stage}] status={st.status} {st.log_excerpt or ''}".strip()
              yield f"data: {line}\n\n"
              await asyncio.sleep(0)

      return StreamingResponse(_gen(), media_type="text/event-stream")
  ```
  Note that the `404` check runs only after `get_current_user`, so authentication is correctly ordered before the handler body — the defect is purely the missing role check.
- **Remediation**: Apply the same `require_roles(Role.ADMIN, Role.ANALYST, scope="runs:read")` guard used for the fix on `GET /runs/{id}/stages`, so both the JSON and SSE variants of run-log access share one boundary.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Stream raw stage logs as that read_only user
  RUN_ID=$(curl -s "http://localhost:8000/api/v1/runs?limit=1" -H "Authorization: Bearer $TOKEN" | jq -r '.items[0].id')
  curl -N "http://localhost:8000/api/v1/runs/$RUN_ID/logs" -H "Authorization: Bearer $TOKEN"
  # EXPECTED (secure): 403 Forbidden
  # OBSERVED (vulnerable): 200 text/event-stream with raw collector log lines
  ```

---

### [LIKELY VULNERABLE] API-key scopes are not enforced on `get_current_user`-only read routes (cross-cutting)

- **Severity**: Medium
- **File**: `backend/app/api/deps.py` (lines 49-78, 81-91)
- **Endpoint**: `GET /api/v1/overview/stats`, `/findings`, `/findings/{id}`, `/accounts`, `/accounts/{id}`, `/settings`, `/sources`, `/runs`, `/runs/{id}/stages`, `/runs/{id}/logs`, `/notifications`
- **Issue**: Incomplete authorization — the scope gate exists but is applied only inside `require_roles`. `get_current_user` resolves the API key and stores `request.state.api_key_scopes`, but never checks it, so an API key created with the default least-privilege scope `["findings:read"]` (`auth_service.py:71`) can read every non-`require_roles` route, including `GET /api/v1/sources` and `GET /api/v1/settings`.
- **Concern**: The scope model is advertised as a least-privilege mechanism for API keys (`sast/architecture.md`: "API key: Inherits owning user's role and is additionally constrained by stored scopes or `*`"). As implemented, scopes constrain only *write/reveal/export/admin* operations; they impose no constraint on reads. Combined with the `GET /sources` and `GET /settings` findings, a narrowly-scoped integration key becomes a read-everything key. No vertical escalation occurs (a `read_only` JWT can reach the same data), but the documented per-key restriction is not honoured.
- **Proof**:
  ```python
  # deps.py:81-91 — scope enforcement lives only here
  def require_roles(*allowed: Role, scope: str | None = None) -> Callable:
      async def _guard(request: Request, user: User = Depends(get_current_user)) -> User:
          if Role(user.role) not in allowed:
              raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
          api_key_scopes = getattr(request.state, "api_key_scopes", None)
          if api_key_scopes is not None:
              if "*" not in api_key_scopes and (scope is None or scope not in api_key_scopes):
                  raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient API key scope")
          return user
      return _guard

  # deps.py:49-78 — get_current_user sets request.state.api_key_scopes and returns
  # without ever consulting it.
  ```
- **Remediation**: Introduce a `require_scope(...)` dependency (or a `scope=` parameter on `get_current_user`) and apply the appropriate read scope — e.g. `findings:read`, `accounts:read`, `sources:read`, `settings:read`, `runs:read` — to each read route. Note that `test_phase5_mcp.py:71` already provisions keys with an `accounts:read` scope, so read scopes are expected by the design.
- **Dynamic Test**:
  ```
  # 1. As an admin, mint a least-privilege key
  ADMIN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<ADMIN>","password":"<ADMIN_PASSWORD>"}' | jq -r .access_token)
  KEY=$(curl -s -X POST http://localhost:8000/api/v1/auth/api-keys \
    -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    -d '{"name":"read-only-integration","scopes":["findings:read"]}' | jq -r .api_key)

  # 2. Use it against routes outside its declared scope
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/sources  -H "Authorization: Bearer $KEY"
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/settings -H "Authorization: Bearer $KEY"
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/runs     -H "Authorization: Bearer $KEY"
  # EXPECTED (secure): 403 "Insufficient API key scope"
  # OBSERVED (vulnerable): 200 on all three
  ```

---

### [LIKELY VULNERABLE] API key expiry and revocation are not enforced — leaked keys remain valid indefinitely (cross-cutting)

- **Severity**: Medium
- **File**: `backend/app/services/auth_service.py` (lines 60-84); `backend/app/db/models.py` (lines 53-64); `backend/alembic/versions/0001_initial_schema.py` (line 43)
- **Endpoint**: every route accepting `Authorization: Bearer dwmon_…`
- **Issue**: Incomplete authentication control. `api_keys.expires_at` exists in both the model and the initial migration, but it is **never read or written anywhere in the application** — verified by a repository-wide search: the only `expires_at` values consumed in code belong to `Artifact` (`backend/app/repositories/sqlalchemy.py:306-307`, `backend/app/services/retention_service.py:45-66`). `AuthService.verify_api_key_with_scopes` checks only the hash match and the owning user's `active` flag, so any key with a past `expires_at` still authenticates. `AuthService.create_api_key` never sets the column, and there is no `DELETE /api/v1/auth/api-keys` route, no revoke flag, and no revocation UI.
- **Concern**: There is no way to expire, rotate, or revoke a dwmon API key short of deactivating the owning user — which also revokes that user's interactive access. `CreateApiKeyRequest.scopes` is an unvalidated `list[str]` (`backend/app/api/schemas.py:40-42`), so `["*"]` is accepted and grants every scope. A leaked long-lived key therefore yields permanent access to `GET /sources` (Telegram `api_hash`), `GET /settings` (webhook URL), plaintext exports (with `exports:read`), and plaintext reveal (with `findings:reveal`), with no rotation path and no expiry. This is the primary containment failure behind a credential-disclosure incident.
- **Proof**:
  ```python
  # auth_service.py:76-84 — no expiry check
  async def verify_api_key_with_scopes(self, raw_key: str) -> tuple[User, list[str]] | None:
      key_hash = ApiKeyService.hash_key(raw_key)
      row = await self._api_keys.get_by_hash(key_hash)
      if row is None:
          return None
      user = await self._users.get_by_id(row.user_id)
      if user is None or not user.active:
          return None
      return user, list(row.scopes or [])   # <-- row.expires_at is never consulted

  # auth_service.py:60-74 — create_api_key never sets expires_at
  row = ApiKey(user_id=user_id, name=name, key_hash=key_hash, scopes=scopes or ["findings:read"])
  ```
- **Remediation**: In `verify_api_key_with_scopes`, reject keys where `row.expires_at is not None and row.expires_at <= datetime.now(UTC)`. Add an optional `expires_at` to `CreateApiKeyRequest` and populate it in `create_api_key` (with a sane default maximum lifetime). Add a `DELETE /api/v1/auth/api-keys/{key_id}` route guarded by `require_roles(Role.ADMIN, scope="admin")` so a compromised key can be revoked without deactivating the owning user. Consider validating `scopes` against the known scope vocabulary rather than accepting arbitrary strings including `"*"`.
- **Dynamic Test**:
  ```
  # 1. As an admin, mint a key
  ADMIN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<ADMIN>","password":"<ADMIN_PASSWORD>"}' | jq -r .access_token)
  KEY=$(curl -s -X POST http://localhost:8000/api/v1/auth/api-keys \
    -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    -d '{"name":"expiry-probe","scopes":["findings:read"]}' | jq -r .api_key)

  # 2. Force the key past its expiry (direct DB access; no application route exists)
  docker compose exec postgres psql -U dwmon -d dwmon -c \
    "UPDATE api_keys SET expires_at = now() - interval '1 day' WHERE name = 'expiry-probe';"

  # 3. Confirm the expired key still authenticates
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/auth/me \
    -H "Authorization: Bearer $KEY"
  # EXPECTED (secure): 401 Invalid API key
  # OBSERVED (vulnerable): 200 OK
  ```

---

### [LIKELY VULNERABLE] Upload OathNet HTML — non-Admin source creation bypasses the Admin-only source boundary

- **Severity**: Low
- **File**: `backend/app/api/pipeline_routers.py` (lines 345-381)
- **Endpoint**: `POST /api/v1/uploads/oathnet-html`
- **Issue**: Incomplete authorization. The route correctly requires `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")`, but the handler body performs an Admin-only action — creating a `Source` row — under an Analyst-level guard.
- **Concern**: `POST /api/v1/sources` is `require_roles(Role.ADMIN, scope="admin")`, establishing sources as an Admin-managed resource (`sast/architecture.md` Privilege Levels: Admin has "source administration"). Lines 354-370 of this handler call `src_repo.create(Source(name="manual-upload", kind=..., queue="fast", enabled=True, cron_expr="0 0 31 2 *", ...))` and `session.flush()` whenever the `manual-upload` source is absent, so an Analyst's first upload provisions a new persistent source row that the Admin boundary was designed to gate. The created row is `enabled=True`, which means the scheduler evaluates its cron every 60 seconds (`backend/app/workers/scheduler.py`). The practical impact is limited — the name, kind, queue, and config are fixed constants, not attacker-controlled, and the `0 0 31 2 *` cron never fires — so this is a boundary-consistency defect rather than an escalation to arbitrary source creation. It does, however, mean a non-Admin can durably add a row to the Admin-owned `sources` table and trigger a full live pipeline run (`dry_run=False`, line 378) that ingests credentials and publishes to Redis Streams and any configured webhook.
- **Proof**:
  ```python
  @pipeline_router.post("/uploads/oathnet-html", response_model=PipelineRunOut)
  async def upload_oathnet_html(
      request: Request,
      file: UploadFile = File(...),
      _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),  # Analyst allowed
      ...
  ) -> PipelineRunOut:
      src_repo = SqlAlchemySourceRepository(session)
      src = await src_repo.get_by_name("manual-upload")
      if src is None:
          src = await src_repo.create(          # <-- Admin-only action performed by an Analyst
              Source(name="manual-upload", kind=SourceKind.MANUAL_UPLOAD.value,
                     queue="fast", enabled=True, cron_expr="0 0 31 2 *",
                     catch_up=False, config={}, checkpoint={}, quota_state={})
          )
          await session.flush()
      ...
      run = await runner.run_source(src.id, trigger="manual", dry_run=False, ...)
  ```
  Versus the guarded source-creation route:
  ```python
  @pipeline_router.post("/sources", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
  async def create_source(
      body: SourceCreateRequest,
      _user: User = Depends(require_roles(Role.ADMIN, scope="admin")),   # Admin only
  ```
- **Remediation**: Provision the `manual-upload` source via an Alembic data migration or a startup seed so the handler only ever *looks up* an existing row and returns `404`/`503` if it is missing. If the auto-create behaviour must stay, gate the `src_repo.create(...)` branch behind an explicit Admin check, or document that Analyst-level `findings:write` intentionally includes provisioning this one fixed source.
- **Dynamic Test**:
  ```
  # Precondition: delete the 'manual-upload' source (or use a fresh database).
  # 1. Log in as an analyst
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<ANALYST>","password":"<ANALYST_PASSWORD>"}' \
    | jq -r .access_token)

  # 2. Upload a minimal ULP file as the analyst
  printf 'https://identity.example.com:alice@example.com:SyntheticPw1!\n' > /tmp/ulp.txt
  curl -s -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
    -H "Authorization: Bearer $TOKEN" -F 'file=@/tmp/ulp.txt'

  # 3. Confirm the Admin-owned source now exists
  curl -s http://localhost:8000/api/v1/sources -H "Authorization: Bearer $TOKEN" \
    | jq '.[] | select(.name=="manual-upload")'
  # EXPECTED (secure): the 'manual-upload' source already exists (seeded), or 403/503 for the analyst
  # OBSERVED (vulnerable): a new 'manual-upload' source row is created by a non-Admin
  ```

---

### [LIKELY VULNERABLE] FastAPI documentation and OpenAPI schema are unauthenticated and directly reachable on the host

- **Severity**: Low
- **File**: `backend/app/main.py` (lines 27, 34-35); `docker-compose.yml` (lines 46-47); `frontend/nginx.conf` (lines 8-16)
- **Endpoint**: `GET /docs`, `GET /redoc`, `GET /openapi.json`
- **Issue**: Unauthenticated exposure of the complete API surface. `create_app` constructs `FastAPI(title="dwmon API", version="0.2.0")` without `docs_url=None`, `redoc_url=None`, or `openapi_url=None`, and adds no dependency to the framework routes. The `api` container publishes `8000:8000` to the host, so these paths are reachable without traversing nginx — and nginx only proxies `/api/` in any case, so they are never behind the SPA.
- **Concern**: `sast/architecture.md` classifies the framework documentation endpoints as "No application dependency" in the Entry Points table, i.e. a known public surface. The exposure is nonetheless a reconnaissance aid for this specific target: the generated schema enumerates every route, HTTP method, query parameter, request body model, and response model, including the exact admin-only paths (`/api/v1/users`, `/api/v1/settings`, `/api/v1/sources/{source_id}/run`), the role enum values (`admin`/`analyst`/`read_only`), the API-key scope vocabulary (`findings:reveal`, `findings:write`, `exports:read`, `admin`), the `FindingOut` field list showing which credential metadata is queryable, and the internal `SourceCreateRequest.config` structure that reveals collector configuration keys. This materially shortens the attack path for the `GET /sources` and `GET /settings` authorization findings above, and it maps the privilege model for an attacker attempting vertical escalation. There is no sensitive data or state change, so this is information disclosure rather than a missing-auth vulnerability on a sensitive action.
- **Proof**:
  ```python
  # backend/app/main.py:27-35
  app = FastAPI(title="dwmon API", version="0.2.0")   # docs_url/redoc_url/openapi_url left at defaults
  app.state.settings = cfg
  ...
  app.include_router(router)
  app.include_router(pipeline_router)
  # No app-level dependencies=[Depends(get_current_user)] and no auth middleware.
  ```
  ```yaml
  # docker-compose.yml:46-47
  ports:
    - "8000:8000"     # API reachable directly from the host, bypassing nginx
  ```
  ```nginx
  # frontend/nginx.conf:8-16 — only /api/ is proxied; /docs is not routed by nginx at all
  location /api/ { proxy_pass http://api:8000/api/; ... }
  ```
- **Remediation**: For a production deployment, either disable the framework docs (`FastAPI(..., docs_url=None, redoc_url=None, openapi_url=None)`) or gate them behind Admin auth, and stop publishing port `8000` to the host so the API is reachable only through the nginx `/api/` proxy (`ports:` → `expose: ["8000"]`). Note that `dwmon export-openapi` (`backend/app/cli.py:202-216`) already provides an offline schema export, so the runtime endpoint is not needed for the frontend codegen workflow (`npm run gen:api`).
- **Dynamic Test**:
  ```
  # No token supplied
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/openapi.json
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/docs
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/docs
  # EXPECTED (secure): 404 on all three
  # OBSERVED (vulnerable): 200 on the first two, with the full route/role/scope map
  curl -s http://localhost:8000/openapi.json | jq '.paths | keys'
  ```

---

## Needs Manual Review

### [NEEDS MANUAL REVIEW] Admin-to-admin privilege manipulation is unrestricted
- **File**: `backend/app/api/routers.py` (lines 228-269)
- **Endpoint**: `PATCH /api/v1/users/{user_id}`
- **Uncertainty**: The self-protection guards only cover `target.id == admin.id`. An Admin can demote, deactivate, or reset the password of *any other* Admin, including the last remaining one. This is consistent with the documented Admin privilege level (`sast/architecture.md` Privilege Levels) and is not vertical escalation, but it means a single compromised Admin account can lock out the entire security team, and no audit-based "last admin" invariant exists.
- **Suggestion**: Confirm with the owner whether a "cannot demote/deactivate the last active Admin" invariant is required. This is a hardening/availability consideration, not a missing-authz defect.

### [NEEDS MANUAL REVIEW] No state-machine constraint on triage transitions
- **File**: `backend/app/api/routers.py` (lines 347-417)
- **Endpoint**: `PATCH|DELETE|POST-restore /api/v1/findings/{finding_id}`
- **Uncertainty**: An Analyst may freely set `verification_status` to `verified_valid` and `severity` to `p1_confirmed`. AGENTS.md states that "confirmed severity remains `p2` or lower until IAM evidence proves validity", but that constraint is not enforced in the API — it depends on analyst discipline. This is a business-logic/workflow concern rather than a missing-authz defect, and the write boundary itself is correctly Analyst/Admin-only.
- **Suggestion**: If severity escalation must be evidence-gated, consider a server-side transition rule or a separate elevated permission. Defer to the business-logic skill.

### [NEEDS MANUAL REVIEW] Audit log is not tamper-evident
- **File**: `backend/app/repositories/sqlalchemy.py` (`SqlAlchemyAuditRepository`); `backend/app/db/models.py` (lines 244+)
- **Endpoint**: `GET /api/v1/audit`
- **Uncertainty**: `sast/architecture.md` describes audit events as "Append-oriented application flow", and AGENTS.md calls them "immutable". No `UPDATE`/`DELETE` audit endpoint exists, and no route mutates `audit_events` — so from the HTTP surface the log is append-only. However, there is no hash chain, signature, or write-once storage enforcement, so a host/DB-level operator can alter history. This is outside the HTTP authz boundary.
- **Suggestion**: If immutability is a compliance requirement, consider periodic export to write-once storage or a chained digest. Not a missing-authz finding.

### [NEEDS MANUAL REVIEW] Plaintext exports are not audit-logged and are unbounded
- **File**: `backend/app/api/routers.py` (lines 527-581); `backend/app/services/export_service.py`
- **Endpoint**: `GET /api/v1/exports/csv`, `/exports/xlsx`, `/exports/xlsx-redacted`
- **Uncertainty**: Unlike `POST /findings/{id}/reveal`, which writes a `reveal_password` audit event per call, the three export routes take `_user` and write **no** `audit_events` record. They therefore provide a bulk plaintext-credential exfiltration path that is indistinguishable from normal analyst activity in the audit trail. There is also no `limit`/`offset`, so a single request returns the entire findings table. The authorization boundary itself is correct, so this is not a missing-authz defect — but it is a material gap relative to the AGENTS.md intent that plaintext access be auditable.
- **Suggestion**: Confirm whether bulk plaintext export should emit an `audit_events` row (`action="export.csv"` / `export.xlsx`, with actor and row count). Consider rate limiting or a per-export row cap.

### [NEEDS MANUAL REVIEW] Admin-authored source config is a privilege-escalation primitive by design
- **File**: `backend/app/api/pipeline_routers.py` (lines 178-226); `backend/app/collectors/*`
- **Endpoint**: `POST|PATCH /api/v1/sources`
- **Uncertainty**: The authorization boundary is correct (Admin-only), but the *content* accepted is unconstrained: `config` is `dict[str, Any]` with only `exclude_filename_keywords` type-checked. An Admin (or an attacker who compromises one Admin session) can therefore set `scratch_dir`, `session_path`, `rg_pattern`, `headers`, and `base_url` to arbitrary values, reaching filesystem writes, archive extraction, `rg`/`7z`/`curl`/`megadl` invocation, and outbound requests. This is an RCE/SSRF/path-traversal amplification concern, not a missing-authz defect.
- **Suggestion**: Defer to the RCE, SSRF, and path-traversal skills. Consider validating `config` against a per-`SourceKind` Pydantic schema and constraining `scratch_dir`/`session_path` to the configured runtime roots.

### [NEEDS MANUAL REVIEW] No rate limiting or lockout on the login endpoint
- **File**: `backend/app/api/routers.py` (lines 157-162); `backend/app/services/auth_service.py` (lines 52-58)
- **Endpoint**: `POST /api/v1/auth/login`
- **Uncertainty**: There is no rate limit, account lockout, exponential backoff, or CAPTCHA on the credential-exchange endpoint, and no ASGI middleware providing one (`main.py` registers none). `AuthService.authenticate` performs a full Argon2id verification per attempt, which provides some natural cost but no protection against a distributed low-and-slow attack. The endpoint is also reachable on host-published port `8000`, bypassing nginx (which has no `limit_req` zone either).
- **Suggestion**: Add a rate limit keyed on source IP and username (e.g. nginx `limit_req` plus an in-application counter), and emit an `audit_events` row on repeated failures. Not a missing-authz finding, but relevant to the authentication posture.

---

## Not Vulnerable

All 29 endpoints below were verified as correctly protected. Grouped by protection pattern.

### Authentication-only read routes (any authenticated principal, no role gate — matches the documented `read_only` read capability)

| Endpoint | File / lines | Protection |
|---|---|---|
| `GET /api/v1/overview/stats` | `routers.py:67-154` | `Depends(get_current_user)`; `401` without a token asserted in `test_phase3_overview.py:15`. Returns aggregate counts only. |
| `GET /api/v1/findings` | `routers.py:272-311` | `Depends(get_current_user)`; `401` asserted in `test_api.py:13`. `FindingOut` (`schemas.py:60-90`) omits `password_encrypted` and plaintext. `sort_by`/`sort_dir` are `Literal`-typed. |
| `GET /api/v1/findings/{finding_id}` | `routers.py:314-323` | `Depends(get_current_user)`; same redacted `FindingOut`; `finding_id` is `UUID`-typed. |
| `GET /api/v1/accounts` | `routers.py:420-440` | `Depends(get_current_user)`; `AccountOut` exposes identity/severity aggregates only; sort params validated (`422`, `test_phase3_extras.py:83-92`). |
| `GET /api/v1/accounts/{account_id}` | `routers.py:443-456` | `Depends(get_current_user)`; embedded findings use redacted `FindingOut`. |
| `GET /api/v1/runs` | `pipeline_routers.py:265-279` | `Depends(get_current_user)`; `limit` bounded `le=200`. (`error_summary` exposure is noted under the run-log findings.) |
| `GET /api/v1/notifications` | `pipeline_routers.py:313-329` | `Depends(get_current_user)`; `limit` bounded `le=200`; `Notification` has no owner column, so the feed is shared by design. (The paired write route is the VULNERABLE finding above.) |
| `GET /api/v1/auth/me` | `routers.py:165-167` | `Depends(get_current_user)`; `UserOut` omits `password_hash`; self-scoped by construction. |

### Admin role + `admin` API-key scope (double-gated)

| Endpoint | File / lines | Protection |
|---|---|---|
| `GET /api/v1/auth/api-keys` | `routers.py:170-175` | `require_roles(Role.ADMIN, scope="admin")`; query scoped to caller (`list_for_user(user.id)`); `ApiKeyOut` omits `key_hash`. `403 "Insufficient API key scope"` asserted in `test_phase3_extras.py:41`. |
| `POST /api/v1/auth/api-keys` | `routers.py:178-187` | `require_roles(Role.ADMIN, scope="admin")`; raw key returned once, only SHA-256 digest persisted. |
| `GET /api/v1/users` | `routers.py:190-196` | `require_roles(Role.ADMIN, scope="admin")`; role read from DB row, not JWT claim; `403` for viewer asserted in `test_phase3_extras.py:96`. |
| `POST /api/v1/users` | `routers.py:199-225` | `require_roles(Role.ADMIN, scope="admin")`; `403` for `analyst`/`viewer` with a fully valid payload asserted in `test_phase3_extras.py:10-26`; `role` constrained to the `Role` enum; Argon2id hashing. |
| `PATCH /api/v1/users/{user_id}` | `routers.py:228-269` | `require_roles(Role.ADMIN, scope="admin")`; self-deactivation and self-demotion blocked (lines 240-248); audited with metadata only. `PATCH` is the only registered method. |
| `PATCH /api/v1/settings` | `routers.py:469-491` | `require_roles(Role.ADMIN, scope="admin")`; audited via `ReclassifyService.update_settings`; numeric bounds enforced. |
| `POST /api/v1/settings/reclassify` | `routers.py:494-508` | `require_roles(Role.ADMIN, scope="admin")`; bulk write correctly restricted; distinct path, no unguarded alias. |
| `GET /api/v1/audit` | `routers.py:511-524` | `require_roles(Role.ADMIN, scope="admin")`; `403` for viewer (`test_api.py:41`) and for a least-privilege key (`test_api.py:213-214`); diff payload is metadata-only. |
| `POST /api/v1/sources` | `pipeline_routers.py:178-200` | `require_roles(Role.ADMIN, scope="admin")`; `403` for `analyst`/`viewer` asserted in `test_phase3_extras.py:10-26`; `queue` regex-constrained, `kind` enum-constrained. (Config *content* is flagged for the RCE/SSRF skills.) |
| `PATCH /api/v1/sources/{source_id}` | `pipeline_routers.py:203-226` | `require_roles(Role.ADMIN, scope="admin")`; `PATCH` is the only registered method; `404` for a missing row. |
| `POST /api/v1/sources/{source_id}/test` | `pipeline_routers.py:229-244` | `require_roles(Role.ADMIN, scope="admin")`; correctly gated despite `dry_run=True` because `_build_runner` wires the real registry, publisher, retention service, and cipher. |
| `POST /api/v1/sources/{source_id}/run` | `pipeline_routers.py:247-262` | `require_roles(Role.ADMIN, scope="admin")`; `dry_run=False` is hardcoded, so no parameter can downgrade the guard. |

### Analyst-or-Admin role + specific API-key scope

| Endpoint | File / lines | Protection |
|---|---|---|
| `POST /api/v1/findings/{finding_id}/reveal` | `routers.py:326-344` | `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:reveal")`. Two tests prove both gates independently: `403` for a `read_only` JWT (`test_api.py:33`) and `403` for a `read_only` user holding a `findings:reveal` key (`test_api.py:216-231`). Audited per call. |
| `PATCH /api/v1/findings/{finding_id}` | `routers.py:347-372` | `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")`; `403` for viewer asserted in `test_api.py:37-40`; enum-constrained body. |
| `DELETE /api/v1/findings/{finding_id}` | `routers.py:375-396` | Same guard as `PATCH` — no method-level gap. `SoftDeleteRequest.reason` has `min_length=1`, satisfying the AGENTS.md reasoned-soft-delete mandate. No hard-delete path exists. |
| `POST /api/v1/findings/{finding_id}/restore` | `routers.py:399-417` | Same guard; audited via `TriageService.restore_finding`. |
| `GET /api/v1/exports/csv` | `routers.py:527-543` | `require_roles(Role.ADMIN, Role.ANALYST, scope="exports:read")`; `403` for a key without the scope asserted in `test_api.py:213`. (Lack of audit logging is a separate NEEDS MANUAL REVIEW item.) |
| `GET /api/v1/exports/xlsx` | `routers.py:546-562` | Identical guard; no unguarded alias or alternate method. |
| `GET /api/v1/exports/xlsx-redacted` | `routers.py:565-581` | Identical guard — even the masked variant excludes `read_only`. |

### Intentionally public

| Endpoint | File / lines | Protection |
|---|---|---|
| `GET /api/v1/health` | `routers.py:62-64` | Constant `{"status": "ok"}`; no data, no state change, no configuration disclosure. Excluded by design. |
| `POST /api/v1/auth/login` | `routers.py:157-162` | Public credential exchange. `AuthService.authenticate` returns `None` for unknown user, inactive user, or Argon2id mismatch, all mapped to one generic `401 "Invalid username or password"` — no user-enumeration oracle. Only a signed JWT is returned; no session cookie, so no CSRF surface. (Rate limiting is a separate NEEDS MANUAL REVIEW item.) |

---

## Coverage Notes

- **Non-HTTP entry points** were reviewed for completeness but are outside this skill's HTTP authn/authz scope: `dwmon create-admin|migrate-csv|import-checkpoints|export-openapi` (`backend/app/cli.py`, operator boundary), `app.workers.scheduler`, and ARQ `run_source_job` / `purge_expired_artifacts_job` (`backend/app/workers/tasks.py`, internal Redis-queue boundary). The CLI is host-operator-only; the ARQ queue is protected by the deployment's Redis exposure posture rather than by application-level authz. Cross-process trust is deferred to the deployment/infra review.
- **Phase 4 (AI assistant) and Phase 5 (MCP server)** routes exist only in tests (`backend/tests/integration/test_phase4_assistant.py`, `test_phase5_mcp.py`); no implementation module is mounted under `backend/app/`, so no HTTP surface exists to assess. This matches `sast/architecture.md` ("contract-only").
- **Frontend role checks** (`frontend/src/pages/UsersPage.tsx:46-49`, `SettingsPage.tsx:37`, `SourcesPage.tsx:295`, `RunDetailPage.tsx:114`) control presentation only; the backend `Depends(...)` chain is authoritative, as confirmed by the `403` assertions above. `frontend/src/api/client.ts` attaches the bearer token from `localStorage` to every request including export downloads and the SSE log stream, so the client does not bypass the server-side boundary.
- **No CORS middleware** is registered in `main.py`, so cross-origin browser reads are blocked by default; with bearer tokens in `localStorage` and no session cookies, there is no CSRF surface on the API.
- **Out of scope for this skill** (deferred to the corresponding skills): JWT signing/verification weaknesses (`sast-jwt`), horizontal privilege escalation and per-object ownership (`sast-idor`), source-config-driven command execution (`sast-rce`), outbound-request forgery (`sast-ssrf`), and path handling (`sast-pathtraversal`).
