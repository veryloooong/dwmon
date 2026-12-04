# IDOR Analysis Results: dwmon

**Repository**: `/home/ubuntu/Downloads/dwmon` · **Revision**: `6584f13` · **Scope**: static, read-only source analysis
**Prerequisite**: `sast/architecture.md`

## Executive Summary

- Candidates analyzed: **20** endpoints using user-supplied identifiers or exposing object collections
- Vulnerable: **1**
- Likely Vulnerable: **5**
- Not Vulnerable: **14**
- Needs Manual Review: **1**
- Total findings: **21** (one finding is cross-cutting across 10 routes rather than mapped to a single candidate)

**Highest severity: High** (collector-credential disclosure and unenforced API-key scopes).

### Architectural context that shapes these results

`dwmon` is a single-tenant security-operations workbench. `backend/app/db/models.py` defines
**no ownership column** on `findings`, `accounts`, `sources`, `pipeline_runs`, `run_stages`,
`notifications`, `artifacts`, or `audit_events`; the only owner relation in the schema is
`ApiKey.user_id` (`models.py:57`). Per `sast/architecture.md` ("Privilege Levels"), read-only
users are intended to have authenticated read access to overview, redacted findings, accounts,
sources, runs, notifications, and settings.

Consequently, the absence of a `WHERE user_id = ?` filter on findings or accounts is **not** a
finding — those objects are shared by design and correctly role-gated where they are
sensitive. The genuine object-level authorization gaps are:

1. Objects that carry **per-principal state** (`notifications.read`) but have no owner and no
   check on the mutation path.
2. Objects whose **read boundary is weaker than their write boundary** (source configuration,
   global settings) — the write route requires `require_roles(Role.ADMIN, scope="admin")` while
   the read route requires only authentication.
3. Objects hidden by a **filter that the direct-reference path does not apply**
   (soft-deleted findings).
4. A **per-principal grant mechanism (API-key scopes) that is recorded but never enforced**
   on the majority of object routes.

Mitigating factor across all findings: identifiers are UUIDv4 and therefore not enumerable,
but IDs are disclosed through list endpoints, notifications, the audit log, and exports.

## Findings

### [VULNERABLE] Notification mark-read by ID has no ownership, role, or audit check — Severity: Medium

- **File**: `backend/app/api/pipeline_routers.py` (lines 332-342); `backend/app/repositories/sqlalchemy.py` (lines 336-341); `backend/app/db/models.py` (lines 227-241)
- **Endpoint**: `PATCH /api/v1/notifications/{notification_id}/read`
- **Issue**: `notifications.read` is **per-principal state** — it records that *a* user has
  acknowledged an alert — but the object is fetched by primary key with no owner column and
  no ownership comparison, and the route is protected only by `Depends(get_current_user)`.
  There is no `require_roles(...)` guard, no API-key scope check, and **no `audit_events`
  row is written**, unlike every other mutating endpoint in the API (finding triage, reveal,
  soft delete, restore, user and settings changes all write audit rows). Any authenticated
  principal — including the lowest-privilege `read_only` role, and any API key regardless of
  its granted scopes — can flip the read flag of any other user's notification by ID.
- **Impact**: Silent alert suppression. `NotificationService.notify`
  (`backend/app/services/notification_service.py:16-32`) is the platform's only in-app
  alerting channel for **P1 candidate findings** and **pipeline fetch failures**. A
  read-only user (or a leaked, narrowly scoped API key) can enumerate notification IDs via
  `GET /api/v1/notifications` and mark the entire queue read, hiding P1 credential-exposure
  alerts and pipeline-failure alerts from the analysts and admins who must act on them,
  with no audit trail to attribute the suppression. This also breaks the integrity of the
  unread badge used in the workbench shell (`frontend/src/components/AppShellLayout.tsx:96`).
  Because there is no ownership model at all, the same call also lets one analyst clear
  another analyst's unread queue.
- **Proof**:
  ```python
  # pipeline_routers.py:332-342 — authentication only; no role, no scope, no owner check
  @pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
  async def mark_notification_read(
      notification_id: UUID,
      _user: User = Depends(get_current_user),          # any active user, any API key
      session: AsyncSession = Depends(get_session),
  ) -> NotificationOut:
      row = await SqlAlchemyNotificationRepository(session).mark_read(notification_id)
      if row is None:
          raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
      await session.commit()                              # no audit_events row written
      return NotificationOut.model_validate(row)

  # sqlalchemy.py:336-341 — bare primary-key fetch, then unconditional mutation
  async def mark_read(self, notification_id: UUID) -> Notification | None:
      row = await self._s.get(Notification, notification_id)
      if row is not None:
          row.read = True
          await self._s.flush()
      return row

  # models.py:227-241 — Notification has no user_id / owner column at all
  ```

  Full path: route → `get_current_user` (authentication only) → `mark_read(notification_id)`
  → `session.get(Notification, id)` → `row.read = True` → commit. No authorization decision
  on the specific object exists anywhere in the chain.
- **Remediation**: Introduce per-principal notification state. Add a
  `notification_reads(notification_id, user_id, read_at)` join table (or a `user_id` column
  on `notifications` if each alert is intended for one recipient) and scope both the read
  and the mutation to the caller:
  ```python
  # repository
  async def mark_read(self, notification_id: UUID, user_id: UUID) -> Notification | None:
      stmt = (
          update(NotificationRead)
          .where(NotificationRead.notification_id == notification_id,
                 NotificationRead.user_id == user_id)
      )
      ...
  ```
  Additionally (defence in depth, independent of ownership):
  1. Gate the mutation with `require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")`
     so read-only principals and narrowly scoped API keys cannot mutate alert state.
  2. Write an `audit_events` row (`actor`, `action="notification.read"`, `target_id`) —
     the missing audit record is what makes suppression undetectable today.
  3. Scope `list_notifications` to the caller so IDs of other users' alerts are not disclosed.
- **Dynamic Test**:
  ```
  # 1. As Admin, trigger a P1 notification (or use an existing unread one) and note its id
  curl -s "https://<host>/api/v1/notifications?unread_only=true" \
    -H "Authorization: Bearer <ADMIN_TOKEN>"
  # -> {"items":[{"id":"<NOTIFICATION_ID>","read":false, ...}], ...}

  # 2. As a READ-ONLY user (different principal), enumerate and suppress it
  curl -s "https://<host>/api/v1/notifications" \
    -H "Authorization: Bearer <READONLY_TOKEN>"

  curl -i -X PATCH "https://<host>/api/v1/notifications/<NOTIFICATION_ID>/read" \
    -H "Authorization: Bearer <READONLY_TOKEN>"
  # VULNERABLE if HTTP 200 and body shows "read": true

  # 3. Confirm the alert is now hidden from the admin's unread queue
  curl -s "https://<host>/api/v1/notifications?unread_only=true" \
    -H "Authorization: Bearer <ADMIN_TOKEN>"
  # VULNERABLE if the notification is gone (suppressed by another principal)

  # 4. Confirm no audit trail exists for the suppression
  curl -s "https://<host>/api/v1/audit" -H "Authorization: Bearer <ADMIN_TOKEN>" \
    | grep -i notification
  # VULNERABLE if no "notification.read" event is present
  ```

### [LIKELY VULNERABLE] Source listing returns full collector configuration (may embed third-party credentials) to every authenticated principal — Severity: High

- **File**: `backend/app/api/pipeline_routers.py` (lines 169-175, 74-86); `backend/app/collectors/telegram_channel.py` (lines 189-206); `backend/app/collectors/web_bs4.py` (lines 43-50)
- **Endpoint**: `GET /api/v1/sources`
- **Issue**: `list_sources` is guarded only by `Depends(get_current_user)` and returns the
  **entire** `config` JSON object for every source through `SourceOut`
  (`config: dict[str, Any]`, `checkpoint`, `quota_state`). There is no role gate and no
  API-key scope gate, so a `read_only` user and any API key — including one created with the
  default narrow scope `["findings:read"]` (`auth_service.py:71`) — receive admin-managed
  collector configuration that is explicitly designed to carry secrets and credentials.
- **Concern**: The collector implementations confirm that source config is a credential
  carrier. `telegram_channel.py:189-192` reads `api_id`, `api_hash`, and `session_path` from
  `config` before falling back to environment variables, and `web_bs4.py:50` reads an
  arbitrary `headers` mapping, which in practice holds `Cookie` / `Authorization` values for
  authenticated collection targets. `sast/architecture.md` lists Telegram API ID/hash and
  session paths under the sensitive-data inventory, and the trust-boundary section states
  that "Admin configuration to collectors" controls URLs, headers, paths, and Telegram
  parameters. Disclosing that configuration to the least-privileged principal (or to a
  leaked, narrowly scoped API key) collapses the admin write boundary that protects the
  collector tier and hands an attacker the material needed to hijack the Telegram MTProto
  session or replay authenticated collection requests.
- **Proof**:
  ```python
  # pipeline_routers.py:169-175 — authentication only, full config returned
  @pipeline_router.get("/sources", response_model=list[SourceOut])
  async def list_sources(
      _user: User = Depends(get_current_user),      # read_only qualifies; scopes ignored
      session: AsyncSession = Depends(get_session),
  ) -> list[SourceOut]:
      rows = await SqlAlchemySourceRepository(session).list_sources()
      return [SourceOut.model_validate(r) for r in rows]

  # pipeline_routers.py:74-86 — the response model serialises config verbatim
  class SourceOut(BaseModel):
      ...
      config: dict[str, Any]
      checkpoint: dict[str, Any]
      quota_state: dict[str, Any]

  # telegram_channel.py:189-192 — config is the first source of Telegram credentials
  api_id_raw = config.get("api_id") or settings.tg_api_id or os.environ.get("TG_API_ID")
  api_hash = str(config.get("api_hash") or settings.tg_api_hash or ...)
  ```

  Full path: route → `get_current_user` (authentication only; `request.state.api_key_scopes`
  is recorded at `deps.py:65` but never read on this route) → `list_sources()` → full
  `SourceOut` including `config`.
- **Remediation**: Split the response by privilege.
  1. Introduce a redacted `SourceSummaryOut` that omits `config`/`checkpoint`/`quota_state`
     (or strips known-sensitive keys: `api_id`, `api_hash`, `session_path`, `headers`,
     `cookies`, anything matching `*token*`/`*secret*`/`*password*`) and use it for
     non-admin callers.
  2. Gate the full-config response behind
     `require_roles(Role.ADMIN, scope="admin")`, matching the `POST`/`PATCH /sources` routes.
  3. Longer term, stop persisting credentials in `sources.config`; move `api_id`/`api_hash`
     and collection headers to encrypted settings or environment injection.
- **Dynamic Test**:
  ```
  # As a READ-ONLY user, list sources
  curl -s https://<host>/api/v1/sources -H "Authorization: Bearer <READONLY_TOKEN>"
  # VULNERABLE if any item's "config" contains api_id / api_hash / session_path / headers

  # Same check with a narrowly scoped API key (default scope findings:read)
  curl -s https://<host>/api/v1/sources -H "Authorization: Bearer <API_KEY_findings_read>"
  # VULNERABLE if the full config is returned despite the key having no admin scope
  ```

### [LIKELY VULNERABLE] Cross-cutting: API-key scopes are recorded but never enforced on object endpoints — Severity: High

- **File**: `backend/app/api/deps.py` (lines 49-91); affected routes: `routers.py:314, 272, 443, 459` and `pipeline_routers.py:169, 265, 282, 292, 313`
- **Endpoint**: every route whose only dependency is `Depends(get_current_user)` —
  `GET /findings`, `GET /findings/{finding_id}`, `GET /accounts`, `GET /accounts/{account_id}`,
  `GET /settings`, `GET /sources`, `GET /runs`, `GET /runs/{run_id}/stages`,
  `GET /runs/{run_id}/logs`, `GET /notifications`
- **Issue**: `get_current_user` stores the resolved API-key scopes on
  `request.state.api_key_scopes` (`deps.py:65`), but only `require_roles` ever reads that
  value (`deps.py:85-88`). Routes that depend on `get_current_user` alone therefore accept
  **any** valid API key regardless of its granted scopes, and apply no role check at all.
  API keys are created with a deliberately narrow default scope
  (`auth_service.py:71`: `scopes or ["findings:read"]`), so a key intended to grant only
  finding reads also grants object-level reads of accounts, run logs, global settings
  (webhook URL), all source configurations (collector credentials), and notifications —
  and, via the notification mark-read route, a state mutation.
- **Concern**: The scope list is the platform's only per-principal grant mechanism for
  non-human callers, and it is advisory rather than enforced on the majority of objects.
  A leaked or over-issued integration key therefore escalates from "read findings" to
  "read the entire collector and SIEM configuration", which is the object-level
  authorization failure this assessment is looking for. Note this is a scope/function-level
  enforcement gap that overlaps with `sast-missingauth`; it is reported here because the
  practical effect is unauthorised access to specific objects by identifier.
- **Proof**:
  ```python
  # deps.py:60-68 — scopes are resolved and stored...
  if token.startswith("dwmon_"):
      resolved = await auth_svc.verify_api_key_with_scopes(token)
      ...
      request.state.api_key_scopes = set(scopes)

  # deps.py:85-88 — ...but only require_roles ever consults them
  api_key_scopes = getattr(request.state, "api_key_scopes", None)
  if api_key_scopes is not None:
      if "*" not in api_key_scopes and (scope is None or scope not in api_key_scopes):
          raise HTTPException(status_code=403, detail="Insufficient API key scope")

  # e.g. routers.py:314-319 — object route with no require_roles and no scope argument
  async def get_finding(finding_id: UUID, _user: User = Depends(get_current_user), ...)
  ```
- **Remediation**: Make scope enforcement mandatory rather than opt-in. Replace bare
  `Depends(get_current_user)` on object routes with a dependency that asserts a minimum
  scope, e.g. `Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope="findings:read"))`,
  and fail closed when a route declares no scope but the caller is an API key. Also
  validate that `ApiKey.expires_at` is honoured — `verify_api_key_with_scopes`
  (`auth_service.py:76-84`) never checks it, so an expired key continues to authenticate.
- **Dynamic Test**:
  ```
  # Create an API key with the narrowest scope
  curl -X POST https://<host>/api/v1/auth/api-keys \
    -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" \
    -d '{"name":"narrow","scopes":["findings:read"]}'
  # -> {"api_key":"dwmon_..."}

  # Use it against objects outside its grant
  curl -i https://<host>/api/v1/settings  -H "Authorization: Bearer <API_KEY>"
  curl -i https://<host>/api/v1/sources   -H "Authorization: Bearer <API_KEY>"
  curl -i https://<host>/api/v1/runs/<RUN_ID>/logs -H "Authorization: Bearer <API_KEY>"
  # VULNERABLE if any returns HTTP 200 instead of 403 "Insufficient API key scope"
  ```

### [LIKELY VULNERABLE] Settings read discloses the SIEM webhook destination to every authenticated principal — Severity: Medium

- **File**: `backend/app/api/routers.py` (lines 459-466); `backend/app/api/schemas.py` (lines 139-147); `backend/app/db/models.py` (lines 79-88)
- **Endpoint**: `GET /api/v1/settings`
- **Issue**: `get_settings_route` is guarded only by `Depends(get_current_user)` and returns
  `ScopeSettingsOut`, whose `output_settings: dict[str, Any]` field is serialised verbatim —
  including `webhook_url`, the admin-configured SIEM/webhook destination
  (`models.py:79-88` default: `{"redis_streams_enabled", "webhook_enabled", "webhook_url",
  "event_schema"}`). No role gate and no API-key scope gate are applied, although the
  corresponding write route correctly requires `require_roles(Role.ADMIN, scope="admin")`.
- **Concern**: The read path is materially less protected than the write path for the same
  object. `sast/architecture.md` places the webhook URL under the sensitive-data inventory
  with an "Admin write boundary" and notes that the destination receives redacted
  finding-derived events. A `read_only` user or a leaked narrowly scoped API key learns the
  internal SIEM ingestion endpoint (a credential-stuffing / event-injection target and a
  network-topology disclosure) as well as `company_domains` and `exclusion_patterns`, which
  reveal the exact monitoring scope an attacker would need to evade.
- **Proof**:
  ```python
  # routers.py:459-466 — read is authentication-only
  async def get_settings_route(
      _user: User = Depends(get_current_user),
      session: AsyncSession = Depends(get_session),
  ) -> ScopeSettingsOut:
      rule = await SqlAlchemyScopeRepository(session).get_or_create_default()
      return ScopeSettingsOut.model_validate(rule)

  # routers.py:469-472 — write for the same object is admin + scope gated
  async def patch_settings_route(
      body: ScopeSettingsUpdateRequest,
      user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
  ```

  Full path: route → `get_current_user` (authentication only) → `get_or_create_default()` →
  `ScopeSettingsOut` with `output_settings` including `webhook_url`.
- **Remediation**: Return a redacted settings projection to non-admin callers (omit
  `output_settings.webhook_url`, or the whole `output_settings` object) and require
  `require_roles(Role.ADMIN, scope="admin")` for the unredacted view, so read and write
  boundaries match.
- **Dynamic Test**:
  ```
  curl -s https://<host>/api/v1/settings -H "Authorization: Bearer <READONLY_TOKEN>"
  # VULNERABLE if output_settings.webhook_url is present in the response
  ```

### [LIKELY VULNERABLE] Finding detail by ID bypasses the soft-delete visibility control — Severity: Low

- **File**: `backend/app/api/routers.py` (lines 314-323); `backend/app/repositories/sqlalchemy.py` (lines 139-140)
- **Endpoint**: `GET /api/v1/findings/{finding_id}`
- **Issue**: `get_finding` authenticates the caller but performs a bare primary-key lookup
  (`session.get(Finding, finding_id)`). Unlike the collection endpoint, which applies
  `Finding.deleted_at.is_(None)` unless `include_deleted=true` (`sqlalchemy.py:150-151`),
  the detail endpoint has **no soft-delete filter and no object-level authorization**.
  Any authenticated principal — including the lowest-privilege `read_only` role — can
  retrieve a finding that was deliberately removed from triage, together with its
  `password_masked`, `password_length`, `admin_notes`, `delete_reason`, `source_url`,
  `victim_hash`, and `legacy_metadata` (see `FindingOut`, `backend/app/api/schemas.py:60-89`).
- **Concern**: The soft-delete workflow is the platform's only "remove this from the analyst
  view" control (AGENTS.md §1: "Never hard-delete findings. Triage removals set `deleted_at`
  with a required reason"). A direct object reference defeats it for every non-privileged
  principal, and `delete_reason`/`admin_notes` leak analyst commentary that the triage UI
  never shows to read-only users. Impact is bounded because plaintext is not returned and
  IDs are UUIDv4 (not enumerable), but IDs are disclosed through `/findings`, `/notifications`,
  `/audit`, and exports.
- **Proof**:
  ```python
  # routers.py:314-323  — only authentication, no object-level gate
  async def get_finding(finding_id: UUID, _user: User = Depends(get_current_user), ...):
      row = await SqlAlchemyFindingRepository(session).get_by_id(finding_id)

  # sqlalchemy.py:139-140 — no deleted_at filter, no principal filter
  async def get_by_id(self, finding_id: UUID) -> Finding | None:
      return await self._s.get(Finding, finding_id)

  # contrast: sqlalchemy.py:150-151 (collection endpoint enforces the filter)
  if not flt.include_deleted:
      conditions.append(Finding.deleted_at.is_(None))
  ```
- **Remediation**: Add an object-level gate to the detail route. Either filter soft-deleted
  rows unless the caller can triage:
  ```python
  if row is None or (row.deleted_at is not None and not _can_triage(user)):
      raise HTTPException(status_code=404, detail="Finding not found")
  ```
  or add `include_deleted: bool = False` to `get_by_id` and default it to `False` for
  `read_only` callers. If exposing deleted findings to read-only users is intentional,
  document it explicitly and record it in `sast/architecture.md`; today the collection
  endpoint and the detail endpoint disagree.
- **Dynamic Test**:
  ```
  # 1. As an Analyst, soft-delete a finding
  curl -X DELETE https://<host>/api/v1/findings/<FINDING_ID> \
    -H "Authorization: Bearer <ANALYST_TOKEN>" \
    -H "Content-Type: application/json" -d '{"reason":"duplicate"}'

  # 2. Confirm it disappears from the read-only list
  curl -s "https://<host>/api/v1/findings" -H "Authorization: Bearer <READONLY_TOKEN>"

  # 3. Fetch the same object directly by ID as the read-only user.
  #    VULNERABLE if HTTP 200 with deleted_at / delete_reason / admin_notes populated.
  curl -i "https://<host>/api/v1/findings/<FINDING_ID>" \
    -H "Authorization: Bearer <READONLY_TOKEN>"
  ```

### [LIKELY VULNERABLE] `include_deleted=true` exposes soft-deleted findings to read-only principals — Severity: Low

- **File**: `backend/app/api/routers.py` (lines 272-311); `backend/app/repositories/sqlalchemy.py` (lines 146-189)
- **Endpoint**: `GET /api/v1/findings?include_deleted=true`
- **Issue**: Same root cause as the finding-detail candidate above. `include_deleted`
  is an unvalidated query parameter accepted from any authenticated principal
  (`_user: User = Depends(get_current_user)`, no `require_roles`, no API-key scope check).
  When set, the repository omits the `Finding.deleted_at.is_(None)` condition
  (`sqlalchemy.py:150-151`) and returns every soft-deleted finding — including
  `password_masked`, `password_length`, `admin_notes`, `delete_reason`, `source_url`,
  `victim_hash`, and `legacy_metadata` — to the lowest-privilege `read_only` role.
- **Concern**: Soft delete is the only "remove from the analyst view" control in the
  platform, and the triage UI never surfaces deleted rows to read-only users. The query
  parameter turns that control into an opt-out for the least-privileged principal, and it
  is also a bulk enumeration primitive that hands an attacker the exact UUIDs needed for
  the finding-detail bypass. Soft-deleted rows are typically the ones an analyst judged
  sensitive enough to suppress (false positives, duplicates, out-of-scope records), so
  the disclosure is more likely to matter than for ordinary rows.
- **Proof**:
  ```python
  # routers.py:272-311 — include_deleted accepted from any authenticated principal
  async def list_findings(
      ...
      include_deleted: bool = False,
      ...
      _user: User = Depends(get_current_user),   # read_only qualifies
  ) -> PaginatedFindingsOut:
      flt = FindingFilter(..., include_deleted=include_deleted, ...)

  # sqlalchemy.py:150-151 — filter is only applied when the caller opts out
  if not flt.include_deleted:
      conditions.append(Finding.deleted_at.is_(None))
  ```
- **Remediation**: Gate the flag on the triage capability rather than on authentication:
  ```python
  user: User = Depends(get_current_user),
  ...
  if include_deleted and Role(user.role) not in (Role.ADMIN, Role.ANALYST):
      raise HTTPException(status_code=403, detail="Insufficient permissions")
  ```
  and apply the same rule to `GET /findings/{finding_id}` so the collection and detail
  endpoints agree.
- **Dynamic Test**:
  ```
  # 1. As an Analyst, soft-delete a finding
  curl -X DELETE https://<host>/api/v1/findings/<FINDING_ID> \
    -H "Authorization: Bearer <ANALYST_TOKEN>" \
    -H "Content-Type: application/json" -d '{"reason":"out of scope"}'

  # 2. As a READ-ONLY user, request the deleted rows
  curl -s "https://<host>/api/v1/findings?include_deleted=true" \
    -H "Authorization: Bearer <READONLY_TOKEN>"
  # VULNERABLE if the deleted finding appears with delete_reason / admin_notes populated
  ```

### [NEEDS MANUAL REVIEW] Notification listing is unscoped and exposes per-principal alert state — Severity: Low

- **File**: `backend/app/api/pipeline_routers.py` (lines 313-329); `backend/app/repositories/sqlalchemy.py` (lines 322-334)
- **Endpoint**: `GET /api/v1/notifications`
- **Uncertainty**: `sast/architecture.md` lists notifications among the resources a read-only
  user may read, so global visibility may be intentional. However, the objects returned carry
  per-principal state (`read`) with no owner column, and the list is the enumeration source
  that makes the mark-read IDOR trivially exploitable. It also discloses
  `title`/`body` values that embed credential metadata — `runner.py:309-315` writes
  `title=f"New P1 candidate: {f.username}"` and
  `body=f"Exposed plaintext on {f.domain} ({f.source_label})"`, while `runner.py:138-143`
  writes raw collector exception text (`body=str(exc)`), which `sast/architecture.md`
  classifies as sensitive because external content and configuration may enter logs.
  Static analysis cannot determine whether cross-user notification visibility is an
  accepted product decision.
- **Suggestion**: Confirm with the owner whether notifications are per-recipient or
  broadcast. If per-recipient, add a `user_id` (or read-state join table) and scope
  `list_notifications` to the caller; this simultaneously removes the enumeration primitive
  for the mark-read finding. If broadcast is intentional, at minimum sanitise
  `body=str(exc)` before persisting and document the exposure.

### [NOT VULNERABLE] Password reveal by finding ID

- **File**: `backend/app/api/routers.py` (lines 326-344); `backend/app/services/triage_service.py` (lines 33-46)
- **Endpoint**: `POST /api/v1/findings/{finding_id}/reveal`
- **Protection**: Findings are a shared, single-tenant corpus with no owner, so there is no
  horizontal boundary to cross. The route is gated by
  `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:reveal")`, which enforces both the
  DB role and the API-key scope, and `TriageService.reveal_password` writes an immutable
  `audit_events` row (`actor`, `action="reveal_password"`, `target_id=finding.id`) before
  returning plaintext — matching the AGENTS.md §1 requirement that every reveal is audited.
  Residual note (not IDOR): `reveal_password` also does not check `deleted_at`, so an
  Analyst/Admin can reveal the plaintext of a soft-deleted finding. That is consistent with
  the restore workflow and is role-gated plus audited, so it is a design question rather
  than an object-reference flaw.

### [NOT VULNERABLE] Finding triage update by ID

- **File**: `backend/app/api/routers.py` (lines 347-372); `backend/app/services/triage_service.py` (lines 48-83)
- **Endpoint**: `PATCH /api/v1/findings/{finding_id}`
- **Protection**: Gated by `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")`
  (role + API-key scope). The object is a shared corpus item, so any Analyst editing any
  finding is the intended collaborative triage model. Every mutation writes an
  `audit_events` row with a from/to diff (`triage_service.py:71-82`), so cross-analyst
  modification is attributable.

### [NOT VULNERABLE] Finding soft delete by ID

- **File**: `backend/app/api/routers.py` (lines 375-396); `backend/app/services/triage_service.py` (lines 85-103)
- **Endpoint**: `DELETE /api/v1/findings/{finding_id}`
- **Protection**: `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")` enforces
  role and API-key scope. A non-empty `reason` is mandatory (`SoftDeleteRequest`,
  `schemas.py:110-111`, plus the `ValueError` guard in `triage_service.py:86-88`), the
  operation is a soft delete (never a hard delete), and an `audit_events` row records the
  actor, target, and reason. Findings have no owner, so there is no horizontal boundary.

### [NOT VULNERABLE] Finding restore by ID

- **File**: `backend/app/api/routers.py` (lines 399-417); `backend/app/services/triage_service.py` (lines 105-121)
- **Endpoint**: `POST /api/v1/findings/{finding_id}/restore`
- **Protection**: Same `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")` gate;
  audited with `action="restore_finding"` and the previous delete reason. Shared object,
  no ownership model.

### [NOT VULNERABLE] Account detail by ID

- **File**: `backend/app/api/routers.py` (lines 443-456); `backend/app/repositories/sqlalchemy.py` (lines 89-90, 191-196)
- **Endpoint**: `GET /api/v1/accounts/{account_id}`
- **Protection**: `Depends(get_current_user)` for authentication; accounts are a shared
  single-tenant corpus with no owner, and `sast/architecture.md` grants read-only users
  authenticated read access to accounts by design. Unlike the finding-detail candidate, the
  associated findings are fetched through `list_by_account(account_id, include_deleted=False)`,
  which *does* apply the `deleted_at IS NULL` filter, so soft-deleted findings are not leaked
  through this path. No object-level boundary is being crossed.

### [NOT VULNERABLE] Run stages by run ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 282-289); `backend/app/repositories/sqlalchemy.py` (lines 286-290)
- **Endpoint**: `GET /api/v1/runs/{run_id}/stages`
- **Protection**: Pipeline runs are shared operational telemetry with no owner;
  `sast/architecture.md` grants read-only users authenticated access to runs by design.
  No per-principal boundary exists to cross.

### [NOT VULNERABLE] Run log stream by run ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 292-310)
- **Endpoint**: `GET /api/v1/runs/{run_id}/logs`
- **Protection**: Authenticated via `Depends(get_current_user)`; the run's existence is
  verified before streaming (404 otherwise). Runs are shared by design. Residual note
  (sensitive-data exposure, not IDOR): `log_excerpt` may contain collector exception text
  and external content, and `sast/architecture.md` flags run logs as sensitive — a
  read-only principal can read them. That is an information-disclosure hardening item, not
  an object-reference flaw.

### [NOT VULNERABLE] API key listing

- **File**: `backend/app/api/routers.py` (lines 170-175); `backend/app/repositories/sqlalchemy.py` (lines 57-59)
- **Endpoint**: `GET /api/v1/auth/api-keys`
- **Protection**: Correctly scoped — this is the one object in the schema with an owner
  (`ApiKey.user_id`, `models.py:57`) and the query filters on it:
  `select(ApiKey).where(ApiKey.user_id == user_id)`. The `user.id` used is the
  authenticated principal's own ID taken from the validated JWT/API key, never from the
  request, so an attacker cannot substitute another user's ID. The response model
  `ApiKeyOut` (`schemas.py:52-57`) also omits `key_hash`. Additionally gated by
  `require_roles(Role.ADMIN, scope="admin")`. This is the textbook scoped-query pattern.

### [NOT VULNERABLE] User update by ID

- **File**: `backend/app/api/routers.py` (lines 228-269)
- **Endpoint**: `PATCH /api/v1/users/{user_id}`
- **Protection**: Admin-only (`require_roles(Role.ADMIN, scope="admin")`), so reaching
  another user's record is a vertical-privilege question rather than horizontal IDOR.
  The route also implements self-protection (`target.id == admin.id` blocks
  self-deactivation and self-demotion, lines 240-248) and writes a `user.updated`
  audit event with a role/active/password-reset diff. An admin managing other users is
  the intended function.

### [NOT VULNERABLE] Source update by ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 203-226); `backend/app/repositories/sqlalchemy.py` (lines 229-230)
- **Endpoint**: `PATCH /api/v1/sources/{source_id}`
- **Protection**: Admin-only via `require_roles(Role.ADMIN, scope="admin")`; sources are
  global platform configuration with no owner, so an admin editing any source is the
  intended function. Note (not IDOR): the update path writes no `audit_events` row,
  unlike settings and user changes — a source-configuration audit gap, and source
  configuration controls collector URLs/headers/paths (SSRF and command-execution surface),
  so this is worth hardening, but it is not an object-reference flaw.

### [NOT VULNERABLE] Source dry run by ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 229-244)
- **Endpoint**: `POST /api/v1/sources/{source_id}/test`
- **Protection**: Admin-only (`require_roles(Role.ADMIN, scope="admin")`). The identifier
  selects which globally owned source to exercise; no per-principal boundary exists.
  The `LookupError` → 404 mapping correctly avoids leaking whether an ID exists beyond
  the standard not-found response.

### [NOT VULNERABLE] Source manual run by ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 247-262)
- **Endpoint**: `POST /api/v1/sources/{source_id}/run`
- **Protection**: Admin-only (`require_roles(Role.ADMIN, scope="admin")`); executes a
  full pipeline run for a globally owned source. No horizontal boundary to cross.

### [NOT VULNERABLE] Run listing filtered by source ID

- **File**: `backend/app/api/pipeline_routers.py` (lines 265-279); `backend/app/repositories/sqlalchemy.py` (lines 267-279)
- **Endpoint**: `GET /api/v1/runs?source_id=<uuid>`
- **Protection**: The `source_id` filter is applied as a parameterised SQLAlchemy `where`
  clause over globally shared run telemetry; runs have no owner and read-only access to
  runs is documented in `sast/architecture.md`. No per-principal boundary is crossed.

### [NOT VULNERABLE] Audit event listing

- **File**: `backend/app/api/routers.py` (lines 511-524); `backend/app/repositories/sqlalchemy.py` (lines 217-222)
- **Endpoint**: `GET /api/v1/audit`
- **Protection**: Admin-only (`require_roles(Role.ADMIN, scope="admin")`), consistent with
  the audit log being a global administrative record rather than a per-user resource.
  `AuditEventOut` (`schemas.py:161-169`) exposes actor/action/target/diff, which is the
  intended admin view.

## Coverage Notes

- All 35 FastAPI route decorators in the repository were enumerated (`backend/app/api/routers.py`: 24,
  `backend/app/api/pipeline_routers.py`: 11); the 20 candidates above are the ones that reference an
  object by identifier or expose an object collection. The remaining 15 routes take no object
  identifier: `/health`, `/overview/stats`, `/auth/login`, `/auth/me`, `POST /auth/api-keys`,
  `GET /users`, `POST /users`, `PATCH /settings`, `POST /settings/reclassify`, the three
  `/exports/*` routes, `POST /sources`, and `POST /uploads/oathnet-html`.
- Phase 4 (BYOK AI assistant) and Phase 5 (MCP server) are contract-only: no route or
  module is mounted (`backend/app/main.py` includes only `router` and `pipeline_router`),
  and the corresponding tests are marked `pytest.mark.phase4` / `phase5`. No MCP tool
  surface was available for IDOR analysis.
- No artifact download or file-serving endpoint exists, so there is no file-by-identifier
  IDOR surface. Uploaded filenames are sanitised before use as a storage path
  (`retention_service.py:42`, allowlist + `Path(...).name`).
- Identifiers are UUIDv4 across all objects, which prevents sequential enumeration; IDs are
  nonetheless disclosed by list endpoints, notifications, the audit log, and exports.
