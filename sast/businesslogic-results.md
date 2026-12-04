# Business Logic Analysis Results: dwmon

## Executive Summary

- Scenarios analyzed: 20
- Exploitable: 17
- Likely Exploitable: 3
- Needs Manual Review: 0
- Not Exploitable: 0

Assessment scope: static, read-only review of revision `6584f13` against `sast/architecture.md`. No production code was modified, no collectors were run, no external services were contacted, and no `.env`, session, or runtime artifact contents were inspected. All findings are derived from source reading; each carries a dynamic test plan for confirmation on a live instance.

### Severity Assessment

Business-logic severity is assigned from the impact on the platform's core mission (detecting exposed company credentials), on the confidentiality of leaked plaintext passwords, and on the integrity of the audit trail.

| Finding | Classification | Severity |
|---|---|---|
| Ephemeral Fernet key fallback silently destroys credential decryptability | Exploitable | **High** — Irreversible loss of all stored plaintext credentials; reveal and both plaintext exports fail platform-wide |
| Bulk plaintext credential export with no audit trail | Exploitable | **High** — Untraceable bulk exfiltration of every plaintext password; violates the AGENTS.md audit requirement |
| Manual upload injects fabricated findings and P1 alerts with no audit trail or size limit | Exploitable | **High** — Analyst can manufacture P1 alerts and SIEM events with no attribution; unbounded memory DoS |
| API keys cannot be revoked or expired, and accept arbitrary scopes | Exploitable | **High** — Leaked key is permanently valid; `*` scope grants unrevocable admin |
| Severity / verification-status cross-field rules are unenforced | Exploitable | **Medium** — Fabricated `p1_confirmed` corrupts triage prioritisation |
| False-positive and verified-invalid findings are exported as live plaintext credentials | Exploitable | **Medium** — Known-bad credentials delivered to downstream IR/IAM consumers |
| Soft-deleted findings remain revealable, listable, and counted | Exploitable | **Medium** — Triage removal provides no confidentiality; read-only users can enumerate removed findings |
| Admin-configured `company_domains` is ignored by severity classification and by Telegram/Secretline scope filters | Exploitable | **High** — Silent monitoring blind spot for any newly scoped domain; de-scoping does not stop collection |
| Cron schedule is not enforced for `web_bs4` sources | Exploitable | **Medium** — ~24x request amplification against the configured target; defeats fast/heavy staggering |
| Cron expressions are never validated server-side | Exploitable | **Medium** — Invalid cron silently disables a source; `* * * * *` on the heavy queue exhausts workers |
| No failure isolation between pipeline stages — one bad observation or webhook failure discards the whole run | Exploitable | **High** — A single malformed dump line or SIEM 5xx permanently blocks collection for a source |
| Admin exclusion patterns are unvalidated regexes applied to untrusted content | Exploitable | **Medium** — One admin typo takes collection offline for every source; ReDoS from dump content |
| Quota guard and 429/403 circuit breaker are dead code; `quota_alerts` can never fire | Exploitable | **Medium** — Documented quota/circuit-breaker control absent; HIBP 429s silently corrupt `hibp_pwned_count` |
| Secretline dry run registers external accounts, and transient download failures permanently skip files | Exploitable | **Medium** — Violates the passive-collection constraint; transient errors cause permanent monitoring gaps |
| Notification read-state is global and writable by any authenticated user | Exploitable | **Medium** — Any principal, including read-only, can suppress P1 alerts for the whole team with no audit record |
| No last-admin protection and no non-empty scope validation | Exploitable | **Medium** — Zero-admin lockout; empty `company_domains` silently disables all P1 detection |
| Source-kind enum and collector registry disagree | Exploitable | **Low** — Secretline unconfigurable via API/UI; `rest_api`/`telegram_bot` creatable but permanently unrunnable |
| No concurrency guard on runs of the same source | Likely Exploitable | **Medium** — Checkpoint lost updates, account-counter drift, IntegrityError 500s that discard whole runs |
| Permanently failing sources retry forever with no backoff and flood notifications | Likely Exploitable | **Medium** — Unbounded notification/run growth buries genuine P1 alerts; worker-slot starvation |
| Artifact retention collides on content hash and does not react to policy changes | Likely Exploitable | **Low** — Shared storage path deleted early; TTL reductions not retroactive; purge tied to one worker |

Highest severity: **High** (7 findings).

## Findings

### Exploitable

### [EXPLOITABLE] Ephemeral Fernet key fallback silently destroys credential decryptability
- **Category**: Configuration / data-integrity business rule
- **File**: `backend/app/config.py` (lines 12, 21-25); `backend/app/main.py` (line 31); `backend/app/workers/tasks.py` (line 49); `docker-compose.yml` (`api`, `scheduler`, `worker-fast`, `worker-heavy` env blocks)
- **Endpoint**: `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`
- **Business Rule Violated**: A credential store must never accept writes it cannot later read. The application must fail closed when the encryption key is absent rather than silently substituting an ephemeral one.
- **Issue**: `Settings.resolved_encryption_key()` returns `Fernet.generate_key()` when `DWMON_ENCRYPTION_KEY` is blank. `docker-compose.yml` sets `DWMON_ENCRYPTION_KEY: ${DWMON_ENCRYPTION_KEY:-}` for all four backend services, so an unset variable yields an empty string rather than a startup error. `get_settings()` is `lru_cache`d per process, so `api`, `scheduler`, `worker-fast`, and `worker-heavy` each derive a *different* random key, and a restart derives a new one again. There is no startup assertion, no warning log, and no key-fingerprint check.
- **Impact**: Credentials ingested by a worker are encrypted under a key the API does not hold, so `reveal` and both plaintext exports raise `ValueError("Failed to decrypt password payload")` and return HTTP 500 for every finding. On any container restart, all previously stored `password_encrypted` values and all retained encrypted artifacts become permanently unrecoverable — an irreversible loss of the platform's primary asset. Retained artifacts encrypted by one worker cannot be decrypted by another. The failure surfaces only at read time, long after the writes have been committed.
- **Proof**:
  ```python
  # backend/app/config.py
  dwmon_encryption_key: str = ""

  def resolved_encryption_key(self) -> str:
      if self.dwmon_encryption_key.strip():
          return self.dwmon_encryption_key.strip()
      # Fallback ephemeral dev key if unset in non-prod; prod must set DWMON_ENCRYPTION_KEY
      return Fernet.generate_key().decode("utf-8")
  ```
  ```python
  # backend/app/main.py:31  (api process)
  app.state.cipher = FernetPasswordCipher(cfg.resolved_encryption_key())
  # backend/app/workers/tasks.py:49  (worker process — separate key)
  ctx["cipher"] = FernetPasswordCipher(cfg.resolved_encryption_key())
  ```
  ```python
  # backend/app/security/crypto.py:30-36 — read path raises, does not degrade
  def decrypt(self, ciphertext: bytes | None) -> str:
      if not ciphertext:
          return ""
      try:
          return self._fernet.decrypt(ciphertext).decode("utf-8")
      except InvalidToken as exc:
          raise ValueError("Failed to decrypt password payload") from exc
  ```
  The comment "prod must set DWMON_ENCRYPTION_KEY" is the only control, and it is not enforced anywhere.
- **Remediation**: Remove the ephemeral fallback. Make `DWMON_ENCRYPTION_KEY` a required setting that raises at process start if missing or malformed (a `model_validator` on `Settings`, or an explicit assertion in `create_app`/`startup`). Add a key-fingerprint column or startup check that verifies the configured key can decrypt an existing canary row before accepting traffic. Additionally, drop the `:-` default in `docker-compose.yml` so an unset variable surfaces as a compose error.
- **Dynamic Test**:
  ```
  1. Start the stack with DWMON_ENCRYPTION_KEY unset:
       env -u DWMON_ENCRYPTION_KEY docker compose up -d api worker-fast
  2. Confirm no startup error:
       docker compose logs api | grep -i "encryption\|fernet"   # expect: nothing
  3. Trigger an ingest as admin (any source, or an OathNet upload):
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ADMIN_TOKEN" \
         -F "file=@sample-oathnet.html"
  4. Take a finding id from GET /api/v1/findings and reveal it:
       curl -sS -X POST http://localhost:8000/api/v1/findings/$FID/reveal \
         -H "Authorization: Bearer $ADMIN_TOKEN"
     Expected (vulnerable): HTTP 500 with "Failed to decrypt password payload".
  5. Restart only the api container and repeat step 4:
       docker compose restart api
     Expected (vulnerable): HTTP 500 for every previously stored finding — the key changed.
  6. Confirm the writes were accepted without complaint by checking run status:
       curl -sS http://localhost:8000/api/v1/runs -H "Authorization: Bearer $ADMIN_TOKEN"
     Expected (vulnerable): run status "succeeded", new_rows > 0.
  ```


### [EXPLOITABLE] Bulk plaintext credential export with no audit trail
- **Category**: Workflow / audit-trail bypass
- **File**: `backend/app/api/routers.py` (lines 527-581); `backend/app/services/export_service.py` (lines 30-59)
- **Endpoint**: `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`, `GET /api/v1/exports/xlsx-redacted`
- **Business Rule Violated**: Every disclosure of plaintext credentials must be attributable in the immutable `audit_events` log. AGENTS.md §1 states that plaintext reveal "requires Analyst/Admin RBAC and writes an immutable `audit_events` record"; bulk export is a strictly larger disclosure of the same data and is not exempt.
- **Issue**: The three export routes depend on `require_roles(Role.ADMIN, Role.ANALYST, scope="exports:read")` but construct `ExportService` with only `findings`, `scope_repo`, and `cipher` — no `AuditRepository` is injected and no `AuditEvent` is written. `ExportService._load_active_rows` decrypts every active finding (`FindingFilter(limit=100_000, offset=0)`) with no filter, no row cap enforced at the API, no rate limit, and no pagination. Contrast `reveal_finding_password`, which routes through `TriageService.reveal_password` and writes an `AuditEvent` with `action="reveal_password"`.
- **Impact**: An Analyst, or any holder of an `exports:read`-scoped API key, can exfiltrate every plaintext credential in the platform in a single unauthenticated-by-audit request. The audit log will show nothing, so incident response cannot distinguish a legitimate quarterly export from a compromise. Because there is no revocation path for API keys (see batch 2), a leaked `exports:read` key grants permanent, untraceable bulk access. The silent `limit=100_000` truncation also means an export can appear complete while omitting rows beyond that bound.
- **Proof**:
  ```python
  # backend/app/api/routers.py:527-543 — no audit repository, no audit event
  @router.get("/exports/csv")
  async def export_csv(
      _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="exports:read")),
      session: AsyncSession = Depends(get_session),
      cipher: FernetPasswordCipher = Depends(get_cipher),
  ) -> Response:
      svc = ExportService(
          findings=SqlAlchemyFindingRepository(session),
          scope_repo=SqlAlchemyScopeRepository(session),
          cipher=cipher,
      )
      data = await svc.export_csv()
      return Response(content=data, media_type="text/csv", ...)
  ```
  ```python
  # backend/app/services/export_service.py:30-49 — decrypts everything, writes nothing
  async def _load_active_rows(self) -> tuple[list[dict[str, str]], tuple[str, ...]]:
      rule = await self._scope.get_or_create_default()
      company_domains = tuple(rule.company_domains)
      findings, _ = await self._findings.list_findings(FindingFilter(limit=100_000, offset=0))
      out: list[dict[str, str]] = []
      for f in findings:
          pw = self._cipher.decrypt(f.password_encrypted)
          out.append({... "password": pw, ...})
      return out, company_domains
  ```
  The `_user` parameter is bound but never referenced — the caller's identity is discarded. `SqlAlchemyAuditRepository` is imported in `routers.py` and used by every other mutating route, but not here.
- **Remediation**: Inject `SqlAlchemyAuditRepository` into `ExportService` (or wrap the routes) and write an `AuditEvent` with `action="export_csv" | "export_xlsx" | "export_xlsx_redacted"`, `actor=user.username`, and a diff containing row count, filters, and format. Consider requiring a re-authentication or a per-export confirmation token for the plaintext variants, enforce a server-side maximum row count with an explicit error instead of silent truncation, and rate-limit the endpoints.
- **Dynamic Test**:
  ```
  1. Authenticate as an Analyst and record the audit baseline:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.total'
  2. As Analyst, pull the full plaintext CSV:
       curl -sS -OJ http://localhost:8000/api/v1/exports/csv \
         -H "Authorization: Bearer $ANALYST_TOKEN"
  3. Confirm plaintext is present:
       head -3 leaked-credentials.csv   # expect a real password in the `password` column
  4. Re-read the audit log:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.items[] | select(.action | test("export"; "i"))'
     Expected (vulnerable): no matching events; `.total` unchanged from step 1.
  5. Contrast with a single reveal, which does audit:
       curl -sS -X POST http://localhost:8000/api/v1/findings/$FID/reveal \
         -H "Authorization: Bearer $ANALYST_TOKEN"
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.items[0]'
     Expected: action "reveal_password" appears — proving the omission is export-specific.
  6. Optional: repeat step 2 in a tight loop to confirm there is no rate limit.
  ```


### [EXPLOITABLE] Manual upload injects fabricated findings and P1 alerts with no audit trail or size limit
- **Category**: Workflow bypass / input-limit violation
- **File**: `backend/app/api/pipeline_routers.py` (lines 345-381); `backend/app/collectors/manual_upload.py` (lines 84-118); `backend/app/pipeline/runner.py` (lines 187-189, 250-251, 307-315)
- **Endpoint**: `POST /api/v1/uploads/oathnet-html`
- **Business Rule Violated**: Analyst-supplied content must be attributable, size-bounded, and must not be able to manufacture confirmed-scope alerts without provenance. AGENTS.md §1 requires soft-delete/audit discipline and passive collection only; AGENTS.md §3 requires artifact retention to be size-bounded.
- **Issue**: The route binds `_user` but never uses it and writes no `AuditEvent`. It calls `runner.run_source(..., dry_run=False)` with `config_override={"filename": ..., "content_bytes": content}` where `content = await file.read()` — an unbounded read with no `max_bytes`, no streaming, and no content-type check. `ManualUploadCollector.collect` branches on `filename.lower().endswith(".html") or "data-stealer-results" in text`; anything else is parsed line-by-line as ULP by `parse_ulp_line`, so the "OathNet HTML" endpoint accepts arbitrary `host:user:pass` text. Ingested findings get `verification_status="unverified"` and an auto-computed severity, and any `p1_candidate` immediately fires a critical notification and a Redis/webhook event.
- **Impact**: Any Analyst can fabricate a credential for an arbitrary high-value identity — e.g. a ULP line `https://identity.example.com:ceo@example.com:Summer2026!` classifies as `company_email` + `leaked` on a `SENSITIVE_HOST_RE` host, yielding `p1_candidate`. This creates a permanent, deduplicated finding in the monitoring record, a critical in-app notification, and an ECS/OCSF/dwmon event to the SIEM — with no audit record of who submitted it and no way to distinguish it from a genuine Telegram or Secretline observation beyond the generic `source_label` of `"Manual: ulp upload"`. The same endpoint is an unbounded-memory DoS: `api:8000` is published directly in `docker-compose.yml`, bypassing nginx's default 1 MB `client_max_body_size`, and the whole body is held in memory and then again as a `FetchArtifact`.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:345-381 — _user unused, no audit, unbounded read
  async def upload_oathnet_html(
      request: Request,
      file: UploadFile = File(...),
      _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")),
      session: AsyncSession = Depends(get_session),
      ...
  ) -> PipelineRunOut:
      ...
      content = await file.read()                       # no size cap
      runner = _build_runner(request, session, settings, cipher)
      run = await runner.run_source(
          src.id, trigger="manual", dry_run=False,     # full ingest, not a preview
          config_override={"filename": file.filename or "upload.html", "content_bytes": content},
      )
      await session.commit()
      return PipelineRunOut.model_validate(run)         # no AuditEvent anywhere
  ```
  ```python
  # backend/app/collectors/manual_upload.py:94-111 — non-HTML falls through to ULP parsing
  if filename.lower().endswith(".html") or "data-stealer-results" in text:
      observations = self.parse_oathnet_html(text, filename=filename)
  else:
      observations = []
      for ln in text.splitlines():
          parsed = parse_ulp_line(ln)                  # arbitrary host:user:pass accepted
  ```
  ```python
  # backend/app/pipeline/runner.py:307-315 — fabricated P1 fires a critical alert + SIEM event
  await self._publisher.publish_finding("dwmon.finding.created", dto, rule.output_settings)
  if f.severity == Severity.P1_CANDIDATE.value:
      await self._notifications.notify(level="critical",
          title=f"New P1 candidate: {f.username}", ...)
  ```
  `docker-compose.yml` publishes `ports: - "8000:8000"` on `api`, so the nginx body limit does not apply to a direct API client.
- **Remediation**: Enforce an explicit upload size limit (`await file.read(MAX_UPLOAD_BYTES)` plus a `Content-Length` check) and stream to the disk-backed scratch directory rather than memory. Restrict the accepted content to OathNet HTML (drop or explicitly gate the ULP branch behind a separate, admin-only endpoint). Write an `AuditEvent` with `action="manual_upload"`, `actor=user.username`, the filename, SHA-256, and size. Tag manually uploaded findings with a distinct provenance field (e.g. `legacy_metadata["uploaded_by"]`) and suppress automatic `p1_candidate` notification/SIEM publishing for unverified manual uploads, or require analyst confirmation first.
- **Dynamic Test**:
  ```
  1. As Analyst, create a one-line ULP file (note: not HTML):
       printf 'https://identity.example.com:ceo@example.com:Summer2026!\n' > /tmp/fake.txt
  2. Upload it to the "OathNet HTML" endpoint:
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" \
         -F "file=@/tmp/fake.txt"
     Expected (vulnerable): HTTP 200 with a run whose metrics.new_rows >= 1.
  3. Confirm the fabricated finding exists at P1 severity:
       curl -sS "http://localhost:8000/api/v1/findings?username=ceo@example.com" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.items[0] | {severity, verification_status, source_label}'
     Expected (vulnerable): severity "p1_candidate", source_label "Manual: ulp upload".
  4. Confirm a critical notification was generated:
       curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.items[0].title'
     Expected (vulnerable): "New P1 candidate: ceo@example.com".
  5. Confirm no audit record of the upload:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.items[] | select(.action | test("upload"; "i"))'
     Expected (vulnerable): empty.
  6. Confirm the unbounded read (direct to port 8000, bypassing nginx):
       head -c 2000000000 /dev/urandom > /tmp/big.bin
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/big.bin"
     Expected (vulnerable): the API process RSS grows by ~2 GB; no 413.
  ```


### [EXPLOITABLE] API keys cannot be revoked or expired, and accept arbitrary scopes
- **Category**: Entitlement / credential-lifecycle bypass
- **File**: `backend/app/api/routers.py` (lines 170-187); `backend/app/services/auth_service.py` (lines 60-84); `backend/app/db/models.py` (lines 53-64); `backend/app/api/schemas.py` (lines 40-43); `backend/app/api/deps.py` (lines 60-66, 81-91)
- **Endpoint**: `POST /api/v1/auth/api-keys`, `GET /api/v1/auth/api-keys` (and every route guarded by `require_roles`)
- **Business Rule Violated**: Issued credentials must be revocable, must expire, and must only carry scopes from a defined allow-list. AGENTS.md §1 requires secrets and access to be controllable; a credential with no revocation path violates basic key-hygiene requirements.
- **Issue**: Three independent gaps:
  1. **No revocation.** The router exposes only `GET` and `POST` on `/auth/api-keys`. There is no `DELETE`, no `revoked_at` column, and no revocation UI (`SettingsPage` renders a read-only table with a "New API key" button only). A key is valid for the lifetime of the database row.
  2. **Expiry is never enforced.** `ApiKey.expires_at` exists in the model and the Alembic schema, but no production code reads or writes it — `verify_api_key_with_scopes` checks only `key_hash`, then the owning user's `active` flag. `CreateApiKeyRequest` has no `expires_at` field, so it is always `NULL` in practice.
  3. **Scopes are unvalidated.** `CreateApiKeyRequest.scopes` is `list[str]` with no allow-list, and `require_roles` treats `"*"` as a universal grant. An admin (or an `admin`-scoped key) can mint a key with `scopes: ["*"]`, bypassing every scope check. The UI's `ALL_KEY_SCOPES` constant offers only the five named scopes, but the API accepts anything.
- **Impact**: A leaked or over-provisioned API key is permanently valid. Because the only mitigation is deactivating the owning user — which also breaks that user's interactive sessions and every other key they own — operators have no surgical response. Combined with scenario 2 (unaudited bulk export), a single leaked `exports:read` key yields permanent, untraceable access to every plaintext credential. A `*`-scoped key held by a service account is functionally an unrevocable admin credential. There is also no `last_used_at`, so unused or compromised keys cannot even be identified.
- **Proof**:
  ```python
  # backend/app/api/routers.py:170-187 — GET and POST only; no DELETE route exists
  @router.get("/auth/api-keys", response_model=list[ApiKeyOut])
  async def list_api_keys(...): ...

  @router.post("/auth/api-keys", response_model=ApiKeyCreatedOut, status_code=status.HTTP_201_CREATED)
  async def create_api_key(body: CreateApiKeyRequest, ...):
      raw, row = await auth_svc.create_api_key(user.id, body.name, body.scopes)
  ```
  ```python
  # backend/app/services/auth_service.py:60-84 — expires_at never consulted
  async def create_api_key(self, user_id, name, scopes=None):
      raw_key, key_hash = ApiKeyService.generate_key()
      row = ApiKey(user_id=user_id, name=name, key_hash=key_hash,
                   scopes=scopes or ["findings:read"])   # no expires_at
      ...
  async def verify_api_key_with_scopes(self, raw_key):
      key_hash = ApiKeyService.hash_key(raw_key)
      row = await self._api_keys.get_by_hash(key_hash)
      if row is None:
          return None
      user = await self._users.get_by_id(row.user_id)
      if user is None or not user.active:
          return None
      return user, list(row.scopes or [])               # row.expires_at ignored
  ```
  ```python
  # backend/app/api/deps.py:85-88 — "*" is a universal scope grant
  api_key_scopes = getattr(request.state, "api_key_scopes", None)
  if api_key_scopes is not None:
      if "*" not in api_key_scopes and (scope is None or scope not in api_key_scopes):
          raise HTTPException(status_code=403, detail="Insufficient API key scope")
  ```
  ```python
  # backend/app/api/schemas.py:40-43 — no scope allow-list
  class CreateApiKeyRequest(BaseModel):
      name: str = Field(min_length=1, max_length=128)
      scopes: list[str] = Field(default_factory=lambda: ["findings:read"])
  ```
- **Remediation**: Add `DELETE /api/v1/auth/api-keys/{key_id}` (owner- or admin-scoped) plus a `revoked_at` column, and surface a "Revoke" action in `SettingsPage`. Add `expires_at` to `CreateApiKeyRequest` with a maximum lifetime, persist it, and enforce `row.expires_at is None or row.expires_at > now` in `verify_api_key_with_scopes`. Constrain `scopes` with a `Literal` type or a `field_validator` against `{"findings:read","findings:reveal","findings:write","exports:read","admin"}` and reject `"*"`. Add `last_used_at` and record it on each successful verification so stale keys are identifiable.
- **Dynamic Test**:
  ```
  1. As Admin, mint a wildcard key (the UI cannot do this — use the API directly):
       curl -sS -X POST http://localhost:8000/api/v1/auth/api-keys \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"probe","scopes":["*"]}'
     Expected (vulnerable): HTTP 201 with an api_key value.
  2. Confirm the wildcard key works on an admin-only route despite holding no named scope:
       WILD=$(...)   # api_key from step 1
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $WILD"
     Expected (vulnerable): HTTP 200 with audit events.
  3. Confirm there is no revocation endpoint:
       curl -sS -X DELETE http://localhost:8000/api/v1/auth/api-keys/$KEY_ID \
         -H "Authorization: Bearer $ADMIN_TOKEN" -i | head -1
     Expected (vulnerable): HTTP 405 Method Not Allowed.
  4. Confirm the key still works after a full admin-side "rotation" attempt
     (deactivating then reactivating a *different* admin does not affect it):
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $WILD"
     Expected (vulnerable): still HTTP 200.
  5. Confirm expiry is unenforced even if expires_at is set in the database:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "UPDATE api_keys SET expires_at = now() - interval '1 year' WHERE name = 'probe';"
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $WILD"
     Expected (vulnerable): still HTTP 200 — expires_at is never read.
  ```


### [EXPLOITABLE] Severity / verification-status cross-field rules are unenforced
- **Category**: Workflow / state-machine violation
- **File**: `backend/app/api/schemas.py` (lines 104-107); `backend/app/services/triage_service.py` (lines 48-83); `backend/app/domain/classifiers.py` (lines 158-174)
- **Endpoint**: `PATCH /api/v1/findings/{finding_id}`
- **Business Rule Violated**: AGENTS.md §1 states: "Unvalidated findings may be `p1_candidate`; confirmed severity remains `p2` or lower until IAM evidence proves validity." The `p1_confirmed` state must therefore be reachable only from a validated finding, and a `false_positive` finding must not retain elevated severity.
- **Issue**: `FindingUpdateRequest` models `verification_status` and `severity` as two independent optional enums. `TriageService.update_finding` applies each independently and records the diff; there is no cross-field validator, no state-machine check, no evidence field, and no server-side gate on `p1_confirmed`. `classify_severity` never emits `p1_confirmed` (only `p1_candidate` at most), so the only way to reach `p1_confirmed` is this unenforced manual path. `reclassify_all` also only recomputes severity when `verification_status == "unverified"`, so an analyst-set `p1_confirmed` on a `verified_valid` finding is preserved indefinitely and is never re-derived.
- **Impact**: An Analyst (or a `findings:write` API key) can promote any finding to `p1_confirmed` with no IAM evidence and no `verified_valid` status. Because `_SEVERITY_RANK` ranks `p1_confirmed` highest, `Account.highest_severity` and the Accounts sort order immediately reflect the fabricated confirmation, and the Overview/Findings severity filters surface it as the platform's most urgent class. Conversely, marking a genuine P1 candidate `false_positive` leaves `severity=p1_candidate` intact, so a known-bad finding continues to rank and sort as a P1. Both directions corrupt the triage signal that the security team uses to prioritise remediation, and both are recorded in the audit log as ordinary `update_status` events with no indication that the invariant was violated.
- **Proof**:
  ```python
  # backend/app/api/schemas.py:104-107 — independent fields, no model_validator
  class FindingUpdateRequest(BaseModel):
      verification_status: VerificationStatus | None = None
      severity: Severity | None = None
      admin_notes: str | None = None
  ```
  ```python
  # backend/app/services/triage_service.py:59-69 — applied independently, no gate
  if verification_status is not None and verification_status.value != finding.verification_status:
      diff["verification_status"] = {"from": finding.verification_status, "to": verification_status.value}
      finding.verification_status = verification_status.value

  if severity is not None and severity.value != finding.severity:
      diff["severity"] = {"from": finding.severity, "to": severity.value}
      finding.severity = severity.value          # p1_confirmed accepted with no evidence
  ```
  ```python
  # backend/app/services/reclassify_service.py:113-116 — manual severity is sticky
  if finding.verification_status == VerificationStatus.UNVERIFIED.value:
      new_sev = classify_severity(new_ic, PasswordStatus(finding.password_status), finding.domain)
      if new_sev.value != finding.severity:
          finding.severity = new_sev.value
  ```
  ```python
  # backend/app/domain/classifiers.py:158-174 — p1_confirmed is never auto-assigned
  def classify_severity(identity_class, pw_status, domain) -> Severity:
      ...
      return Severity.P1_CANDIDATE   # P1_CONFIRMED is unreachable from classification
  ```
- **Remediation**: Add a `model_validator(mode="after")` on `FindingUpdateRequest` (and a matching check in `TriageService.update_finding` for partial updates against persisted state) enforcing: `severity == p1_confirmed` implies `verification_status == verified_valid`; `verification_status in {false_positive, verified_invalid}` implies `severity in {p3, info}`. Introduce an explicit evidence field (e.g. `verification_evidence` or a required non-empty `admin_notes`) that must be present for `p1_confirmed`, and record it in the audit diff. Consider making `p1_confirmed` an admin-only transition.
- **Dynamic Test**:
  ```
  1. As Analyst, pick an unverified finding:
       FID=$(curl -sS "http://localhost:8000/api/v1/findings?verification_status=unverified&limit=1" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r '.items[0].id')
  2. Promote it to p1_confirmed while leaving verification_status untouched:
       curl -sS -X PATCH http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" -H "Content-Type: application/json" \
         -d '{"severity":"p1_confirmed"}' | jq '{severity, verification_status}'
     Expected (vulnerable): HTTP 200, severity "p1_confirmed", verification_status "unverified".
  3. Confirm the account roll-up absorbed the fabricated confirmation:
       ACC=$(curl -sS http://localhost:8000/api/v1/findings/$FID -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r .account_id)
       curl -sS http://localhost:8000/api/v1/accounts/$ACC -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '.account.highest_severity'
     Expected (vulnerable): "p1_confirmed".
  4. Confirm the audit trail shows an ordinary update with no invariant violation:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.items[0]'
     Expected (vulnerable): action "update_status", diff {"severity": {"from": "...", "to": "p1_confirmed"}}.
  5. Inverse direction — mark a genuine P1 candidate false_positive without lowering severity:
       curl -sS -X PATCH http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" -H "Content-Type: application/json" \
         -d '{"verification_status":"false_positive","severity":"p1_candidate"}' \
         | jq '{severity, verification_status}'
     Expected (vulnerable): HTTP 200 with the contradictory pair accepted.
  ```


### [EXPLOITABLE] False-positive and verified-invalid findings are exported as live plaintext credentials
- **Category**: Workflow / data-quality business rule
- **File**: `backend/app/services/export_service.py` (lines 30-49, 61-102); `backend/app/repositories/sqlalchemy.py` (lines 146-189); `backend/app/api/routers.py` (lines 527-562)
- **Endpoint**: `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`
- **Business Rule Violated**: Findings an analyst has triaged out of scope (`false_positive`) or confirmed invalid (`verified_invalid`) must not be presented to downstream consumers as live leaked credentials.
- **Issue**: `_load_active_rows` builds `FindingFilter(limit=100_000, offset=0)` with only the default `include_deleted=False`. `FindingFilter` supports a `verification_status` field and `SqlAlchemyFindingRepository.list_findings` applies it, but the export never sets it. Consequently every non-soft-deleted finding is decrypted and emitted, regardless of triage state. `export_xlsx_full` then buckets rows purely by `is_third_party` and `password_status(row["password"])`, so a `false_positive` row with a 12-character plaintext lands in the "Leaked Credentials" sheet with no indication of its triage state — the `validity` column carries the status but is not used for filtering or segregation.
- **Impact**: Downstream consumers (IR playbooks, IAM reset queues, breach-notification workflows) receive credentials the security team has already determined are not real, indistinguishable from genuine leaks except by parsing the `validity` column. This drives unnecessary password resets, false breach notifications, and eroded trust in the export. Combined with scenario 2's missing audit trail, an analyst can mark findings `false_positive` to suppress them from the UI's default severity views while they remain fully present in every plaintext export.
- **Proof**:
  ```python
  # backend/app/services/export_service.py:30-49 — no verification_status filter
  async def _load_active_rows(self) -> tuple[list[dict[str, str]], tuple[str, ...]]:
      rule = await self._scope.get_or_create_default()
      company_domains = tuple(rule.company_domains)
      findings, _ = await self._findings.list_findings(FindingFilter(limit=100_000, offset=0))
      out: list[dict[str, str]] = []
      for f in findings:
          pw = self._cipher.decrypt(f.password_encrypted)
          out.append({
              "domain": f.domain, "url": f.source_url or "", "username": f.username,
              "password": pw,                                  # decrypted regardless of triage
              "date": ..., "source": f.source_label,
              "validity": f.verification_status,                # carried, never filtered on
              "notes": f.admin_notes or (f.source_url or ""),
          })
      return out, company_domains
  ```
  ```python
  # backend/app/services/export_service.py:63-66 — bucketing ignores verification_status
  groups: dict[str, list[dict[str, str]]] = {"leaked": [], "partial": [], "none": [], "third_party": []}
  for row in rows:
      key = "third_party" if is_third_party(row["username"], company_domains) else password_status(row["password"]).value
      groups[key].append(row)
  ```
  ```python
  # backend/app/repositories/sqlalchemy.py:160-161 — the filter exists but is unused here
  if flt.verification_status:
      conditions.append(Finding.verification_status == flt.verification_status)
  ```
- **Remediation**: Pass an explicit allow-list to the export filter — e.g. `FindingFilter(limit=..., verification_status=None)` replaced by an `include_statuses` parameter, or default the plaintext exports to `verification_status not in ("false_positive","verified_invalid")`. At minimum, segregate triaged-out rows into a dedicated "Triaged out" sheet in `export_xlsx_full` and add a `verification_status` filter parameter to the export endpoints so callers can scope their own export. Keep the redacted export inclusive but clearly labelled.
- **Dynamic Test**:
  ```
  1. As Analyst, mark a finding with a real plaintext password as false_positive:
       FID=$(curl -sS "http://localhost:8000/api/v1/findings?password_status=leaked&limit=1" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r '.items[0].id')
       curl -sS -X PATCH http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" -H "Content-Type: application/json" \
         -d '{"verification_status":"false_positive"}' | jq .verification_status
     Expected: "false_positive".
  2. Export the plaintext CSV:
       curl -sS -OJ http://localhost:8000/api/v1/exports/csv -H "Authorization: Bearer $ANALYST_TOKEN"
  3. Search the export for the triaged-out row:
       grep -F "$(curl -sS http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r .username)" leaked-credentials.csv
     Expected (vulnerable): the row is present with a real password in the `password` column
     and "false_positive" only in the `validity` column.
  4. Confirm the same row appears in the "Leaked Credentials" sheet of the full XLSX:
       curl -sS -OJ http://localhost:8000/api/v1/exports/xlsx -H "Authorization: Bearer $ANALYST_TOKEN"
       python3 -c "import openpyxl;wb=openpyxl.load_workbook('leaked-credentials.xlsx');\
         print([r for r in wb['Leaked Credentials'].iter_rows(values_only=True) if r[1] and '$USERNAME' in str(r[1])])"
     Expected (vulnerable): the row is present in the leaked sheet.
  5. Confirm the repository filter would have excluded it (proving the gap is in the export):
       curl -sS "http://localhost:8000/api/v1/findings?verification_status=false_positive" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected: >= 1 — the API filter works; only the export omits it.
  ```


### [EXPLOITABLE] Soft-deleted findings remain revealable, listable, and counted
- **Category**: Workflow / soft-delete semantics
- **File**: `backend/app/services/triage_service.py` (lines 33-46, 85-103); `backend/app/api/routers.py` (lines 272-323, 420-456); `backend/app/pipeline/runner.py` (line 211); `backend/app/repositories/sqlalchemy.py` (lines 146-196)
- **Endpoint**: `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/findings?include_deleted=true`, `GET /api/v1/findings/{id}`, `GET /api/v1/accounts/{id}`
- **Business Rule Violated**: AGENTS.md §1: "Never hard-delete findings. Triage removals set `deleted_at` with a required reason and log to `audit_events`." The intent of soft delete is to remove a finding from analyst reach while preserving the record; a soft-deleted finding must therefore not be revealable or enumerable, and must not contribute to aggregate counts.
- **Issue**: Three separate gaps:
  1. `TriageService.reveal_password` calls `_get_or_raise` (which only checks existence) and decrypts unconditionally — it never inspects `deleted_at`. A soft-deleted finding's plaintext password is fully recoverable.
  2. `include_deleted` on `GET /findings` is a plain `bool` query parameter with no role gate, so a Read-only user can enumerate soft-deleted findings and their masked passwords, `delete_reason`, and `legacy_metadata`. `GET /findings/{id}` also returns soft-deleted rows to any authenticated user with no `include_deleted` parameter at all.
  3. `soft_delete_finding` sets `deleted_at` but never decrements `Account.finding_count` or recomputes `Account.highest_severity`. `list_by_account` filters `deleted_at IS NULL`, so the account detail page shows a finding count that disagrees with the findings it lists. Only a manual `POST /settings/reclassify` reconciles the two.
- **Impact**: A finding an analyst deliberately removed — because it was a false positive, a duplicate, out of scope, or legally sensitive — remains fully accessible: its plaintext password can be revealed by any Analyst, and its metadata can be enumerated by any Read-only user. If the reason for soft deletion was sensitivity (e.g. a personal account, a third-party individual's credential, or a finding under legal hold), the removal provides no actual protection. The inflated `Account.finding_count` and stale `highest_severity` also corrupt the Accounts view and its `finding_count` / `highest_severity` sort order, so an account whose only P1 was triaged out still sorts as a P1 account.
- **Proof**:
  ```python
  # backend/app/services/triage_service.py:27-46 — no deleted_at check before decrypting
  async def _get_or_raise(self, finding_id: UUID) -> Finding:
      finding = await self._findings.get_by_id(finding_id)
      if finding is None:
          raise LookupError(f"Finding {finding_id} not found")
      return finding

  async def reveal_password(self, finding_id: UUID, actor: str) -> str:
      finding = await self._get_or_raise(finding_id)          # deleted_at never read
      plaintext = self._cipher.decrypt(finding.password_encrypted)
      await self._audit.add(AuditEvent(actor=actor, action="reveal_password", ...))
      await self._session.flush()
      return plaintext
  ```
  ```python
  # backend/app/api/routers.py:281, 314-323 — include_deleted ungated; detail ungated
  include_deleted: bool = False,
  ...
  _user: User = Depends(get_current_user),        # any role, including read_only
  ...
  async def get_finding(finding_id: UUID, _user: User = Depends(get_current_user), ...):
      row = await SqlAlchemyFindingRepository(session).get_by_id(finding_id)
      if row is None:
          raise HTTPException(status_code=404, detail="Finding not found")
      return FindingOut.model_validate(row)       # deleted rows returned
  ```
  ```python
  # backend/app/services/triage_service.py:85-103 — soft delete does not touch the account
  async def soft_delete_finding(self, finding_id: UUID, actor: str, reason: str) -> Finding:
      ...
      if finding.deleted_at is None:
          finding.deleted_at = datetime.now(UTC)
          finding.delete_reason = clean_reason
          await self._audit.add(AuditEvent(..., action="soft_delete", ...))
      return finding                                # Account.finding_count untouched
  ```
  ```python
  # backend/app/pipeline/runner.py:211 — the counter is only ever incremented
  acc.finding_count += 1
  ```
  `frontend/src/pages/FindingsPage.tsx:566-576` renders the "Include deleted" checkbox with no `canTriage`/`isAdmin` guard, confirming the gap is not closed client-side either.
- **Remediation**: In `reveal_password`, raise `LookupError` (or a dedicated 409) when `finding.deleted_at is not None`, or require an explicit `include_deleted=true` query parameter plus Admin role. Gate `include_deleted` behind `require_roles(Role.ADMIN, Role.ANALYST)` — the same boundary as `findings:write` — and apply the same gate to `GET /findings/{id}` for deleted rows. In `soft_delete_finding` and `restore_finding`, decrement/increment `Account.finding_count` and recompute `Account.highest_severity` from the remaining active findings within the same transaction; alternatively derive both fields with a SQL aggregate at read time instead of maintaining denormalised counters.
- **Dynamic Test**:
  ```
  1. As Analyst, soft-delete a finding with a known plaintext password:
       FID=$(curl -sS "http://localhost:8000/api/v1/findings?password_status=leaked&limit=1" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r '.items[0].id')
       ACC=$(curl -sS http://localhost:8000/api/v1/findings/$FID -H "Authorization: Bearer $ANALYST_TOKEN" | jq -r .account_id)
       curl -sS -X DELETE http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" -H "Content-Type: application/json" \
         -d '{"reason":"out of scope"}' | jq '{deleted_at, delete_reason}'
     Expected: deleted_at set.
  2. Reveal the soft-deleted finding's plaintext password:
       curl -sS -X POST http://localhost:8000/api/v1/findings/$FID/reveal \
         -H "Authorization: Bearer $ANALYST_TOKEN"
     Expected (vulnerable): HTTP 200 with the plaintext password.
  3. As a Read-only user, enumerate soft-deleted findings:
       curl -sS "http://localhost:8000/api/v1/findings?include_deleted=true&limit=5" \
         -H "Authorization: Bearer $READONLY_TOKEN" | jq '.items[] | select(.deleted_at != null) | {username, password_masked, delete_reason}'
     Expected (vulnerable): soft-deleted rows returned to a read-only principal.
  4. Fetch the deleted finding directly (no include_deleted parameter needed):
       curl -sS http://localhost:8000/api/v1/findings/$FID -H "Authorization: Bearer $READONLY_TOKEN" \
         | jq '{username, deleted_at, delete_reason}'
     Expected (vulnerable): HTTP 200 with the deleted row.
  5. Confirm the account counter was not decremented:
       curl -sS http://localhost:8000/api/v1/accounts/$ACC -H "Authorization: Bearer $READONLY_TOKEN" \
         | jq '{count: .account.finding_count, listed: (.findings | length)}'
     Expected (vulnerable): count > listed — the roll-up disagrees with the list.
  6. Confirm the counter is only fixed by a manual reclassify:
       curl -sS -X POST http://localhost:8000/api/v1/settings/reclassify -H "Authorization: Bearer $ADMIN_TOKEN"
       curl -sS http://localhost:8000/api/v1/accounts/$ACC -H "Authorization: Bearer $READONLY_TOKEN" \
         | jq '{count: .account.finding_count, listed: (.findings | length)}'
     Expected: count == listed only after the manual reclassify.
  ```


### [EXPLOITABLE] Admin-configured `company_domains` is ignored by severity classification and by Telegram/Secretline scope filters
- **Category**: Scope / classification business rule
- **File**: `backend/app/domain/classifiers.py` (lines 158-174, 100-118); `backend/app/collectors/telegram_channel.py` (line 165); `backend/app/collectors/custom/secretline.py` (line 93); `backend/app/pipeline/runner.py` (lines 104-106, 188-189)
- **Endpoint**: `PATCH /api/v1/settings` (scope configuration) → `POST /api/v1/sources/{id}/run` (collection) → `GET /api/v1/findings` (severity)
- **Business Rule Violated**: AGENTS.md §1 designates `COMPANY_DOMAINS` as the authoritative authorized-scope list, "managed in PostgreSQL `scope_rules`, editable in UI Settings with audit logging". A single configured scope rule must govern collection filtering and severity assignment for every source.
- **Issue**: The configured scope is threaded into `classify_identity` but not into the two places that matter most:
  1. `classify_severity(identity_class, pw_status, domain)` takes no `company_domains` parameter and hard-codes `is_company_host(domain, DEFAULT_COMPANY_DOMAINS)`. `PipelineRunner` calls it as `classify_severity(ic, pw_stat, norm_dom)` — the configured scope is available in `company_domains` but is not passed. `ReclassifyService.reclassify_all` has the same omission.
  2. `matches_scope_target(host, username)` is called with no `company_domains` or `exclusion_patterns` argument in both `TelegramChannelCollector.extract_and_scan` and `SecretlineCollector.parse_hit_lines`, so both fall back to `DEFAULT_COMPANY_DOMAINS` and `DEFAULT_EXCLUSION_PATTERNS`. Neither collector receives the scope rule from `PipelineRunner` — the `CollectorPlugin.collect` signature is `(config, checkpoint, dry_run)` with no scope parameter.
- **Impact**: An admin who adds a newly acquired subsidiary domain (say `other.example`) to Settings and expects it to be monitored gets a silently broken result: Telegram and Secretline observations for `other.example` are dropped before ingest and never appear at all, and any `other.example` finding that arrives via another path (manual upload, `web_bs4`, `migrate-csv`) is classified as `p3` instead of `p1_candidate` because `is_company_host` returns `False` against the hard-coded defaults. The Settings UI and the audit log both record the scope change as effective, so operators believe the domain is monitored when it is not — a silent monitoring blind spot for exactly the assets the platform exists to protect. The same asymmetry applies in reverse: removing a domain from Settings does not stop Telegram/Secretline from collecting it, so a de-scoped domain continues to be harvested.
- **Proof**:
  ```python
  # backend/app/domain/classifiers.py:158-174 — hard-coded defaults inside the classifier
  def classify_severity(
      identity_class: IdentityClass,
      pw_status: PasswordStatus,
      domain: str,
  ) -> Severity:
      """Assign initial severity; confirmed validity stays P2+ until IAM proof."""
      if pw_status == PasswordStatus.NONE:
          return Severity.INFO
      if pw_status == PasswordStatus.PARTIAL:
          return Severity.P3
      if identity_class in (IdentityClass.COMPANY_EMAIL, IdentityClass.COMPANY_LOCAL):
          if SENSITIVE_HOST_RE.search(domain) or is_company_host(domain, DEFAULT_COMPANY_DOMAINS):
              return Severity.P1_CANDIDATE          # <- DEFAULT, not the configured scope
          return Severity.P2
      if identity_class == IdentityClass.TENANT_VARIANT:
          return Severity.P2
      return Severity.P3
  ```
  ```python
  # backend/app/pipeline/runner.py:104-106, 188-189 — scope is loaded but not forwarded
  rule = await self._scope.get_or_create_default()
  company_domains = tuple(rule.company_domains)      # available...
  ...
  ic = classify_identity(norm_dom, obs.username, company_domains)   # ...used here
  sev = classify_severity(ic, pw_stat, norm_dom)                     # but NOT here
  ```
  ```python
  # backend/app/collectors/telegram_channel.py:165 — scope filter with defaults
  if not matches_scope_target(host, username):       # no company_domains argument
      continue
  # backend/app/collectors/custom/secretline.py:93 — same
  if not matches_scope_target(host, username):
      continue
  ```
  ```python
  # backend/app/domain/classifiers.py:100-105 — the defaults the collectors silently use
  def matches_scope_target(
      host: str,
      username: str,
      company_domains: Iterable[str] = DEFAULT_COMPANY_DOMAINS,
      exclusion_patterns: Iterable[str] = DEFAULT_EXCLUSION_PATTERNS,
  ) -> bool:
  ```
  The `CollectorPlugin` protocol in `backend/app/collectors/base.py:48-56` has no scope parameter, so there is no plumbing for the collectors to receive the configured rule at all.
- **Remediation**: Add a required `company_domains: Iterable[str]` parameter to `classify_severity` and pass `company_domains` from both `PipelineRunner.run_source` and `ReclassifyService.reclassify_all`; add a regression test asserting that a domain present only in `scope_rules` reaches `p1_candidate`. Extend the `CollectorPlugin.collect` signature to accept the resolved scope rule (or a `ScopeContext` value object) and pass `rule.company_domains` / `rule.exclusion_patterns` into `matches_scope_target` in `telegram_channel.py` and `secretline.py`. Remove the `DEFAULT_*` default arguments from `matches_scope_target` and `is_third_party` so an omitted scope is a type error rather than a silent fallback.
- **Dynamic Test**:
  ```
  1. As Admin, add a new monitored domain and confirm it is persisted and audited:
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"company_domains":["example.com","example.net","example.org","other.example"]}' | jq '.company_domains'
     Expected: other.example present.
  2. Ingest a other.example credential via manual upload (bypasses the Telegram scope filter):
       printf 'https://portal.other.example:admin@other.example:CorrectHorse1!\n' > /tmp/other.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/other.txt"
  3. Inspect the resulting classification:
       curl -sS "http://localhost:8000/api/v1/findings?domain=other.example" \
         -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '.items[0] | {identity_class, severity, password_status}'
     Expected (vulnerable): identity_class "company_email" (correct, from the configured scope)
     but severity "p2" instead of "p1_candidate" — classify_severity used DEFAULT_COMPANY_DOMAINS.
  4. Confirm reclassify does not fix it either (same omission):
       curl -sS -X POST http://localhost:8000/api/v1/settings/reclassify -H "Authorization: Bearer $ADMIN_TOKEN"
       curl -sS "http://localhost:8000/api/v1/findings?domain=other.example" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.items[0].severity'
     Expected (vulnerable): still "p2".
  5. Confirm the Telegram collector drops other.example entirely. Point a telegram_channel source
     at a channel containing a other.example ULP line and run it:
       curl -sS -X POST http://localhost:8000/api/v1/sources/$TG_SOURCE_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN"
       curl -sS "http://localhost:8000/api/v1/findings?domain=other.example&source_label=Telegram:%20channel%20drop" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected (vulnerable): 0 — matches_scope_target used DEFAULT_COMPANY_DOMAINS and dropped it.
  6. Control: repeat step 5 with an example.com line and confirm it IS collected,
     proving the filter is active and only the configured-scope plumbing is missing.
  ```


### [EXPLOITABLE] Cron schedule is not enforced for `web_bs4` sources
- **Category**: Time / scheduling logic
- **File**: `backend/app/workers/scheduler.py` (lines 18-62, 65-89); `backend/app/collectors/web_bs4.py` (lines 112-117); `backend/app/collectors/telegram_channel.py` (line 292); `backend/app/collectors/custom/secretline.py` (lines 258, 320)
- **Endpoint**: `POST /api/v1/sources` (kind `web_bs4`), scheduler process `app.workers.scheduler`
- **Business Rule Violated**: A source must execute only on its configured cron schedule. AGENTS.md §3 requires staggered schedules specifically so that heavy collection does not contend with fast collection.
- **Issue**: `is_source_due` returns `True` unconditionally when `checkpoint.get("last_run")` is falsy. `WebBs4Collector.collect` returns `updated_checkpoint={"seen_ids": new_seen[-2000:]}` — it never writes `last_run`. `PipelineRunner` persists that checkpoint verbatim (`source.checkpoint = col_res.updated_checkpoint`), so a `web_bs4` source's checkpoint permanently lacks `last_run` and `is_source_due` is permanently `True`. The only brake is ARQ's `_job_id` de-duplication: `scheduled_slot_id` falls back to `croniter(cron_expr, now).get_prev(datetime)`, which is stable for a daily cron within a day, but the ARQ job key expires after `keep_result` (default 3600 s). The scheduler therefore re-enqueues the same source roughly hourly regardless of a `0 5 * * *` schedule. `telegram_channel` (line 292) and `secretline` (lines 258, 320) both write `last_run`, so the defect is specific to `web_bs4` — and `manual_upload` sources are skipped by kind, so they are unaffected.
- **Impact**: A `web_bs4` source configured for a single daily scrape runs approximately 24 times per day. Each run performs up to `pagination.max_pages` outbound HTTP requests against the configured target, creating a `pipeline_runs` row plus four `run_stages` rows each time. Against a rate-limited or metered target this causes request amplification, potential IP blocking, and possible ToS violation for a platform whose stated posture is passive collection only. It also undermines the deliberate fast/heavy staggering in AGENTS.md §3 and inflates the Runs and Overview dashboards with spurious activity. Because `seen_ids` is capped at the last 2000 entries, a high-volume target can also re-scrape items that have aged out of the window.
- **Proof**:
  ```python
  # backend/app/workers/scheduler.py:18-40 — missing last_run means "always due"
  def is_source_due(cron_expr: str, checkpoint: dict, now: datetime, catch_up: bool = True) -> bool:
      last_raw = checkpoint.get("last_run")
      if not last_raw:
          return True                                  # <- web_bs4 never sets this
      try:
          last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
      except ValueError:
          return True
      next_run = croniter(cron_expr, last_dt).get_next(datetime)
      ...
      return next_run <= now
  ```
  ```python
  # backend/app/collectors/web_bs4.py:112-117 — checkpoint omits last_run
  return CollectorResult(
      observations=observations,
      updated_checkpoint=None if dry_run else {"seen_ids": new_seen[-2000:]},
      logs=logs,
      metrics={"pages": max_pages, "observations": len(observations)},
  )
  ```
  ```python
  # backend/app/pipeline/runner.py:253-256 — checkpoint stored verbatim
  if not dry_run and col_res.updated_checkpoint is not None:
      source.checkpoint = col_res.updated_checkpoint
      source.updated_at = now
      await self._sources.save(source)
  ```
  ```python
  # backend/app/workers/scheduler.py:51-62 — job id falls back to the previous cron slot
  last_raw = checkpoint.get("last_run")
  if catch_up and last_raw:
      ...
  else:
      slot_dt = croniter(cron_expr, now).get_prev(datetime)   # stable within a day
  return f"sched:{source_id}:{int(slot_dt.timestamp())}"      # dedup only while ARQ key lives
  ```
  Contrast `backend/app/collectors/telegram_channel.py:292`, which correctly writes `"last_run": now_str`.
- **Remediation**: Make `last_run` authoritative at the pipeline layer rather than per-collector: have `PipelineRunner` merge `{"last_run": now_str}` into `source.checkpoint` on every successful non-dry-run ingest, independent of what the collector returns. Additionally, make `is_source_due` fall back to `source.updated_at` (or a dedicated `last_run_at` column) when `checkpoint["last_run"]` is absent, and treat a missing timestamp as "not due" for the current slot rather than "always due". Add a regression test asserting that a `web_bs4` source with cron `0 5 * * *` is enqueued at most once per day.
- **Dynamic Test**:
  ```
  1. Create a web_bs4 source with a daily cron, pointing at a local HTTP listener:
       python3 -m http.server 9099 --directory /tmp/scrape &   # or any request-logging target
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"probe-web","kind":"web_bs4","queue":"fast","enabled":true,\
              "cron_expr":"0 5 * * *","catch_up":true,\
              "config":{"base_url":"http://host.docker.internal:9099/index.html",\
                        "item_selector":".record","fields":{"lines":"pre"}}}'
  2. Watch the scheduler for two hours:
       docker compose logs -f scheduler | grep -i "probe-web"
     Expected (vulnerable): "Enqueued source=probe-web" appears repeatedly (~hourly),
     not once at 05:00.
  3. Count the resulting runs:
       curl -sS "http://localhost:8000/api/v1/runs?source_id=$SRC_ID&limit=200" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
     Expected (vulnerable): total grows by ~1 per hour against a 1/day schedule.
  4. Confirm the checkpoint never gains last_run:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT name, checkpoint FROM sources WHERE name='probe-web';"
     Expected (vulnerable): checkpoint contains only {"seen_ids": [...]} — no last_run key.
  5. Control: create an equivalent telegram_channel source with the same cron and confirm
     its checkpoint DOES contain last_run and that it is enqueued once per day.
  ```


### [EXPLOITABLE] Cron expressions are never validated server-side
- **Category**: Input validation / availability
- **File**: `backend/app/api/pipeline_routers.py` (lines 44-71, 203-226); `backend/app/workers/scheduler.py` (lines 32, 36, 55, 59, 74-88); `frontend/src/pages/SourcesPage.tsx` (lines 187-190, 259-275, 429-434, 469-492)
- **Endpoint**: `POST /api/v1/sources`, `PATCH /api/v1/sources/{source_id}`
- **Business Rule Violated**: Schedules must be syntactically valid and bounded in frequency. AGENTS.md §3 requires deliberate staggering of heavy Telegram crons so multi-GB downloads do not block fast channels — a guarantee that cannot hold if any frequency is accepted.
- **Issue**: `SourceCreateRequest.cron_expr` is `str = "0 5 * * *"` with no validator; `SourceUpdateRequest.cron_expr` is `str | None` with no validator. `queue` correctly uses `Field(pattern="^(fast|heavy)$")`, showing the pattern is available but not applied to cron. `update_source` assigns `src.cron_expr = body.cron_expr` directly. No `croniter.is_valid()` check exists anywhere in the request path. The scheduler calls `croniter(cron_expr, ...)` inside a per-source `try/except` that only logs, so an invalid expression produces a silent per-minute exception and the source never runs. The frontend renders a "Next 5 runs (UTC)" preview that displays "Invalid cron expression", but `handleSave` only blocks on `jsonError`, so the invalid value is submitted. There is also no minimum-interval floor: `* * * * *` is accepted.
- **Impact**: An admin typo silently and permanently disables a source's schedule — the operator sees "Invalid cron expression" in the editor, can still save, and then sees no runs and no error surfaced in the UI (the scheduler only logs). This is a silent monitoring gap for a security platform. Conversely, `* * * * *` on a `heavy`-queue Telegram source enqueues a job every 60 seconds against `HeavyWorkerSettings.job_timeout = 21_600`; combined with the `_session_lock` serialization in `TelegramChannelCollector`, queued jobs pile up behind a single Telethon session, exhausting Redis queue capacity and starving the fast worker. There is no rate limiting on the source-mutation endpoints, and no cap on the number of enabled sources.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:44-71 — queue is pattern-checked, cron is not
  class SourceCreateRequest(BaseModel):
      name: str = Field(min_length=1, max_length=128)
      kind: SourceKind
      queue: str = Field(default="fast", pattern="^(fast|heavy)$")   # validated
      enabled: bool = True
      cron_expr: str = "0 5 * * *"                                    # NOT validated
      catch_up: bool = True
      config: dict[str, Any] = Field(default_factory=dict)
  ```
  ```python
  # backend/app/api/pipeline_routers.py:218-219 — stored verbatim
  if body.cron_expr is not None:
      src.cron_expr = body.cron_expr
  ```
  ```python
  # backend/app/workers/scheduler.py:74-88 — invalid cron is swallowed per source
  try:
      if not is_source_due(src.cron_expr, src.checkpoint, now, catch_up=src.catch_up):
          continue
      job_id = scheduled_slot_id(src.id, src.cron_expr, src.checkpoint, now, catch_up=src.catch_up)
      ...
  except Exception as exc:
      logger.exception("Scheduler evaluation error for source=%s: %s", src.name, exc)
      # no run row, no notification, no UI signal
  ```
  ```tsx
  // frontend/src/pages/SourcesPage.tsx:259-262 — save gated on jsonError only
  const handleSave = async () => {
    if (!editing || !draft || jsonError) return
    ...
  // frontend/src/pages/SourcesPage.tsx:732 — Save button disabled on jsonError only
  <Button color="cyan" onClick={() => void handleSave()} loading={saving} disabled={Boolean(jsonError)}>
  ```
  `getNextCronRuns` at line 187 already computes validity, so the information needed to block the save exists client-side but is unused — and would be insufficient anyway, since the API is directly reachable.
- **Remediation**: Add a `field_validator("cron_expr")` on both `SourceCreateRequest` and `SourceUpdateRequest` that calls `croniter.is_valid(value)` and rejects otherwise with a 422. Add a minimum-interval floor (e.g. reject expressions whose next two fire times are less than a configurable number of minutes apart, with a stricter floor for `queue == "heavy"`). Surface scheduler evaluation errors as a `Notification` or a `source.quota_state["last_scheduler_error"]` field so a broken schedule is visible in the UI rather than only in container logs.
- **Dynamic Test**:
  ```
  1. As Admin, create a source with an invalid cron:
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"bad-cron","kind":"web_bs4","queue":"fast","cron_expr":"not a cron",\
              "config":{"base_url":"http://example.invalid","item_selector":".x"}}' -i | head -1
     Expected (vulnerable): HTTP 201 Created — the invalid expression is accepted.
  2. Confirm the scheduler silently fails on every tick:
       docker compose logs scheduler | grep -i "bad-cron" | tail -5
     Expected (vulnerable): repeated "Scheduler evaluation error for source=bad-cron"
     with no corresponding pipeline_runs row and no notification.
  3. Confirm the UI permits the same invalid value (no client-side block):
       open /sources, Edit bad-cron, set Schedule to "not a cron", click Save.
     Expected (vulnerable): "Saved" — the "Invalid cron expression" preview does not block.
  4. Confirm no frequency floor exists:
       curl -sS -X PATCH http://localhost:8000/api/v1/sources/$SRC_ID \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"cron_expr":"* * * * *","queue":"heavy"}' -i | head -1
     Expected (vulnerable): HTTP 200.
  5. Observe the amplification:
       docker compose logs -f scheduler | grep -c "Enqueued source=bad-cron"
     Expected (vulnerable): one enqueue per 60-second tick.
       curl -sS "http://localhost:8000/api/v1/runs?source_id=$SRC_ID&limit=200" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
     Expected (vulnerable): total climbs roughly one per minute.
  ```


### [EXPLOITABLE] No failure isolation between pipeline stages — one bad observation or webhook failure discards the whole run
- **Category**: Workflow / transactional integrity
- **File**: `backend/app/pipeline/runner.py` (lines 108-333); `backend/app/publishers/sinks.py` (lines 41-47, 74-79); `backend/app/db/models.py` (lines 188-201); `backend/app/collectors/base.py` (lines 77-92); `backend/app/api/pipeline_routers.py` (lines 239-244, 256-262)
- **Endpoint**: `POST /api/v1/sources/{source_id}/run`, `POST /api/v1/uploads/oathnet-html`, ARQ job `run_source_job`
- **Business Rule Violated**: Successfully ingested findings must survive downstream failures. Per-observation and per-sink errors must be isolated so that one malformed record or one unavailable SIEM cannot discard an entire collection run.
- **Issue**: Only the FETCH stage is wrapped in `try/except`. PROCESS, INGEST, and OUTPUT run unguarded inside a single database transaction, and both callers (`trigger_source_run` and `run_source_job`) commit only after `run_source` returns. Any exception in stages 2–4 therefore rolls back every `Finding`, `Account`, `PipelineRun`, `RunStage`, `Artifact`, and `Notification` row created during the run, and leaves `source.checkpoint` unadvanced. Three concrete triggers exist in the code:
  1. **PROCESS**: `is_excluded_match` calls `re.compile(p, re.I)` for each admin-supplied exclusion pattern; an invalid pattern raises `re.error` (see scenario 14).
  2. **INGEST**: untrusted dump content is written to fixed-width columns with no length validation. `Finding.domain` is `String(255)`, `Finding.password_masked` is `String(512)`, `Finding.username` is `String(320)`, and `parse_ulp_line` caps only the username at 254. A host longer than 255 characters or a password longer than 512 characters raises `DataError` on PostgreSQL, aborting the run.
  3. **OUTPUT**: `WebhookPublisher.publish` calls `resp.raise_for_status()` with no try/except, so a single 4xx/5xx or timeout from the configured SIEM endpoint aborts the run after ingest has already succeeded.
- **Impact**: A single malformed line in a multi-GB Telegram or Secretline dump permanently blocks collection for that source: the run fails, nothing is committed, the checkpoint never advances, and the scheduler retries the same failing input indefinitely (scenario 12). A misconfigured or briefly unavailable SIEM webhook makes the platform unable to ingest anything at all — the pipeline treats a downstream observability sink as a hard dependency of data ingestion, so an outage in the SIEM becomes an outage in credential monitoring. Because P1-candidate notifications are created inside the same transaction as the findings, a webhook failure part-way through the output loop also discards the critical alerts already raised for earlier findings in that run. The failure is invisible to the analyst until they notice the absence of new findings.
- **Proof**:
  ```python
  # backend/app/pipeline/runner.py:130-145 — only FETCH is guarded
  except Exception as exc:
      await self._finish_stage(fetch_stage, StageStatus.FAILED, {}, f"{type(exc).__name__}: {exc}")
      ...
      return run

  # backend/app/pipeline/runner.py:147-168 — PROCESS unguarded; re.error escapes
  proc_stage = await self._start_stage(run.id, StageName.PROCESS)
  for obs in col_res.observations:
      norm_dom, src_url = normalize_domain_and_url(obs.domain, obs.source_url)
      ...
      if is_excluded_match(norm_dom, obs.username, exclusions):   # re.compile may raise
          rejected += 1
          continue

  # backend/app/pipeline/runner.py:170-263 — INGEST unguarded; DataError escapes
  ing_stage = await self._start_stage(run.id, StageName.INGEST)
  for obs, norm_dom, src_url, dedupe_key in accepted:
      ...
      finding = Finding(..., domain=norm_dom, ..., password_masked=mask_password(obs.password), ...)
      await self._findings.add(finding)                          # no per-row try/except

  # backend/app/pipeline/runner.py:283-320 — OUTPUT unguarded; webhook errors escape
  for f in created_findings:
      ...
      await self._publisher.publish_finding("dwmon.finding.created", dto, rule.output_settings)
  ```
  ```python
  # backend/app/publishers/sinks.py:41-47 — raise_for_status with no isolation
  async def publish(self, url: str, payload: dict[str, Any]) -> None:
      ...
      resp = await client.post(url, json=payload)
      resp.raise_for_status()          # aborts the whole ingest transaction
  ```
  ```python
  # backend/app/db/models.py:188-201 — fixed-width columns fed by untrusted content
  domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
  username: Mapped[str] = mapped_column(String(320), nullable=False)
  password_masked: Mapped[str] = mapped_column(String(512), nullable=False, default="")
  ```
  ```python
  # backend/app/collectors/base.py:87-91 — only the username is length-capped
  host, _ = normalize_domain_and_url(url_part, None)
  user = user.strip()
  if not host or not user or len(user) > 254:
      return None                       # host and password lengths unbounded
  ```
  ```python
  # backend/app/api/pipeline_routers.py:256-262 — commit happens only on success
  try:
      run = await runner.run_source(source_id, trigger="manual", dry_run=False)
      await session.commit()
  except LookupError as exc:
      raise HTTPException(status_code=404, detail=str(exc)) from exc
  # any other exception => no commit => full rollback => HTTP 500
  ```
- **Remediation**: Wrap each stage in its own `try/except` that records a `StageStatus.FAILED` (or `PARTIAL`) `RunStage` and continues where safe. Wrap the per-observation INGEST body in a `try/except` that increments a `rejected_oversize` / `errors` metric and skips the offending observation rather than aborting. Validate and truncate field lengths before constructing the `Finding` (`domain[:255]`, `password_masked[:512]`, `username[:320]`), or widen the columns. Isolate each sink in `CompositePublisher._dispatch` with a `try/except` that logs and records a `publish_failures` metric, and never let a webhook failure roll back ingest. Consider committing findings in a separate transaction from publishing, or using a transactional outbox so downstream delivery is retried independently. Use `run_status = PARTIAL` for runs that ingested but failed to publish.
- **Dynamic Test**:
  ```
  --- Trigger A: oversized observation aborts ingest ---
  1. Craft a ULP file with one normal line and one 300-character host:
       python3 - <<'EOF'
       print("https://identity.example.com:ceo@example.com:ValidPass123!")
       print("https://" + "a"*300 + ".com:user@example.com:ValidPass123!")
       EOF
       > /tmp/oversize.txt
  2. Upload it:
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/oversize.txt" -i | head -1
     Expected (vulnerable): HTTP 500 (DataError), not a partial success.
  3. Confirm the *valid* first line was also discarded:
       curl -sS "http://localhost:8000/api/v1/findings?username=ceo@example.com" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected (vulnerable): 0 — the whole transaction rolled back.
  4. Confirm no run row survives:
       curl -sS "http://localhost:8000/api/v1/runs?limit=5" -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'

  --- Trigger B: SIEM webhook failure discards ingested findings ---
  5. Configure a webhook that always returns 500:
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"output_settings":{"redis_streams_enabled":true,"webhook_enabled":true,\
              "webhook_url":"http://host.docker.internal:9099/always500","event_schema":"dwmon"}}'
  6. Upload a single valid credential:
       printf 'https://identity.example.com:cfo@example.com:ValidPass123!\n' > /tmp/one.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/one.txt" -i | head -1
     Expected (vulnerable): HTTP 500.
  7. Confirm the finding was NOT persisted despite ingest having succeeded:
       curl -sS "http://localhost:8000/api/v1/findings?username=cfo@example.com" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected (vulnerable): 0.
  8. Confirm no P1 notification survived either:
       curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true" \
         -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '[.items[] | select(.title | test("cfo@example.com"))] | length'
     Expected (vulnerable): 0.
  9. Control: disable the webhook and repeat step 6; the finding is now persisted.
  ```


### [EXPLOITABLE] Admin exclusion patterns are unvalidated regexes applied to untrusted content
- **Category**: Input validation / availability
- **File**: `backend/app/services/reclassify_service.py` (lines 62-64, 83-100); `backend/app/domain/classifiers.py` (lines 90-97); `backend/app/pipeline/runner.py` (line 156); `backend/app/api/schemas.py` (lines 149-154); `frontend/src/pages/SettingsPage.tsx` (lines 92-93, 180-188)
- **Endpoint**: `PATCH /api/v1/settings` (`exclusion_patterns`), `POST /api/v1/settings/reclassify`
- **Business Rule Violated**: Scope rules must be validated at write time and bounded at match time. A single global configuration value must not be able to disable collection for every source.
- **Issue**: `ScopeSettingsUpdateRequest.exclusion_patterns` is `list[str] | None` with no validator. `ReclassifyService.update_settings` stores the list verbatim. `is_excluded_match` recompiles every pattern with `re.compile(p, re.I)` on **every observation** in the PROCESS stage — a per-observation, per-pattern compile in the hot loop. An invalid pattern raises `re.error`, which is unguarded in PROCESS (scenario 13), so it aborts the run and rolls back everything. There is no complexity limit, so a catastrophically backtracking pattern is applied to attacker-controlled `domain` and `username` values taken directly from Telegram and Secretline dumps. `reclassify_all` calls `classify_identity`/`classify_severity` but never calls `is_excluded_match`, so adding an exclusion pattern does not retroactively suppress already-ingested false positives.
- **Impact**: One admin typo in the Settings exclusion textarea takes the entire collection pipeline offline for every source — the scope rule is global, so all sources fail at PROCESS on their next run, all runs roll back, all checkpoints stall, and the scheduler retries forever. The failure surfaces as generic HTTP 500s on manual runs and silent non-collection on scheduled runs, with no indication that the exclusion list is the cause. Separately, a pattern such as `(a+)+$` combined with a crafted username in a dump causes catastrophic backtracking in the API or worker process, giving an external content author a CPU-exhaustion primitive against the collection tier. The lack of retroactive application means the documented false-positive suppression workflow only affects future ingestion, so historical false positives remain in findings and in every plaintext export.
- **Proof**:
  ```python
  # backend/app/services/reclassify_service.py:62-64 — stored with no validation
  if exclusion_patterns is not None and exclusion_patterns != rule.exclusion_patterns:
      diff["exclusion_patterns"] = {"from": rule.exclusion_patterns, "to": exclusion_patterns}
      rule.exclusion_patterns = exclusion_patterns
  ```
  ```python
  # backend/app/domain/classifiers.py:90-97 — compiled per observation, unguarded
  def is_excluded_match(
      domain: str,
      username: str,
      exclusion_patterns: Iterable[str] = DEFAULT_EXCLUSION_PATTERNS,
  ) -> bool:
      """Return True if domain or username hits a false-positive exclusion regex."""
      compiled = [re.compile(p, re.I) for p in exclusion_patterns]   # re.error escapes
      return any(rx.search(domain) or rx.search(username) for rx in compiled)
  ```
  ```python
  # backend/app/pipeline/runner.py:147-158 — PROCESS has no try/except
  proc_stage = await self._start_stage(run.id, StageName.PROCESS)
  accepted: list[tuple[RawObservation, str, str | None, str]] = []
  rejected = 0
  for obs in col_res.observations:
      norm_dom, src_url = normalize_domain_and_url(obs.domain, obs.source_url)
      if not norm_dom or not obs.username:
          rejected += 1
          continue
      if is_excluded_match(norm_dom, obs.username, exclusions):   # raises on a bad pattern
          rejected += 1
          continue
  ```
  ```python
  # backend/app/api/schemas.py:149-154 — retention bounds are validated, regexes are not
  class ScopeSettingsUpdateRequest(BaseModel):
      company_domains: list[str] | None = None
      exclusion_patterns: list[str] | None = None                                  # unvalidated
      artifact_retention_max_mb: int | None = Field(default=None, ge=1, le=2048)   # validated
      artifact_retention_ttl_days: int | None = Field(default=None, ge=1, le=3650) # validated
      output_settings: dict[str, Any] | None = None
  ```
  `reclassify_all` (`reclassify_service.py:102-145`) iterates `list_all_active()` calling only `classify_identity` and `classify_severity` — `is_excluded_match` is never invoked, confirming that exclusions are not applied retroactively.
- **Remediation**: Add a `field_validator("exclusion_patterns")` that compiles each pattern with `re.compile` and rejects invalid ones with a 422, and reject patterns whose `re` complexity is unbounded (e.g. reject nested quantifiers, or enforce a maximum pattern length and use `regex` with a timeout, or pre-screen with a simple heuristic). Pre-compile the patterns once per run in `PipelineRunner` and pass the compiled list into `is_excluded_match` rather than recompiling per observation. Wrap the PROCESS stage in a `try/except` so a bad pattern degrades that source rather than the platform. Add retroactive exclusion handling to `reclassify_all` (soft-delete or flag previously ingested matches) so the Settings UI's exclusion semantics match analyst expectations.
- **Dynamic Test**:
  ```
  --- Trigger A: invalid regex takes the pipeline offline ---
  1. As Admin, save an invalid exclusion pattern:
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"exclusion_patterns":["(?:falsematch1|falsematch2|falsematch3)","([unclosed"]}' -i | head -1
     Expected (vulnerable): HTTP 200 — the invalid pattern is accepted and persisted.
  2. Upload a single valid credential (unrelated to the exclusion list):
       printf 'https://identity.example.com:cto@example.com:ValidPass123!\n' > /tmp/one.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/one.txt" -i | head -1
     Expected (vulnerable): HTTP 500.
  3. Confirm the failure is the regex, not the credential:
       docker compose logs api | grep -i "re.error\|unterminated\|missing ), unterminated" | tail -3
     Expected (vulnerable): a re.error traceback from is_excluded_match.
  4. Confirm the finding was not ingested (full rollback):
       curl -sS "http://localhost:8000/api/v1/findings?username=cto@example.com" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected (vulnerable): 0.
  5. Confirm every *other* source is now broken too (the scope rule is global):
       curl -sS -X POST http://localhost:8000/api/v1/sources/$ANY_SOURCE_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN" -i | head -1
     Expected (vulnerable): HTTP 500 for any source, not just the one tested.

  --- Trigger B: catastrophic backtracking from dump content ---
  6. Set a pathological but valid pattern:
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"exclusion_patterns":["(?:falsematch1|falsematch2|falsematch3)","(a+)+$"]}'
  7. Upload a ULP line whose username ends in a long non-matching run:
       python3 -c "print('https://x.example.com:' + 'a'*40 + '!:pw123456')" > /tmp/redos.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/redos.txt" \
         -w '\n%{time_total}\n' -o /dev/null
     Expected (vulnerable): the request hangs for a long time and the API worker
     pegs a CPU core; `docker stats api` shows sustained CPU.

  --- Trigger C: exclusions are not applied retroactively ---
  8. Confirm an already-ingested false positive survives a new exclusion:
       curl -sS "http://localhost:8000/api/v1/findings?domain=falsematch2" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'   # note N
       curl -sS -X POST http://localhost:8000/api/v1/settings/reclassify -H "Authorization: Bearer $ADMIN_TOKEN"
       curl -sS "http://localhost:8000/api/v1/findings?domain=falsematch2" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
     Expected (vulnerable): still N — reclassify never consults is_excluded_match.
  ```


### [EXPLOITABLE] Quota guard and 429/403 circuit breaker are dead code; `quota_alerts` can never fire
- **Category**: Entitlement / quota enforcement
- **File**: `backend/app/enrichers/quota.py` (lines 1-42); `backend/app/enrichers/hibp.py` (lines 19-40); `backend/app/pipeline/runner.py` (lines 191-195); `backend/app/api/routers.py` (lines 106-120); `backend/app/workers/tasks.py` (lines 62-80)
- **Endpoint**: `GET /api/v1/overview/stats` (`quota_alerts`), `POST /api/v1/sources/{id}/run`, ARQ job `run_source_job`
- **Business Rule Violated**: AGENTS.md §3: "metered OSINT enrichers stay quota-gated with `429`/`403` circuit breakers." The Overview dashboard's quota-alert indicator must reflect real enrichment-quota state.
- **Issue**: `QuotaGuard` is a fully implemented class with `consume()` and `trip_circuit()`, but a repository-wide search shows it is imported only by `backend/tests/unit/test_enrichers.py`. No production module constructs it. Consequently:
  - Nothing ever writes `sources.quota_state` — it is initialised to `{}` at creation (`pipeline_routers.py:196`, `cli.py:143,184`) and never mutated.
  - `PipelineRunner` constructs `HibpRangeEnricher()` with no quota wrapper and calls `await self._hibp.lookup_password(obs.password)` once per leaked password, inside the INGEST loop, with no throttling, no concurrency limit, no circuit breaker, and no quota.
  - A 429 or 403 from HIBP raises inside `lookup_password` via `resp.raise_for_status()`; `PipelineRunner` catches it broadly (`except Exception: hibp_count = None`) and silently continues, so rate limiting is invisible and the enrichment is silently lost rather than retried.
  - `GET /overview/stats` computes `quota_alerts` by reading `src.quota_state["circuit_open_until"]` for every enabled source. Since that key is never written, the counter is structurally always 0.
- **Impact**: The Overview dashboard displays a "quota alerts" indicator that can never fire, giving operators false assurance that enrichment quota is healthy. Meanwhile a large Telegram or Secretline dump containing N leaked plaintext passwords produces N sequential outbound HTTPS requests to `api.pwnedpasswords.com` with no rate control — for a 100k-credential dump that is 100k requests, which will trip HIBP's rate limiting. When it does, every subsequent lookup silently returns `None`, so `hibp_pwned_count` is populated as `NULL` rather than 0, and the findings are stored with no indication that enrichment failed. Analysts cannot distinguish "this password was not found in HIBP" from "enrichment never ran", and the `hibp_pwned_count` field — used in the UI and in ECS/OCSF SIEM events — becomes unreliable. The documented circuit-breaker protection against metered-source exhaustion does not exist in the running system.
- **Proof**:
  ```python
  # backend/app/enrichers/quota.py:9-42 — fully implemented, never instantiated in prod
  class QuotaGuard:
      """DB-backed quota tracker and HTTP 429/403 circuit breaker mutating `source.quota_state`."""
      def __init__(self, state: dict[str, Any]) -> None:
          self._state = state
      def consume(self, count: int = 1, now: datetime | None = None) -> None: ...
      def trip_circuit(self, status_code: int, now: datetime | None = None, cooldown_minutes: int = 60) -> None: ...
  ```
  Repository-wide search for `QuotaGuard|QuotaCircuitOpenError|trip_circuit` returns only
  `backend/app/enrichers/quota.py` (definition) and `backend/tests/unit/test_enrichers.py` (tests).
  No `quota_state` write exists anywhere in `backend/app`.
  ```python
  # backend/app/pipeline/runner.py:191-195 — unguarded per-credential call, silent failure
  hibp_count: int | None = None
  if pw_stat == PasswordStatus.LEAKED:
      try:
          hibp_count = await self._hibp.lookup_password(obs.password)   # no quota, no throttle
      except Exception:
          hibp_count = None                                            # 429 swallowed silently
  ```
  ```python
  # backend/app/enrichers/hibp.py:27-32 — rate-limit response raises, then is swallowed
  if self._client is not None:
      resp = await self._client.get(url, headers=headers, timeout=15.0)
  else:
      async with httpx.AsyncClient(timeout=15.0) as client:
          resp = await client.get(url, headers=headers)
  resp.raise_for_status()          # 429/403 -> exception -> caught above -> None
  ```
  ```python
  # backend/app/api/routers.py:109-120 — reads a key that is never written
  quota_alerts = 0
  for src in enabled_sources:
      raw_until = (src.quota_state or {}).get("circuit_open_until")   # always absent
      if raw_until:
          ...
          if until > now:
              quota_alerts += 1
  ```
  ```python
  # backend/app/workers/tasks.py:79 and backend/app/api/pipeline_routers.py:165 — no guard wired
  hibp=HibpRangeEnricher(),
  ```
- **Remediation**: Wire `QuotaGuard` into the pipeline: construct it from `source.quota_state` in `PipelineRunner` (or a thin `EnricherService`), call `consume(1)` before each `lookup_password`, call `trip_circuit(resp.status_code)` on 429/403, and persist the mutated `quota_state` back to the source in the same transaction as the ingest. Add a configurable daily `limit` per source and a cooldown. Distinguish "not found" (`0`) from "not attempted" (`None`) in `hibp_pwned_count`, and record an enrichment-failure metric on the `RunStage` so silent 429s are visible. Add an integration test asserting that a 429 from a stubbed HIBP endpoint sets `circuit_open_until` and that `/overview/stats` then reports `quota_alerts >= 1`. Consider batching or caching by SHA-1 prefix to reduce request volume.
- **Dynamic Test**:
  ```
  1. Confirm no production code path writes quota_state:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT name, quota_state FROM sources;"
     Expected (vulnerable): every row is {} — the column is never populated.
  2. Confirm the dashboard counter is structurally zero:
       curl -sS http://localhost:8000/api/v1/overview/stats -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq .quota_alerts
     Expected (vulnerable): 0, regardless of enrichment activity.
  3. Confirm there is no request throttling. Ingest a ULP file with many leaked passwords
     and count outbound HIBP calls (e.g. via a proxy or by timing):
       python3 -c "
       for i in range(200):
           print(f'https://identity.example.com:user{i}@example.com:ValidPass{i}!')
       " > /tmp/many.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/many.txt" \
         -w '\n%{time_total}\n' -o /dev/null
     Expected (vulnerable): 200 sequential HTTPS requests with no delay and no cap;
     the run takes minutes and no quota_state is written afterwards.
  4. Confirm rate-limit responses are silently swallowed. Point the enricher at a stub
     returning 429 (or observe a real 429 from HIBP under load), then inspect:
       curl -sS "http://localhost:8000/api/v1/findings?limit=5" -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '.items[] | {username, hibp_pwned_count}'
     Expected (vulnerable): hibp_pwned_count is null — indistinguishable from "not attempted".
  5. Confirm no circuit breaker opens:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT name, quota_state FROM sources;"
       curl -sS http://localhost:8000/api/v1/overview/stats -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq .quota_alerts
     Expected (vulnerable): quota_state still {}, quota_alerts still 0.
  6. Control: run the unit tests to show QuotaGuard itself works in isolation:
       cd backend && uv run pytest tests/unit/test_enrichers.py -q
     Expected: passes — proving the class is correct but unwired.
  ```


### [EXPLOITABLE] Secretline dry run registers external accounts, and transient download failures permanently skip files
- **Category**: Workflow / side-effect containment
- **File**: `backend/app/collectors/custom/secretline.py` (lines 110-160, 212-261, 294-315); `backend/app/api/pipeline_routers.py` (lines 229-244)
- **Endpoint**: `POST /api/v1/sources/{source_id}/test` (dry run), `POST /api/v1/sources/{source_id}/run`
- **Business Rule Violated**: AGENTS.md §1: "Passive collection only ... No darknet registration, no paid services, no interaction with threat actors." A dry run must be side-effect free — it exists to preview configuration, not to act on external services.
- **Issue**: Two distinct defects in the same collector.
  1. **Dry run is not side-effect free.** `_collect_sync` calls `self._opener_factory(cookie_path, base_url)` at line 227, *before* the `if dry_run or not targets:` early return at line 254. `_build_authenticated_opener` performs live HTTP requests to `secretline.top`, and if the response redirects to `/login` it fetches `/register`, solves the arithmetic captcha, **submits a registration form with a freshly generated username and password**, and writes the resulting cookies to `scratch_dir/secretline_cookies.json` with mode `0600`. None of this is gated on `dry_run`. The UI's "Dry run" button in `SourcesPage` therefore creates real accounts on a third-party dark-web-adjacent site.
  2. **Transient download failures permanently advance the checkpoint.** In the download loop, a failed download (`if not ok:`) executes `seen_list.append(fid)` at line 304, exactly like a successfully processed file. The `finally` block then unlinks the destination. On the next run, `targets = [v for fid, v in items.items() if fid not in known_ids and not v["is_vip"]]` excludes that `fid` forever. The same pattern applies to `locked2/no-mirrors` at line 296, which is arguably terminal, but `dl-failed` covers transient conditions: mirror timeouts (`subprocess.TimeoutExpired`), `--speed-limit` aborts, `megadl` non-zero exits, and temporary 5xx from pixeldrain/mediafire.
- **Impact**:
  1. Every dry run against a source whose cookie jar has expired or is missing registers a brand-new account on `secretline.top`, with a random `mon_<hex>` username. Repeated dry runs (a normal part of iterating on source configuration) create an unbounded number of accounts on an external service — a direct violation of the stated passive-collection constraint, and a reputational and legal exposure for the security team. It also means the "Dry run" affordance is misleading: analysts reasonably believe it is safe to click repeatedly.
  2. A dump that fails to download once is silently and permanently excluded from monitoring. Because the checkpoint is persisted and there is no retry list or failure counter, the omission is invisible: `metrics` reports `targets` and `scanned` counts but nothing distinguishes "no mirrors available" from "download timed out". For a platform whose purpose is to detect exposed credentials, permanently skipping a dump because of a transient network error is a silent monitoring blind spot.
- **Proof**:
  ```python
  # backend/app/collectors/custom/secretline.py:225-227 — opener built BEFORE the dry_run check
  cookie_path = scratch_dir / "secretline_cookies.json"
  dl_dir = scratch_dir / "sl_dl"
  opener = self._opener_factory(cookie_path, base_url)   # live HTTP + possible registration
  ```
  ```python
  # backend/app/collectors/custom/secretline.py:138-159 — auto-registration, no dry_run gate
  resp = opener.open(f"{base_url}/", timeout=20)
  if "/login" not in resp.geturl():
      return opener
  reg_html = opener.open(f"{base_url}/register", timeout=20).read().decode("utf-8", "ignore")
  tok, ans = SecretlineCollector.solve_captcha(reg_html)
  body = urllib.parse.urlencode({
      "username": f"mon_{secrets.token_hex(4)}",      # new external account
      "password": secrets.token_urlsafe(14),
      "captcha_token": tok, "captcha": ans,
  }).encode()
  resp = opener.open(urllib.request.Request(f"{base_url}/register", data=body), timeout=20)
  ...
  cookie_path.write_text(json.dumps(cookies), encoding="utf-8")   # side effect on disk
  os.chmod(cookie_path, 0o600)
  ```
  ```python
  # backend/app/collectors/custom/secretline.py:254-261 — dry_run check comes too late
  if dry_run or not targets:
      now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
      return CollectorResult(
          observations=[],
          updated_checkpoint=None if dry_run else {"seen_ids": seen_list, "last_run": now_str},
          ...
      )
  ```
  ```python
  # backend/app/collectors/custom/secretline.py:299-315 — transient failure advances the checkpoint
  dest = dl_dir / f"{fid}.txt"
  try:
      ok = self._downloader(mirrors, dest, max_bytes)
      if not ok:
          logs.append(f"[{idx}/{len(targets)}] {fid} dl-failed: {title}")
          seen_list.append(fid)          # <- permanently skipped, never retried
          continue
      ...
  finally:
      dest.unlink(missing_ok=True)
  ```
  ```python
  # backend/app/collectors/custom/secretline.py:251 — next run excludes it forever
  targets = [v for fid, v in items.items() if fid not in known_ids and not v["is_vip"]]
  ```
  `_download_file` (lines 162-210) returns `False` for `subprocess.TimeoutExpired` on `megadl`, for `curl` non-zero exits, and for zero-byte downloads — all transient conditions.
- **Remediation**: Move the `dry_run` early-return above the opener construction, or add a `dry_run` parameter to `_opener_factory`/`_build_authenticated_opener` so a dry run never registers, never authenticates, and never writes the cookie file. If a dry run needs to verify reachability, use an unauthenticated `GET /` and report status only. For the download loop, distinguish terminal from transient outcomes: append to `seen_list` only for `locked2/no-mirrors` and successful scans; for `dl-failed`, track the id in a separate `checkpoint["failed_ids"]` list with an attempt counter and retry up to N times before promoting it to `seen_ids`. Log and surface the skipped count in `metrics` so operators can see permanent omissions.
- **Dynamic Test**:
  ```
  --- Trigger A: dry run registers an external account ---
  1. Point a secretline source at a local HTTP stub that mimics the site
     (serve `/` redirecting to `/login`, and `/register` with a captcha form):
       # minimal stub: GET / -> 302 /login ; GET /register -> captcha HTML ;
       # POST /register -> 302 / ; log every request to /tmp/stub.log
  2. Remove any existing cookie jar so the opener must register:
       docker compose exec worker-fast rm -f /var/lib/dwmon/scratch/secretline_cookies.json
  3. Invoke a DRY RUN:
       curl -sS -X POST http://localhost:8000/api/v1/sources/$SL_SRC_ID/test \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '{status, metrics}'
     Expected (vulnerable): HTTP 200, and the stub log shows a POST to /register.
  4. Confirm the registration side effect on disk:
       docker compose exec worker-fast ls -l /var/lib/dwmon/scratch/secretline_cookies.json
     Expected (vulnerable): the cookie file was created by the dry run.
  5. Repeat step 3 several times and count distinct registered usernames in the stub log:
       docker compose exec worker-fast sh -c 'grep -c "mon_" /tmp/stub.log'
     Expected (vulnerable): one new account per dry run — unbounded.
  6. Confirm the run was correctly flagged as a dry run (so the side effect is the only defect):
       curl -sS "http://localhost:8000/api/v1/runs?source_id=$SL_SRC_ID&limit=1" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.items[0].trigger'
     Expected: "dry_run".

  --- Trigger B: transient download failure permanently skips a dump ---
  7. Configure the stub so the pixeldrain mirror URL returns 503 for file id F1
     on the first run, then 200 on the second.
  8. Run the source for real:
       curl -sS -X POST http://localhost:8000/api/v1/sources/$SL_SRC_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.metrics'
     Expected (vulnerable): logs contain "dl-failed" for F1, and the run succeeds.
  9. Confirm F1 is now permanently excluded:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT checkpoint->'seen_ids' FROM sources WHERE id='$SL_SRC_ID';"
     Expected (vulnerable): F1 is present in seen_ids despite never being scanned.
  10. Fix the mirror (return 200) and re-run:
       curl -sS -X POST http://localhost:8000/api/v1/sources/$SL_SRC_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.metrics'
     Expected (vulnerable): F1 is not in targets; metrics.scanned does not include it —
     the dump is lost permanently.
  ```


### [EXPLOITABLE] Notification read-state is global and writable by any authenticated user
- **Category**: Role / workflow boundary
- **File**: `backend/app/api/pipeline_routers.py` (lines 313-342); `backend/app/repositories/sqlalchemy.py` (lines 313-341); `backend/app/db/models.py` (lines 227-241); `backend/app/pipeline/runner.py` (lines 138-143, 308-315)
- **Endpoint**: `PATCH /api/v1/notifications/{notification_id}/read`, `GET /api/v1/notifications`
- **Business Rule Violated**: Read-only principals must not mutate application state. Alert acknowledgement must be per-user and attributable, so that one analyst cannot suppress an alert for the whole team.
- **Issue**: `mark_notification_read` depends only on `get_current_user` — no `require_roles`, no scope requirement. Any authenticated principal, including `read_only`, can mark any notification read. The `Notification` model has no `user_id` and no per-user read state; `read` is a single global boolean. `list_notifications` likewise has no ownership filter, so all users see the same global list. There is no audit event for acknowledgement, no bulk-clear, and no way to distinguish who suppressed an alert. The frontend `NotificationsPage` renders the same global list with no role gating on the read action.
- **Impact**: The P1-candidate notification is the platform's primary escalation signal for exposed company credentials (`level="critical"`, `title=f"New P1 candidate: {f.username}"`). Any authenticated user — including a read-only account, or a holder of a minimally-scoped `findings:read` API key — can mark it read and thereby remove it from every other analyst's unread view. Because there is no audit event and no per-user state, the suppression is undetectable and unrecoverable: the notification row is mutated in place with no history. Combined with the API-key lifecycle gaps in scenario 4 (no revocation, no expiry), a single low-privilege credential can quietly and permanently blind the team's P1 alerting. The same applies to pipeline-failure notifications, which are the only signal that collection has stopped.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:332-342 — no require_roles, no ownership check
  @pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
  async def mark_notification_read(
      notification_id: UUID,
      _user: User = Depends(get_current_user),        # any role incl. read_only
      session: AsyncSession = Depends(get_session),
  ) -> NotificationOut:
      row = await SqlAlchemyNotificationRepository(session).mark_read(notification_id)
      if row is None:
          raise HTTPException(status_code=404, detail="Notification not found")
      await session.commit()
      return NotificationOut.model_validate(row)     # no AuditEvent written
  ```
  ```python
  # backend/app/repositories/sqlalchemy.py:336-341 — global mutation, no user dimension
  async def mark_read(self, notification_id: UUID) -> Notification | None:
      row = await self._s.get(Notification, notification_id)
      if row is not None:
          row.read = True
          await self._s.flush()
      return row
  ```
  ```python
  # backend/app/db/models.py:227-241 — no user_id, single global read flag
  class Notification(Base):
      __tablename__ = "notifications"
      id: Mapped[UUID] = ...
      level: Mapped[str] = ...
      title: Mapped[str] = ...
      body: Mapped[str] = ...
      run_id: Mapped[UUID | None] = ...
      finding_id: Mapped[UUID | None] = ...
      read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
      created_at: Mapped[datetime] = ...
  ```
  ```python
  # backend/app/pipeline/runner.py:308-315 — the P1 signal this endpoint can suppress
  if f.severity == Severity.P1_CANDIDATE.value:
      await self._notifications.notify(
          level="critical",
          title=f"New P1 candidate: {f.username}",
          body=f"Exposed plaintext on {f.domain} ({f.source_label})",
          run_id=run.id, finding_id=f.id,
      )
  ```
  `SqlAlchemyNotificationRepository.list_notifications` (lines 322-334) filters only on `unread_only` — there is no `user_id` predicate because the column does not exist.
- **Remediation**: Add a `notification_reads` join table (`notification_id`, `user_id`, `read_at`) and derive `read` per user, or add a `user_id` column and fan out one row per recipient. Restrict `PATCH /notifications/{id}/read` to `require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")` — a read-only principal should not mutate state. Write an `AuditEvent` (`action="notification.read"`, `actor`, `target_id`) so suppression is attributable. Consider making critical P1 notifications non-dismissible until the linked finding's `verification_status` changes.
- **Dynamic Test**:
  ```
  1. Generate a real P1-candidate notification (upload a sensitive-host credential):
       printf 'https://identity.example.com:vp@example.com:ValidPass123!\n' > /tmp/p1.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/p1.txt" > /dev/null
  2. As Admin, confirm the unread critical alert exists:
       NID=$(curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true" \
         -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq -r '.items[] | select(.level=="critical") | .id' | head -1)
       echo "$NID"
  3. As a READ-ONLY user, mark it read:
       curl -sS -X PATCH "http://localhost:8000/api/v1/notifications/$NID/read" \
         -H "Authorization: Bearer $READONLY_TOKEN" -i | head -1
     Expected (vulnerable): HTTP 200 — a read-only principal mutated state.
  4. Confirm the alert is now suppressed for the Admin too (global state):
       curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true" \
         -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '[.items[] | select(.id=="'"$NID"'")] | length'
     Expected (vulnerable): 0 — the P1 alert is gone from every analyst's unread view.
  5. Confirm there is no audit record of the suppression:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '[.items[] | select(.action | test("notification"; "i"))] | length'
     Expected (vulnerable): 0.
  6. Confirm the read flag is a single global boolean with no user dimension:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "\d notifications"
     Expected (vulnerable): no user_id column and no notification_reads table.
  7. Control: verify the same read-only token cannot perform a genuinely gated mutation:
       curl -sS -X PATCH "http://localhost:8000/api/v1/findings/$FID" \
         -H "Authorization: Bearer $READONLY_TOKEN" -H "Content-Type: application/json" \
         -d '{"severity":"p3"}' -i | head -1
     Expected: HTTP 403 — proving the role boundary exists elsewhere but not here.
  ```


### [EXPLOITABLE] No last-admin protection and no non-empty scope validation
- **Category**: Role / configuration business rule
- **File**: `backend/app/api/routers.py` (lines 199-269); `backend/app/services/reclassify_service.py` (lines 44-100); `backend/app/services/auth_service.py` (lines 24-50)
- **Endpoint**: `PATCH /api/v1/users/{user_id}`, `PATCH /api/v1/settings`
- **Business Rule Violated**: At least one active administrator must always remain, and the monitored scope must be non-empty. A security-monitoring platform must not be able to lock out all administrators or silently disable all company-scope detection through ordinary configuration changes.
- **Issue**:
  1. **No last-admin protection.** `update_user_route` blocks an admin from deactivating or demoting *themselves* (`target.id == admin.id`), but nothing counts remaining active admins. Two admins can each demote or deactivate the other, or a single admin can deactivate every other admin and then be deactivated via a second admin-scoped API key, leaving zero administrators. There is no in-band recovery path — only `dwmon create-admin` on the host, which requires container and database access.
  2. **Empty scope is accepted.** `ScopeSettingsUpdateRequest.company_domains` and `exclusion_patterns` are `list[str] | None` with no minimum length. `update_settings` normalises `company_domains` to `sorted({d.strip().lower() for d in company_domains if d.strip()})`, which for an empty or whitespace-only input yields `[]`, and stores it. With `company_domains == []`, `is_company_host` always returns `False`, `classify_identity` returns `EXTERNAL_SITE` for every observation, and `classify_severity` returns at most `p3`. There is no confirmation prompt, no warning, and no validation error. The Settings UI's `handleSave` splits the textarea on newlines and filters empties, so clearing the box and clicking Save sends `[]`.
  3. **Exclusion patterns can be emptied** with the same effect in reverse: `is_excluded_match` returns `False` for everything, so all false-positive suppression stops.
- **Impact**: A single compromised or careless admin action can either lock the platform out of all administrative functions or silently disable all company-scope severity classification. The latter is the more dangerous case: after clearing `company_domains`, the platform continues to collect and store credentials and continues to display findings, but no finding can ever be classified above `p3`, no `p1_candidate` notification is ever generated, and no `p1_candidate` SIEM event is ever published. The Overview dashboard's severity breakdown will show a plausible-looking distribution with no P1s, and nothing indicates that the scope is empty. This is a silent, total failure of the platform's core detection function, achievable through the ordinary Settings UI.
- **Proof**:
  ```python
  # backend/app/api/routers.py:240-248 — only self-protection, no last-admin count
  if target.id == admin.id:
      if body.active is False:
          raise HTTPException(status_code=400, detail="Cannot deactivate your own account")
      if body.role is not None and body.role != Role.ADMIN:
          raise HTTPException(status_code=400, detail="Cannot demote your own account")
  # no query for COUNT(*) WHERE role='admin' AND active=true
  ```
  ```python
  # backend/app/api/routers.py:249-268 — any other admin can be demoted/deactivated
  diff: dict[str, str | bool] = {}
  if body.role is not None and body.role.value != target.role:
      diff["role"] = body.role.value
  if body.active is not None and body.active != target.active:
      diff["active"] = body.active
  ...
  updated = await auth_svc.update_user(target, role=body.role, active=body.active, password=body.password)
  ```
  ```python
  # backend/app/services/reclassify_service.py:56-64 — empty lists accepted and stored
  if company_domains is not None:
      normalized = sorted({d.strip().lower() for d in company_domains if d.strip()})
      if normalized != sorted(rule.company_domains):
          diff["company_domains"] = {"from": rule.company_domains, "to": normalized}
          rule.company_domains = normalized        # [] is a valid stored value
  if exclusion_patterns is not None and exclusion_patterns != rule.exclusion_patterns:
      diff["exclusion_patterns"] = {"from": rule.exclusion_patterns, "to": exclusion_patterns}
      rule.exclusion_patterns = exclusion_patterns  # [] is a valid stored value
  ```
  ```python
  # backend/app/domain/classifiers.py:42-47, 139-155 — empty scope collapses classification
  def is_company_host(host, company_domains) -> bool:
      clean = host.strip().lower().strip(".")
      if not clean:
          return False
      return any(clean == dom or clean.endswith(f".{dom}") for dom in (d.lower() for d in company_domains))
      # any([]) is False -> no host is ever a company host

  def classify_identity(domain, username, company_domains) -> IdentityClass:
      domains_set = {d.lower() for d in company_domains}      # empty set
      edom = email_domain(username)
      if edom and edom in domains_set:                        # never true
          return IdentityClass.COMPANY_EMAIL
      ...
      return IdentityClass.EXTERNAL_SITE                      # everything lands here
  ```
  ```tsx
  // frontend/src/pages/SettingsPage.tsx:92-93 — clearing the textarea sends []
  company_domains: domainsText.split("\n").map((s) => s.trim()).filter(Boolean),
  exclusion_patterns: exclusionsText.split("\n").map((s) => s.trim()).filter(Boolean),
  ```
- **Remediation**: In `update_user_route`, before applying a demotion or deactivation, count active admins (`SELECT COUNT(*) FROM users WHERE role='admin' AND active=true AND id != :target_id`) and reject with 409 if the result is zero. Apply the same check when demoting to a non-admin role. In `update_settings`, reject `company_domains` that normalises to an empty list with a 422, and require an explicit `confirm_scope_change: true` flag (or a two-step confirmation) for any scope reduction. Add a UI warning when the domains textarea is empty and disable Save. Consider alerting (notification + audit event with a distinct action) whenever the scope is reduced, since a scope reduction is a security-relevant event.
- **Dynamic Test**:
  ```
  --- Trigger A: last-admin lockout ---
  1. Create a second admin:
       curl -sS -X POST http://localhost:8000/api/v1/users \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"username":"admin2","password":"Admin2Password!","role":"admin"}' | jq -r .id
  2. As admin2, deactivate the original admin:
       A2=$(curl -sS -X POST http://localhost:8000/api/v1/auth/login \
         -H "Content-Type: application/json" \
         -d '{"username":"admin2","password":"Admin2Password!"}' | jq -r .access_token)
       curl -sS -X PATCH http://localhost:8000/api/v1/users/$ADMIN1_ID \
         -H "Authorization: Bearer $A2" -H "Content-Type: application/json" \
         -d '{"active":false}' | jq '{username, role, active}'
     Expected (vulnerable): HTTP 200, active=false.
  3. Confirm the self-protection does not fire for admin2 (it targets a different user):
       curl -sS -X PATCH http://localhost:8000/api/v1/users/$ADMIN2_ID \
         -H "Authorization: Bearer $A2" -H "Content-Type: application/json" \
         -d '{"role":"analyst"}' | jq '{username, role, active}'
     Expected (vulnerable): HTTP 200, role=analyst — the last admin demotes themselves
     via the target-id check being bypassed by using their own key against their own row
     only after admin1 is gone; if blocked, use a second admin-scoped API key instead.
  4. Confirm zero active admins remain and no in-band recovery exists:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT count(*) FROM users WHERE role='admin' AND active=true;"
       curl -sS http://localhost:8000/api/v1/users -H "Authorization: Bearer $A2" -i | head -1
     Expected (vulnerable): count = 0 (or 1 with no way to reach it), and every admin route 403s.
  5. Confirm recovery requires host access:
       docker compose exec api dwmon create-admin --username rescue --password 'RescuePass123!'

  --- Trigger B: empty scope silently disables all P1 detection ---
  6. Note the current P1 count:
       curl -sS "http://localhost:8000/api/v1/findings?severity=p1_candidate" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
  7. Clear the scope (or do it in the UI: empty the "Company domains" textarea, click Save):
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"company_domains":[]}' -i | head -1
     Expected (vulnerable): HTTP 200 with company_domains [].
  8. Reclassify and confirm all P1s collapse:
       curl -sS -X POST http://localhost:8000/api/v1/settings/reclassify -H "Authorization: Bearer $ADMIN_TOKEN"
       curl -sS "http://localhost:8000/api/v1/findings?severity=p1_candidate" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
       curl -sS "http://localhost:8000/api/v1/findings?severity=p3" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
     Expected (vulnerable): P1 count is 0; every former company finding is now p3.
  9. Ingest a brand-new sensitive-host credential and confirm no P1 is produced:
       printf 'https://identity.example.com:ciso@example.com:ValidPass123!\n' > /tmp/p1b.txt
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/p1b.txt" > /dev/null
       curl -sS "http://localhost:8000/api/v1/findings?username=ciso@example.com" \
         -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.items[0] | {identity_class, severity}'
     Expected (vulnerable): identity_class "external_site", severity "p3" — no P1 alert.
  10. Confirm no warning was surfaced anywhere:
       curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true" \
         -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '[.items[] | select(.title | test("scope|domain"; "i"))] | length'
     Expected (vulnerable): 0.
  ```


### [EXPLOITABLE] Source-kind enum and collector registry disagree
- **Category**: Workflow / configuration consistency
- **File**: `backend/app/domain/enums.py` (lines 40-45); `backend/app/workers/tasks.py` (lines 33-39); `backend/app/api/pipeline_routers.py` (lines 44-51, 111, 187-197, 229-262); `backend/app/cli.py` (lines 132-151); `frontend/src/pages/SourcesPage.tsx` (lines 43-49, 343, 372-376)
- **Endpoint**: `POST /api/v1/sources`, `POST /api/v1/sources/{id}/run`, `POST /api/v1/sources/{id}/test`
- **Business Rule Violated**: The set of source kinds creatable through the API must match the set of collectors registered in the worker registry. A source that can be created but can never run is a configuration trap; a collector that exists but cannot be configured through the API is an unusable feature.
- **Issue**: The two vocabularies are disjoint in both directions:
  - `SourceKind` = `{telegram_channel, telegram_bot, web_bs4, rest_api, manual_upload}`. It has **no `secretline` member**.
  - `build_default_registry()` registers `{web_bs4, manual_upload, secretline, telegram_channel}`. It has **no `rest_api` and no `telegram_bot`**.
  - Because `SourceCreateRequest.kind` is typed `SourceKind`, `POST /sources` with `kind="secretline"` is rejected with 422 — the Secretline collector is unreachable through the API and the UI, even though it is the platform's second most important collector and `dwmon import-checkpoints` seeds `secretline-free` sources directly through the ORM, bypassing the enum.
  - Conversely, `rest_api` and `telegram_bot` are creatable. `SourceOut.kind` is a plain `str`, so the mismatch is invisible on read. `POST /sources/{id}/run` calls `self._registry.get(source.kind)`, which raises `KeyError`. `KeyError` is a subclass of `LookupError`, so the route's `except LookupError` converts it to a 404 with `detail="Unsupported collector kind: 'rest_api'"` — a misleading status for a configuration error. The UI hides `telegram_bot` from the "New source" dialog and disables its `Run` button, but `rest_api` is fully exposed: creatable in the dialog and runnable (to a 404) from the list.
- **Impact**: An admin following the UI can create a `rest_api` source, configure it, enable it, and assign it a cron — and it will never collect anything. The scheduler will enqueue it (it is not `manual_upload`, so `tick_once` does not skip it), `run_source_job` will raise `KeyError`, and the run will fail every time with no findings and no collector output. The `telegram_bot` case is masked by the client-side `Run` disable, but the source can still be created via the API and will be enqueued by the scheduler identically. Meanwhile the Secretline collector — which the architecture document, the CLI, and the checkpoint importer all treat as a first-class source — cannot be created or reconfigured through the admin UI at all, so its `base_url`, `max_bytes`, `rg_pattern`, and delays are only settable by editing the database or re-running the CLI. This is a functional gap that also weakens the audit story: scope-relevant collector parameters for Secretline cannot be changed through the audited Settings/Sources path.
- **Proof**:
  ```python
  # backend/app/domain/enums.py:40-45 — no secretline member
  class SourceKind(StrEnum):
      TELEGRAM_CHANNEL = "telegram_channel"
      TELEGRAM_BOT = "telegram_bot"
      WEB_BS4 = "web_bs4"
      REST_API = "rest_api"
      MANUAL_UPLOAD = "manual_upload"
  ```
  ```python
  # backend/app/workers/tasks.py:33-39 — no rest_api, no telegram_bot
  def build_default_registry() -> CollectorRegistry:
      reg = CollectorRegistry()
      reg.register(WebBs4Collector())          # web_bs4
      reg.register(ManualUploadCollector())    # manual_upload
      reg.register(SecretlineCollector())      # secretline  <- not in SourceKind
      reg.register(TelegramChannelCollector()) # telegram_channel
      return reg
  ```
  ```python
  # backend/app/api/pipeline_routers.py:46 — the enum gates creation
  class SourceCreateRequest(BaseModel):
      name: str = Field(min_length=1, max_length=128)
      kind: SourceKind                          # secretline -> 422
  ```
  ```python
  # backend/app/pipeline/runner.py:111 — KeyError (a LookupError) on unrunnable kinds
  plugin = self._registry.get(source.kind)
  # backend/app/api/pipeline_routers.py:256-261 — converted to a misleading 404
  except LookupError as exc:
      raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
  ```
  ```python
  # backend/app/cli.py:132-151 — the CLI bypasses the enum entirely
  src = Source(name="secretline-free", kind="secretline", queue="fast", enabled=True,
               cron_expr="0 5 * * *", catch_up=True,
               config={"base_url": "https://secretline.top"},
               checkpoint=checkpoint, quota_state={})
  ```
  ```tsx
  // frontend/src/pages/SourcesPage.tsx:372-376 — telegram_bot hidden, rest_api exposed
  data={SOURCE_KINDS.filter((k) => k !== "manual_upload" && k !== "telegram_bot").map((k) => ({
    value: k, label: SOURCE_KIND_LABELS[k] ?? k,
  }))}
  // frontend/src/pages/SourcesPage.tsx:343 — Run disabled for telegram_bot only
  disabled={src.kind === "telegram_bot"}
  ```
  `backend/app/workers/scheduler.py:71-72` skips only `SourceKind.MANUAL_UPLOAD`, so `rest_api` and `telegram_bot` sources are enqueued on schedule and fail every time.
- **Remediation**: Reconcile the two vocabularies. Add `SECRETLINE = "secretline"` to `SourceKind` (or rename the collector's `kind` to `rest_api` and update the CLI), and either implement a `telegram_bot` collector or remove `TELEGRAM_BOT` and `REST_API` from the enum and from `SOURCE_KINDS` in the UI. Add a startup assertion in `create_app`/`startup` that `set(SourceKind) - {"telegram_bot"} ⊆ registry.list_kinds()` so the two can never drift again. In `PipelineRunner`, raise a distinct `UnsupportedSourceKindError` mapped to 422 (not 404) so operators see a configuration error rather than a missing resource. In `tick_once`, skip sources whose kind has no registered collector and emit a single notification instead of enqueueing a job that will always fail.
- **Dynamic Test**:
  ```
  1. Confirm a secretline source cannot be created through the API:
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"sl-probe","kind":"secretline","queue":"fast",\
              "config":{"base_url":"https://secretline.top"}}' -i | head -1
     Expected (vulnerable): HTTP 422 — "secretline" is not a valid SourceKind.
  2. Confirm the collector IS registered in the running worker:
       docker compose exec worker-fast python -c \
         "from app.workers.tasks import build_default_registry; print(build_default_registry().list_kinds())"
     Expected (vulnerable): ['manual_upload', 'secretline', 'telegram_channel', 'web_bs4']
     — secretline is available but unreachable via the API.
  3. Confirm a CLI-seeded secretline source exists and is not editable by kind:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT name, kind FROM sources;"
     Expected: a row with kind='secretline' created by import-checkpoints.
  4. Confirm rest_api is creatable but unrunnable:
       SRC=$(curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"rest-probe","kind":"rest_api","queue":"fast","enabled":true,\
              "cron_expr":"0 5 * * *","config":{"base_url":"https://api.example.invalid"}}' | jq -r .id)
       curl -sS -X POST "http://localhost:8000/api/v1/sources/$SRC/run" \
         -H "Authorization: Bearer $ADMIN_TOKEN" -i | head -1
     Expected (vulnerable): HTTP 404 with detail "Unsupported collector kind: 'rest_api'"
     — a 404 for a configuration error.
  5. Confirm the scheduler enqueues it anyway (it is not manual_upload):
       docker compose logs scheduler | grep -i "rest-probe"
     Expected (vulnerable): "Enqueued source=rest-probe" — jobs are enqueued that can never succeed.
  6. Confirm the UI offers rest_api in the "New source" dialog (only telegram_bot is filtered):
       open /sources -> "New source" -> inspect the Source kind dropdown.
     Expected (vulnerable): "REST API" is selectable.
  7. Confirm telegram_bot is creatable via the API despite the UI filter:
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"bot-probe","kind":"telegram_bot","queue":"fast","enabled":true}' -i | head -1
     Expected (vulnerable): HTTP 201 — the client-side filter is not a server-side control.
  ```


### Likely Exploitable

### [LIKELY EXPLOITABLE] No concurrency guard on runs of the same source
- **Category**: Race conditions & concurrency abuse
- **File**: `backend/app/api/pipeline_routers.py` (lines 229-262); `backend/app/pipeline/runner.py` (lines 82-103, 180-183, 197-214, 253-256); `backend/app/workers/tasks.py` (lines 58-83); `backend/app/repositories/sqlalchemy.py` (lines 92-94, 125-128, 142-144)
- **Endpoint**: `POST /api/v1/sources/{source_id}/run`, `POST /api/v1/sources/{source_id}/test`, ARQ job `run_source_job`
- **Business Rule Violated**: At most one pipeline run per source may be in flight at a time. Checkpoint advancement, account counters, and duplicate suppression must be atomic with respect to concurrent runs.
- **Issue**: There is no "is this source already running?" check in `run_source`, in the manual-run route, or in `run_source_job`. `POST /sources/{id}/run` executes the full pipeline synchronously inside the API process, so it can overlap a scheduled ARQ job, another manual run, or a dry run. Within a run, four shared-state operations are non-atomic read-modify-write sequences:
  1. **Checkpoint**: each run reads `source.checkpoint` at the start and writes `source.checkpoint = col_res.updated_checkpoint` at the end — last writer wins, so a concurrent run's `seen`/`seen_ids` progress is silently discarded.
  2. **Dedupe**: `if dedupe_key in seen_keys or (await self._findings.get_by_dedupe_key(dedupe_key)) is not None` is a check-then-insert with no `SELECT ... FOR UPDATE` and no `ON CONFLICT DO NOTHING`. The `dedupe_key` unique index is the only backstop, and violating it raises `IntegrityError`.
  3. **Account upsert**: `get_by_username_lower` then `upsert` is a check-then-insert against the `accounts.username_lower` unique index — the same TOCTOU shape.
  4. **Account counters**: `acc.finding_count += 1` is a Python-level increment on a loaded ORM object, so two concurrent runs both read N and both write N+1, losing a count.
- **Concern**: The database unique indexes do prevent silent duplicate findings, so this is not a clean data-corruption bug — but they convert the race into a hard failure. `IntegrityError` is not caught anywhere in `run_source` (only `LookupError` is handled by the routes), so the whole transaction rolls back: every finding already ingested in that run is lost, the run row disappears, the checkpoint does not advance, and the route returns HTTP 500. This chains with the retry behaviour in scenario 12 to produce a persistent failure loop under concurrent load. The lost-update on `finding_count` and on the checkpoint is genuinely silent. Exploitation requires only two overlapping requests, which is trivial with `curl --parallel` or a double-clicked "Run" button — and the "Run" button in `SourcesPage` has no in-flight guard, so a double-click reproduces it.
- **Proof**:
  ```python
  # backend/app/pipeline/runner.py:82-103 — no in-flight check, checkpoint read once
  async def run_source(self, source_id, trigger="manual", dry_run=False, config_override=None):
      source = await self._sources.get_by_id(source_id)
      if source is None:
          raise LookupError(f"Source {source_id} not found")
      run = await self._runs.create_run(PipelineRun(source_id=source.id, trigger=trigger,
                                                   status=RunStatus.RUNNING.value, metrics={}))
      ...
      plugin = self._registry.get(source.kind)
      col_res = await plugin.collect(cfg, dict(source.checkpoint), dry_run=dry_run)  # stale read
  ```
  ```python
  # backend/app/pipeline/runner.py:180-183 — check-then-insert, no locking
  if dedupe_key in seen_keys or (await self._findings.get_by_dedupe_key(dedupe_key)) is not None:
      dupes += 1
      continue
  seen_keys.add(dedupe_key)
  ```
  ```python
  # backend/app/pipeline/runner.py:197-214 — check-then-insert + non-atomic counter
  acc = await self._accounts.get_by_username_lower(uname_lower)
  if acc is None:
      acc = Account(..., finding_count=0, ...)
      await self._accounts.upsert(acc)      # races on accounts.username_lower unique index
  acc.finding_count += 1                   # lost update under concurrency
  ```
  ```python
  # backend/app/pipeline/runner.py:253-256 — last-writer-wins checkpoint
  if not dry_run and col_res.updated_checkpoint is not None:
      source.checkpoint = col_res.updated_checkpoint
      source.updated_at = now
      await self._sources.save(source)
  ```
  ```python
  # backend/app/api/pipeline_routers.py:247-262 — only LookupError is handled
  try:
      run = await runner.run_source(source_id, trigger="manual", dry_run=False)
      await session.commit()
  except LookupError as exc:
      raise HTTPException(status_code=404, detail=str(exc)) from exc
  # IntegrityError / DataError propagate as HTTP 500 and roll back everything
  ```
- **Remediation**: Add a per-source advisory lock or a `SELECT ... FOR UPDATE` on the `sources` row at the start of `run_source` (or a `pipeline_runs` partial unique index on `(source_id) WHERE status = 'running'`), and return 409 Conflict if the source is busy. Replace the dedupe check-then-insert with `INSERT ... ON CONFLICT (dedupe_key) DO NOTHING` and inspect the row count. Replace `acc.finding_count += 1` with `UPDATE accounts SET finding_count = finding_count + 1 WHERE id = :id`, or derive the counter at read time. Wrap each stage in its own `try/except` so a single `IntegrityError` or `DataError` does not discard the whole run (see scenario 13). Add an in-flight guard to the frontend "Run" and "Dry run" buttons.
- **Dynamic Test**:
  ```
  1. Pick a source that will ingest at least one new finding (or seed one via upload).
     Note its current checkpoint:
       curl -sS http://localhost:8000/api/v1/sources -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.[] | select(.name=="probe") | .checkpoint'
  2. Fire two manual runs concurrently:
       curl -sS -X POST http://localhost:8000/api/v1/sources/$SRC_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN" -o /tmp/run1.json -w '%{http_code}\n' &
       curl -sS -X POST http://localhost:8000/api/v1/sources/$SRC_ID/run \
         -H "Authorization: Bearer $ADMIN_TOKEN" -o /tmp/run2.json -w '%{http_code}\n' &
       wait
     Expected (vulnerable): both requests are accepted (no 409); one may return 500
     with an IntegrityError traceback in `docker compose logs api`.
  3. Confirm the loser lost its entire transaction:
       curl -sS "http://localhost:8000/api/v1/runs?source_id=$SRC_ID&limit=10" \
         -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
     Expected (vulnerable): fewer run rows than successful HTTP responses, or a run
     whose metrics.new_rows is 0 despite the collector having fetched observations.
  4. Confirm the checkpoint lost an update (compare against step 1):
       curl -sS http://localhost:8000/api/v1/sources -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.[] | select(.name=="probe") | .checkpoint'
     Expected (vulnerable): the union of both runs' seen/seen_ids is not present —
     one run's progress was discarded.
  5. Confirm the account counter drifted. Ingest the same username via two concurrent
     uploads and compare finding_count to the number of findings actually listed:
       for i in 1 2; do curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/ulp-$i.txt" & done; wait
       curl -sS http://localhost:8000/api/v1/accounts/$ACC_ID -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '{count: .account.finding_count, listed: (.findings | length)}'
     Expected (vulnerable): count != listed (lost update), or a 500 from the unique-index race.
  6. Control: repeat step 2 sequentially and confirm both succeed with no 500 —
     proving the failure is concurrency-specific.
  ```


### [LIKELY EXPLOITABLE] Permanently failing sources retry forever with no backoff and flood notifications
- **Category**: Workflow / failure-handling business rule
- **File**: `backend/app/workers/scheduler.py` (lines 18-40, 65-89); `backend/app/pipeline/runner.py` (lines 130-145, 253-256); `backend/app/services/notification_service.py` (lines 16-32); `backend/app/repositories/sqlalchemy.py` (lines 313-341)
- **Endpoint**: scheduler process `app.workers.scheduler`; `GET /api/v1/notifications`; `GET /api/v1/runs`
- **Business Rule Violated**: Repeated collection failures must back off, trip a circuit breaker, or disable the source. A failing source must not generate unbounded operator noise.
- **Issue**: `source.checkpoint` advances only on a successful non-dry-run ingest, and `is_source_due` returns `True` whenever `checkpoint["last_run"]` is absent or unparseable. A source that always fails — revoked Telegram session, deleted target page, wrong CSS selector, expired Secretline cookie, unreachable mirror — therefore stays permanently "due". The only dampening is ARQ's `_job_id` de-duplication, which expires after `keep_result` (3600 s by default), so a permanently failing source is retried roughly hourly forever. There is no attempt counter, no exponential backoff, no maximum-failure threshold, no auto-disable, and no `quota_state` circuit breaker (see scenario 15 — `QuotaGuard` is dead code). Each attempt writes one `pipeline_runs` row, four `run_stages` rows, and one `Notification` via `NotificationService.notify`, which has no de-duplication or rate limiting.
- **Concern**: The behaviour is deterministic and unbounded, but the practical severity depends on the failure mode. A source that fails fast (a 404 from `web_bs4`, a missing `tg.session`) produces ~24 failed runs and ~24 error notifications per day per source, indefinitely — a slow but certain notification-table and runs-table growth that degrades the compact paginated Notifications view the analysts rely on, and risks burying genuine P1 alerts. A source that fails slowly (a Telegram download that times out at `job_timeout`) additionally occupies a worker slot for up to six hours per attempt, starving legitimate work. The reason this is "likely" rather than "definitely" exploitable is that the exact retry cadence depends on ARQ's `keep_result` configuration and on the source's `catch_up` setting, neither of which is pinned in `FastWorkerSettings`/`HeavyWorkerSettings`; the qualitative defect (no backoff, no breaker, no dedup) is unambiguous in the code.
- **Proof**:
  ```python
  # backend/app/workers/scheduler.py:25-31 — a failing source never advances, so stays due
  last_raw = checkpoint.get("last_run")
  if not last_raw:
      return True
  try:
      last_dt = datetime.strptime(str(last_raw)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
  except ValueError:
      return True                                 # unparseable => always due
  ```
  ```python
  # backend/app/pipeline/runner.py:130-145 — failure path never advances the checkpoint
  except Exception as exc:
      await self._finish_stage(fetch_stage, StageStatus.FAILED, {}, f"{type(exc).__name__}: {exc}")
      ...
      run.status = RunStatus.FAILED.value
      run.finished_at = datetime.now(UTC)
      run.error_summary = f"fetch failed: {exc}"
      await self._notifications.notify(          # one notification per attempt, no dedup
          level="error", title=f"Source {source.name} fetch failed",
          body=str(exc), run_id=run.id,
      )
      await self._session.flush()
      return run                                 # checkpoint untouched
  ```
  ```python
  # backend/app/pipeline/runner.py:253-256 — checkpoint only advances on success
  if not dry_run and col_res.updated_checkpoint is not None:
      source.checkpoint = col_res.updated_checkpoint
  ```
  ```python
  # backend/app/services/notification_service.py:16-32 — no dedup key, no rate limit
  async def notify(self, level, title, body, run_id=None, finding_id=None) -> Notification:
      row = Notification(level=level, title=title, body=body, run_id=run_id,
                         finding_id=finding_id, read=False)
      return await self._repo.add(row)
  ```
  `FastWorkerSettings` / `HeavyWorkerSettings` in `backend/app/workers/tasks.py:101-118` set `job_timeout` but no `keep_result`, no `max_tries`, and no retry policy.
- **Remediation**: Track consecutive failures per source (e.g. `source.quota_state["consecutive_failures"]` or a dedicated column) and apply exponential backoff in `is_source_due`; auto-disable the source after N consecutive failures and emit a single notification. Set ARQ `max_tries` and an explicit `keep_result` on the worker settings. De-duplicate `NotificationService.notify` on a `(level, title, source_id)` key within a cooldown window, or collapse repeated failures into a single rolling notification with a counter. Additionally, distinguish "no new data" (a successful empty run) from "failure" so a healthy but quiet source still advances `last_run`.
- **Dynamic Test**:
  ```
  1. Create a source that will always fail (unreachable base_url):
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"always-fails","kind":"web_bs4","queue":"fast","enabled":true,\
              "cron_expr":"*/5 * * * *","catch_up":true,\
              "config":{"base_url":"http://127.0.0.1:1/nope","item_selector":".x"}}'
  2. Record the notification baseline:
       curl -sS http://localhost:8000/api/v1/notifications -H "Authorization: Bearer $ANALYST_TOKEN" | jq '.total'
  3. Wait 2-3 hours, then re-count:
       curl -sS "http://localhost:8000/api/v1/notifications?unread_only=true&limit=200" \
         -H "Authorization: Bearer $ANALYST_TOKEN" \
         | jq '[.items[] | select(.title | test("always-fails"))] | length'
     Expected (vulnerable): a growing count with no plateau and no auto-disable.
  4. Confirm the source is still enabled and still being enqueued:
       curl -sS http://localhost:8000/api/v1/sources -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.[] | select(.name=="always-fails") | {enabled, checkpoint}'
       docker compose logs scheduler | grep -c "always-fails"
     Expected (vulnerable): enabled=true, checkpoint has no last_run, enqueue count keeps rising.
  5. Confirm no backoff: the interval between consecutive enqueues stays constant
     rather than growing:
       docker compose logs scheduler | grep "always-fails" | awk '{print $1,$2}' | tail -20
  6. Confirm genuine P1 alerts get buried — check how many pages of notifications
     the analyst must page through to reach a real P1 candidate.
  ```


### [LIKELY EXPLOITABLE] Artifact retention collides on content hash and does not react to policy changes
- **Category**: Inventory / retention logic
- **File**: `backend/app/services/retention_service.py` (lines 30-87); `backend/app/workers/tasks.py` (lines 86-94, 101-108); `backend/app/services/reclassify_service.py` (lines 66-82); `backend/app/repositories/sqlalchemy.py` (lines 302-310)
- **Endpoint**: `POST /api/v1/uploads/oathnet-html`, `POST /api/v1/sources/{id}/run`, `PATCH /api/v1/settings`, ARQ cron `purge_expired_artifacts_job`
- **Business Rule Violated**: Retained artifacts must be uniquely addressable and must honour the current retention policy. A retained artifact must remain readable until its own expiry, and a policy change must apply to artifacts already stored.
- **Issue**: Three gaps in the retention lifecycle:
  1. **Content-addressed filename collision.** `retain_if_small` writes to `self._dir / f"{digest[:16]}_{safe_name}.enc"`. The 16-hex-character prefix is 64 bits of SHA-256, and `safe_name` is derived from the (sanitised) upload filename. Two distinct artifacts with the same content produce the same path, and two distinct artifacts whose digests share a 64-bit prefix and whose sanitised filenames match produce the same path — the second `write_bytes` silently overwrites the first. Because both rows then point at one file, `purge_expired` unlinking the earlier row's `storage_path` deletes the file the later, still-unexpired row references. `read_retained` then raises `FileNotFoundError` (or returns another artifact's plaintext).
  2. **Policy changes are not retroactive.** `expires_at` is computed once at write time from `rule.artifact_retention_ttl_days`. Lowering the TTL in Settings does not shorten existing artifacts' `expires_at`, and raising `artifact_retention_max_mb` does not re-evaluate artifacts that were recorded as `purged_at` immediately (their bytes are already gone, so this is unavoidable, but the UI gives no indication). The audit diff records the setting change while the stored data is unaffected.
  3. **Purge runs only on one worker, on a schedule, with no startup pass.** `purge_expired_artifacts_job` is registered only in `FastWorkerSettings.cron_jobs` at `hour=4, minute=0`. There is no purge on worker startup, no purge on `worker-heavy` (which retains artifacts for heavy Telegram runs), and no catch-up if the fast worker was down at 04:00. `list_expired` correctly filters `purged_at IS NULL AND expires_at <= now`, so a missed window is recoverable — but only at the next 04:00.
- **Concern**: The 64-bit prefix collision is astronomically unlikely by chance, so the realistic trigger is the identical-content case, which is not a collision at all but a shared reference — and that case is *reliably* reproducible (re-uploading the same OathNet HTML twice, or two Telegram runs retaining the same archive). The premature-deletion consequence is therefore deterministic, not probabilistic. The severity is bounded because there is no artifact-download API endpoint (`read_retained` is not exposed through any router), so the impact today is orphaned metadata rows pointing at missing files rather than a data leak. The retroactive-policy gap is a genuine compliance concern for a platform whose AGENTS.md mandates TTL-bounded retention of raw artifacts, and the single-worker purge is an availability dependency. This is classified "likely exploitable" rather than "exploitable" because the user-visible impact requires an artifact-read surface that does not currently exist, and because the collision window depends on upload behaviour.
- **Proof**:
  ```python
  # backend/app/services/retention_service.py:48-58 — content-addressed path, shared by identical content
  if size_bytes <= max_bytes:
      self._dir.mkdir(parents=True, exist_ok=True)
      os.chmod(self._dir, 0o700)
      target = self._dir / f"{digest[:16]}_{safe_name}.enc"   # not unique per artifact row
      target.write_bytes(self._cipher.encrypt_bytes(content))
      os.chmod(target, 0o600)
      storage_path = str(target)
      expires_at = now + timedelta(days=ttl_days)            # fixed at write time
  else:
      purged_at = now
  ```
  ```python
  # backend/app/services/retention_service.py:76-87 — purge unlinks a possibly-shared path
  async def purge_expired(self, now: datetime | None = None) -> int:
      ts = now or datetime.now(UTC)
      expired = await self._artifacts.list_expired(ts)
      purged_count = 0
      for art in expired:
          if art.storage_path:
              Path(art.storage_path).unlink(missing_ok=True)   # deletes the shared file
          art.purged_at = ts
          purged_count += 1
      ...
  ```
  ```python
  # backend/app/services/retention_service.py:71-74 — no reference counting, no existence check
  def read_retained(self, artifact: Artifact) -> bytes:
      if not artifact.storage_path:
          raise FileNotFoundError("Artifact has no retained storage path")
      return self._cipher.decrypt_bytes(Path(artifact.storage_path).read_bytes())
  ```
  ```python
  # backend/app/workers/tasks.py:101-108 — purge only on worker-fast, only at 04:00
  class FastWorkerSettings:
      queue_name = "dwmon:fast"
      functions = [run_source_job, purge_expired_artifacts_job]
      cron_jobs = [cron(purge_expired_artifacts_job, hour=4, minute=0)]
      ...
  class HeavyWorkerSettings:
      queue_name = "dwmon:heavy"
      functions = [run_source_job]                          # no purge job
  ```
  ```python
  # backend/app/services/reclassify_service.py:73-82 — TTL change does not touch existing rows
  if artifact_retention_ttl_days is not None and artifact_retention_ttl_days != rule.artifact_retention_ttl_days:
      diff["artifact_retention_ttl_days"] = {"from": ..., "to": ...}
      rule.artifact_retention_ttl_days = artifact_retention_ttl_days   # no UPDATE artifacts
  ```
  `SqlAlchemyArtifactRepository.list_expired` (lines 302-310) selects only rows with `purged_at IS NULL`, so a row whose file was deleted by a sibling row's purge remains `purged_at IS NULL` with a dangling `storage_path`.
- **Remediation**: Make the storage path unique per artifact row rather than per content hash — e.g. `f"{artifact_id}_{safe_name}.enc"` or include the full SHA-256 plus a UUID — so two rows never share a file. If content-addressed storage is desired for deduplication, add a reference count and only unlink when it reaches zero. Shorten `expires_at` on existing rows when the TTL is lowered (`UPDATE artifacts SET expires_at = created_at + interval ':ttl days' WHERE purged_at IS NULL`), and record the recomputation in the audit diff. Register `purge_expired_artifacts_job` on both workers or move it to the scheduler, and run a purge pass in `startup` to cover missed windows. Add a consistency check that flags rows whose `storage_path` no longer exists.
- **Dynamic Test**:
  ```
  --- Trigger A: identical content shares one file, and expiry deletes it early ---
  1. Upload the same OathNet HTML twice (identical bytes):
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@sample.html" > /dev/null
       curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@sample.html" > /dev/null
  2. Confirm two artifact rows point at one path:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT id, storage_path, expires_at, purged_at FROM artifacts ORDER BY created_at;"
     Expected (vulnerable): two rows, identical storage_path, different expires_at,
     both purged_at NULL.
  3. Force the earlier row to expire:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "UPDATE artifacts SET expires_at = now() - interval '1 day' \
             WHERE id = (SELECT id FROM artifacts ORDER BY created_at LIMIT 1);"
  4. Run the purge:
       docker compose exec worker-fast python -c \
         "import asyncio;from app.workers.tasks import purge_expired_artifacts_job;\
          from app.workers.tasks import startup,shutdown;\
          print(asyncio.run(purge_expired_artifacts_job({})))" 2>/dev/null || \
       docker compose exec worker-fast arq --help >/dev/null   # or trigger via the 04:00 cron
  5. Confirm the file is gone while the second row is still unexpired:
       docker compose exec worker-fast ls -l /var/lib/dwmon/artifacts/
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT id, storage_path, expires_at, purged_at FROM artifacts ORDER BY created_at;"
     Expected (vulnerable): the .enc file is deleted; the second row still has
     purged_at NULL and a storage_path that no longer exists.

  --- Trigger B: TTL reduction is not retroactive ---
  6. Note an existing artifact's expires_at (from step 2).
  7. Lower the TTL to 1 day:
       curl -sS -X PATCH http://localhost:8000/api/v1/settings \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"artifact_retention_ttl_days":1}' | jq .artifact_retention_ttl_days
  8. Re-read the artifact row:
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT id, created_at, expires_at FROM artifacts;"
     Expected (vulnerable): expires_at is unchanged — still created_at + 30 days
     (or whatever the original TTL was).

  --- Trigger C: purge depends on worker-fast being up at 04:00 ---
  9. Stop worker-fast across the 04:00 UTC boundary and confirm expired artifacts
     are not purged:
       docker compose stop worker-fast
       # wait past 04:00 UTC
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT count(*) FROM artifacts WHERE purged_at IS NULL AND expires_at < now();"
     Expected (vulnerable): a non-zero count — no other process performs the purge.
  10. Control: confirm worker-heavy has no purge job registered:
       docker compose exec worker-heavy python -c \
         "from app.workers.tasks import HeavyWorkerSettings; print(HeavyWorkerSettings.cron_jobs)"
     Expected (vulnerable): no cron_jobs attribute / empty.
  ```


## Coverage Notes

- All 20 threat-model scenarios were verified against source; none were classified `Not Exploitable` or `Needs Manual Review`.
- Findings 1, 2, 3, 4, 8, 13 are the highest-impact: they cause irreversible credential loss, untraceable bulk exfiltration, unattributable alert fabrication, unrevocable credentials, silent scope blind spots, and pipeline-wide denial of collection respectively.
- Several findings chain: 13 + 12 (a stage failure never advances the checkpoint, so the scheduler retries forever), 4 + 2 (an unrevocable `exports:read` key yields permanent untraceable bulk access), 4 + 17 (an unrevocable low-privilege key can permanently suppress P1 alerts), and 14 + 13 (a bad exclusion regex takes every source offline).
- Out of scope for this skill and cross-referenced for other checks: the hardcoded `DWMON_JWT_SECRET` default in `docker-compose.yml` and `backend/app/config.py` (hardcoded-secrets / JWT), the `api:8000` port publication bypassing nginx (deployment), the admin-configurable `webhook_url` and `web_bs4` `base_url` (SSRF), the `file.filename`-derived artifact name and `rg`/`7z`/`curl`/`megadl` invocation (path traversal / RCE), the JWT in `localStorage` (XSS), and the unvalidated `sort_by`/`limit`/`offset` handling (SQLi).
