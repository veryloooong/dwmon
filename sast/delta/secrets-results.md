# Delta SAST — Secret Handling, Cryptography & Data-Leak Paths

- Repository: `/home/ubuntu/Downloads/dwmon`
- Scope: `git diff daf1257..HEAD` (64 commits, 137 files, ~15.4k insertions)
- Baseline: `daf1257` (full SAST 2026-12-04, 35 findings in `sast/final-report.md` / `sast/TRACKER.md`)
- Method: static review only. No live testing, no docker, no network.
- `.env`, `tg.session`, cookie jars, session files, Postgres/Redis volumes, retained artifacts and exports were **not** read. Handling is described, not contents.
- Pre-existing code is out of scope unless the delta made it reachable or exploitable.

## Summary

| ID | Title | Severity | Confidence | Status |
|---|---|---|---|---|
| D-SEC-01 | Run-log / `error_summary` redaction pass removed; stream and stage rows carry verbatim collector text | Low | High | new (hardening regression; partial unwind of #17's redaction layer) |
| D-SEC-02 | `rest_api` `config.fields` is written back **after** redaction, defeating `_redact_sensitive_config` | Low | High | incomplete fix of #4 |
| D-SEC-03 | Scripted-collector cookie jar and Telegram session files are plaintext at rest; the API `chmod`/`chown`s host bind-mount directories from a root container | Low | High (storage) / unverified (host perms) | new |
| D-SEC-04 | Sandbox item IDs are an unbounded write channel into `sources.checkpoint`, carrying cookie-authenticated page content into the DB and API | Low | Medium | new |
| D-SEC-05 | Cookie jar is host-global, not bound to a script version or source; any approved policy naming the host receives the cookie | Low | High | new |
| D-SEC-06 | URL query-string credentials (`rest_api.url`, `web_bs4.base_url`) are outside the redaction key set and are written verbatim into new `audit_events.diff` rows | Low | High | new |
| D-SEC-07 | API published directly on host port 8000 alongside nginx, bypassing the proxy layer that carries the login throttle trust assumption | Informational | High | new |

No Critical, High, or Medium secret-handling finding was identified in the delta. No new cryptographic primitive, key derivation, nonce/IV reuse, weak randomness, or plaintext fallback was introduced. No hardcoded real secret was found.

---

## Findings

### D-SEC-01 Run-log / `error_summary` redaction pass removed; stream and stage rows carry verbatim collector text

- **Severity** Low · **Confidence** High · **Status** new (added in `07f1588`, removed in `b824455`; net effect at HEAD is *no* run-log redaction)
- **Location**
  - `backend/app/api/run_logs.py:79`
  - `backend/app/pipeline/runner.py:313-315`, `:597`
  - `backend/app/api/pipeline_routers.py:193`, `:205`
  - `backend/app/publishers/mappers.py:70-81`
- **Evidence**
  ```python
  # backend/app/api/run_logs.py:79  (was: redact_stage_excerpt(stage.log_excerpt or ""))
  excerpt = (stage.log_excerpt or "").strip()
  ...
  message = f"{summary}\n{excerpt}" if excerpt else summary

  # backend/app/pipeline/runner.py:597  (was: redact_stage_excerpt(log_excerpt))
  stage.log_excerpt = log_excerpt

  # backend/app/pipeline/runner.py:313-315
  log_excerpt="\n".join(col_res.logs) or (
      f"artifacts={len(col_res.artifacts)} raw_observations={len(col_res.observations)}"
  ),
  ```
  `b824455` deleted `redact_stage_excerpt` / `_SAFE_EXCERPT` from `backend/app/domain/run_logs.py` and removed the `RunStageOut.log_excerpt` and `PipelineRunOut.error_summary` field validators, plus the two integration tests that asserted unknown text became `[redacted]`.
- **Leak/exploit path**
  `CollectorResult.logs` is `list[str]` with **no type or content constraint** (`backend/app/collectors/base.py:72`). Whatever a collector returns is joined into `run_stages.log_excerpt` and `run.error_summary`, then surfaces at:
  1. `GET /api/v1/runs/{run_id}/stages` — `RunStageOut.log_excerpt` (Admin, Analyst; `findings:read`|`admin`)
  2. `GET /api/v1/runs/{run_id}/logs` — SSE `data:` frames, verbatim (`run_logs.py:79-82`) (Admin, Analyst)
  3. `GET /api/v1/runs` and `GET /api/v1/runs/{run_id}` — `PipelineRunOut.error_summary` (Admin, Analyst, **Read-only**)
  4. Redis Streams `dwmon:events:runs` and the HTTP webhook, via `RunEventDTO.error_summary` → `DwmonEventMapper.map_run` (`mappers.py:80`) — i.e. into the SIEM.

  Today every in-tree emitter is safe: `web_bs4.py:70`, `rest_api.py:116`, `scripted.py:147`, `manual_upload.py:94` and `telegram_channel.py:512,518` emit integer-formatted strings only; `ProgressCode.format` enforces `type(value) is int` for every SSE progress line (`backend/app/domain/run_logs.py:33-41`); `safe_failure` returns fixed class strings (`backend/app/services/run_log_failures.py:10-33`); `cancel_run` writes only `f"Cancelled by {user.username}"`. **I found no current path that puts a secret into `logs` or `error_summary`.**
- **Impact**
  The safety of the run-log stream now rests entirely on a convention that no type or test enforces. A single future or third-party collector that echoes a URL with credentials, a request header, a cookie, or raw exception text puts that value into PostgreSQL (`run_stages`, `pipeline_runs`), into the SSE stream, and into the SIEM. Separately, any **pre-existing** row written before `07f1588` — the deleted test used `error_summary="https://secret.example/token=..."` as its example — is now returned verbatim instead of `[redacted]`; whether such rows exist in the target deployment is **unverified**.
- **Remediation**
  Reinstate a redaction boundary at the two write/read points rather than relying on emitter discipline. Minimal fix: keep `stage.log_excerpt = log_excerpt` but add a small scrubber applied in `_finish_stage` (`runner.py:597`) and in `run_log_events` (`run_logs.py:79`) that neutralises `://user:pass@`, `Cookie:`, `Authorization:`, and `(token|api_key|secret|password)=` substrings, and re-add one test asserting an unknown collector log line is scrubbed. Alternatively make `CollectorResult.logs` a `list[tuple[ProgressCode, int, int, int]]` so free text is unrepresentable.

---

### D-SEC-02 `rest_api` `config.fields` is written back after redaction, defeating `_redact_sensitive_config`

- **Severity** Low · **Confidence** High · **Status** incomplete fix of #4
- **Location** `backend/app/api/pipeline_routers.py:349-354` (with `:292-296`, `:320-322`)
- **Evidence**
  ```python
  config = _redact_sensitive_config(editable)          # :349  masks fields.password -> "***REDACTED***"
  if src.kind == SourceKind.REST_API.value:            # :350
      try:
          config["fields"] = RestSourceConfig.model_validate(src.config).fields   # :352  raw, unredacted
      except ValueError:
          pass
  ```
  `_SENSITIVE_CONFIG_SUBSTRINGS` includes `"password"` (`pipeline_routers.py:295`), and `RestSourceConfig.fields` is a `dict[str, str]` whose keys include `password` (`backend/app/collectors/rest_api.py:14-19,42-49`). The override at `:352` replaces the already-redacted mapping with the raw model value.
- **Leak/exploit path**
  A `rest_api` source with `config.fields = {"domain": "host", "username": "user", "password": "<value>"}` passes validation — `RestSourceConfig.validate_fields` only requires `domain`+`username` present, keys within `_SUPPORTED_FIELDS`, and each value matching `_PATH = [^.\s]+(?:\.[^.\s]+)*`, which a bare literal such as `hunter2` satisfies. `GET /api/v1/sources` then returns `config.fields.password` in cleartext to any principal passing `_has_admin_config_access` (Admin role **and**, for API keys, the `admin` scope — `pipeline_routers.py:299-305`), despite `_redact_sensitive_config` having masked it one line earlier.
- **Impact**
  The redaction control introduced for #4 is silently void for one specific field of one specific source kind. In normal use `fields.password` is a dotted JSON path, not a credential, so practical impact is limited to the control being non-functional and to any operator who stored a literal there. No cross-role escalation: non-admins still receive `config: {}` (`:340-341`).
- **Remediation**
  Apply the override before redaction, or redact after it:
  ```python
  if src.kind == SourceKind.REST_API.value:
      try:
          editable["fields"] = RestSourceConfig.model_validate(src.config).fields
      except ValueError:
          pass
  config = _redact_sensitive_config(editable)
  ```
  Add one assertion to `backend/tests/integration/test_source_config.py` that `GET /sources` masks `config.fields.password` for a `rest_api` source.

---

### D-SEC-03 Scripted-collector cookie jar and Telegram session files are plaintext at rest; the API `chmod`/`chown`s host bind-mount directories from a root container

- **Severity** Low · **Confidence** High for storage and permissions inside the container; **unverified** for host-side ownership/mode before first write · **Status** new
- **Location**
  - `backend/app/services/script_cookies.py:67-90` (esp. `:71-75`)
  - `backend/app/services/telegram_sessions.py:224-225`, `:346-354`
  - `backend/app/config.py:22-24`
  - `docker-compose.yml:51-52`, `:103`, `:147`
- **Evidence**
  ```python
  # backend/app/services/script_cookies.py:71-75
  parent = self._path.parent
  parent.mkdir(parents=True, exist_ok=True)
  os.chmod(parent, 0o700)
  if os.geteuid() == 0:
      os.chown(parent, self._owner_uid, self._owner_gid)   # 10001:10001 on the HOST bind mount

  # backend/app/services/telegram_sessions.py:224-225
  self._sessions_dir.mkdir(parents=True, exist_ok=True)
  os.chmod(self._sessions_dir, 0o700)                      # host ./sessions
  ```
  `docker-compose.yml:52` mounts `./secrets:/run/dwmon-secrets` **rw** into `api`; `:147` mounts the same path `:ro` into `script-broker`. `backend/Dockerfile` declares no `USER`, so `api` and every `worker` replica run as **root**. `.gitignore` correctly excludes `secrets/` and `sessions/`.
- **Leak/exploit path**
  Third-party session cookies (`readonly-cookies.json`) and Telethon `.session` SQLite files (which contain the MTProto auth key — full Telegram account takeover material) are written as **plaintext** to host bind mounts. Neither is Fernet-encrypted even though `DWMON_ENCRYPTION_KEY` is present in the `api` container. Protection is filesystem permissions only: `0600` files owned by uid 10001, in a `0700` directory.

  Two concrete operational consequences of the `chmod`/`chown` on the parent:
  1. After the first cookie write, the **host** directory `./secrets` becomes `0700` owned by uid/gid 10001. A host operator running as uid 1000 loses read access to their own secrets directory. The same applies to `./sessions` after the first interactive login (`telegram_sessions.py:225`).
  2. Before the first write, the directory mode is whatever the host created. If `./secrets` is `0755`, the jar is briefly readable by any host user. **Unverified** — the host directory was not inspected.

  Note also that the `.pending-<login_id>.session` file Telethon creates is written with the process umask and only `chmod`ed to `0600` at `telegram_sessions.py:347`, i.e. after the auth key is on disk.
- **Impact**
  No read-back path exists through the API, UI, exports, logs, run logs, error summaries or audit events — verified below. The residual risk is host-level: any process or container that can read the bind mount obtains third-party session cookies and Telegram auth keys. The `script-broker` container holds the jar and sits on the default bridge with reachability to PostgreSQL and Redis it does not need (`docker-compose.yml:128-149`), so a broker compromise yields both the cookie jar and the database.
- **Remediation**
  Document and enforce the host contract rather than mutating it from inside a root container: pre-create `./secrets` and `./sessions` as `0700` owned by `10001:10001` in the deployment runbook, and drop the `os.chmod(parent, ...)` / `os.chown(parent, ...)` calls in `script_cookies.py:73-75` and `os.chmod(self._sessions_dir, 0o700)` in `telegram_sessions.py:225` (keep the `0600` on the file itself). If at-rest encryption is wanted, encrypt the jar with the existing Fernet key and inject `DWMON_ENCRYPTION_KEY` into `script-broker` — but weigh that this widens the broker's secret surface, which is the opposite of the containment goal.

---

### D-SEC-04 Sandbox item IDs are an unbounded write channel into `sources.checkpoint`, carrying cookie-authenticated page content into the DB and API

- **Severity** Low · **Confidence** Medium · **Status** new
- **Location**
  - `backend/app/script_runtime/runner.py:90-103`, `:209-211`
  - `backend/app/collectors/scripted.py:137-144`
  - `backend/app/script_runtime/protocol.py:12`
- **Evidence**
  ```python
  # backend/app/script_runtime/protocol.py:12
  ITEM_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")

  # backend/app/script_runtime/runner.py:101-102  — a "skip" op is recorded verbatim
  elif item_id not in seen and item_id not in items:
      ignored[item_id] = None

  # backend/app/collectors/scripted.py:144  — and persisted into the source checkpoint
  "seen_ids": list(dict.fromkeys([*seen, *fetched, *ignored]))[-2_000:],
  ```
- **Leak/exploit path**
  The untrusted script runs in `script-sandbox` and receives the full HTML of every brokered `page` fetch (`runner.py:89`, `{"html": page}`) — including pages fetched **with the admin-stored session cookie** (`broker.py:115-116`). It can encode arbitrary data from that HTML into `skip`-op item IDs (charset `[A-Za-z0-9_-]`, 128 chars each, up to `MAX_ITEMS = 1000` per job). Those IDs are echoed back in the `done` frame's `ignored` list and written to `sources.checkpoint.seen_ids` (JSONB). `GET /api/v1/sources` returns `checkpoint` to any principal passing `_has_admin_config_access` (`pipeline_routers.py:341`, `:431`).
- **Impact**
  Content read through a third-party session cookie — data the platform is not otherwise permitted to persist — lands in the application database and is served by the REST API, bypassing the artifact-retention path that encrypts raw artifacts with Fernet and the TTL purge that deletes them. The reader must already be an admin with `admin` scope, and the script must already be two-admin approved, so this is a data-governance and blast-radius issue rather than a privilege escalation. Confidence is Medium because the practical usefulness depends on how much of a page fits in 1000 × 128 chars of a restricted alphabet.
- **Remediation**
  Do not persist sandbox-supplied `ignored` IDs verbatim. Either drop `ignored` from the persisted checkpoint (`scripted.py:144`) or store `sha256(item_id)[:32]` so the ID remains a stable dedupe key without being a data channel.

---

### D-SEC-05 Cookie jar is host-global, not bound to a script version or source; any approved policy naming the host receives the cookie

- **Severity** Low · **Confidence** High · **Status** new
- **Location**
  - `backend/app/script_runtime/broker.py:68`, `:115-116`
  - `backend/app/script_runtime/protocol.py:77-86`
  - `backend/app/api/pipeline_routers.py:846-867`
- **Evidence**
  ```python
  # backend/app/script_runtime/broker.py:68
  self.cookies = {host: value for host, value in (cookies or {}).items() if host in policy.session_hosts}

  # backend/app/script_runtime/broker.py:115-116
  if html_only and host in self.cookies:
      headers["Cookie"] = self.cookies[host]
  ```
  `policy` is the caller-supplied `FetchPolicy` (`runner.py:178`); `session_hosts` only has to be a subset of `policy.pages.keys()` (`protocol.py:81-82`). `PUT /api/v1/script-cookies/{host}` records no script version, source, or approver (`pipeline_routers.py:858-865`).
- **Leak/exploit path**
  Admin A stores a session cookie for host `H`. Admin B uploads a collector script whose `FetchPolicy` lists `H` in `pages` and `session_hosts`; Admin C approves it. The broker attaches A's cookie to every `page` fetch for `H` and returns the authenticated HTML to B's script. Nothing binds the cookie to the script, the source, or the admin who owns the third-party session.
- **Impact**
  A privilege seam between "admin who owns the third-party session" and "admin who authors/approves the collector". It is not a cross-role escalation — script upload and approval already require admin sessions (`script_routers.py:33-36`, `:127`) and the uploader cannot self-approve (`:130`) — but it means a cookie's blast radius is every approved script that names its host, with no audit record linking the two. Combined with D-SEC-04, an approved script can persist authenticated page content.
- **Remediation**
  Record the script `version_id` (or an explicit approver) alongside each cookie in the jar metadata, and have `FetchBroker.__init__` reject `policy.session_hosts` entries not bound to the job's `version_id`. Alternatively require a second approval for any policy whose `session_hosts` intersect the configured cookie hosts.

---

### D-SEC-06 URL query-string credentials are outside the redaction key set and are written verbatim into new `audit_events.diff` rows

- **Severity** Low · **Confidence** High · **Status** new (the audit-diff path and `_redact_sensitive_config` are both delta additions — `git diff daf1257..HEAD -- backend/app/api/pipeline_routers.py` shows no counterpart at the baseline)
- **Location**
  - `backend/app/api/pipeline_routers.py:292-296`, `:320-322`, `:417`, `:503-506`
  - `backend/app/security/ssrf.py:52-53`
  - `backend/app/collectors/rest_api.py:26-33`, `backend/app/collectors/web_bs4.py:55`
- **Evidence**
  ```python
  # backend/app/api/pipeline_routers.py:292-296
  _SENSITIVE_CONFIG_EXACT_KEYS = frozenset(
      {"api_id", "api_hash", "session_path", "headers", "cookies", "authorization"}
  )
  _SENSITIVE_CONFIG_SUBSTRINGS = ("secret", "password", "api_key", "token")

  # backend/app/security/ssrf.py:52-53  — userinfo rejected, query string allowed
  if parsed.username or parsed.password:
      raise ValueError("Outbound URL must not contain embedded credentials")
  ```
- **Leak/exploit path**
  `_sensitive_config_key` is a **key-name** heuristic. `rest_api.url` and `web_bs4.base_url` are not sensitive by name, and `validate_outbound_url_syntax` blocks only `user:pass@` userinfo — a query-string credential (`?token=…`, `?api_key=…`, `?key=…`) passes. Such a URL is then written verbatim into:
  1. `audit_events.diff` on `source.create` (`pipeline_routers.py:417`) and `source.update` (`:503-506`) — both new in the delta — readable via `GET /api/v1/audit` (Admin, `admin` scope; `routers.py:666-679`);
  2. `GET /api/v1/sources` `config` (admin-only);
  3. `findings.source_label`, because `web_bs4` defaults `source_label` to `f"WebBS4: {base_url}"` (`web_bs4.py:55`), which flows into notifications (`runner.py:456`), Redis Streams and webhook payloads (`mappers.py:30`), and the CSV/XLSX export `source` column (`export_service.py:114`).

  The same gap applies to `scope_rules.output_settings.webhook_url` (e.g. a Splunk HEC `?token=`), which `ReclassifyService.update_settings` writes into the `settings.edit` audit diff unredacted (`reclassify_service.py:92-94`); that specific line is pre-existing and out of scope, but `GET /settings` becoming admin-only in the delta (`routers.py:614`) is the only thing standing between it and non-admins.
- **Impact**
  An operator who puts a provider token in a URL query string has it copied into the immutable audit log, the findings table, the notification feed, the SIEM stream, and every CSV/XLSX export — none of which are covered by the redaction helper. Requires an admin to make the mistake; no cross-role escalation. This is the most likely real-world secret-leak path in the delta because query-string tokens are a common provider convention.
- **Remediation**
  Extend the write-time URL validators to reject credential-bearing query parameters (`token`, `api_key`, `key`, `access_token`, `sig`, `signature`) unless the operator opts in, or add a value-level scrubber to `_redact_sensitive_config` that masks `([?&](?:token|api_key|key|access_token|sig|signature)=)[^&]+` in string values. The value-level scrubber is the smaller change and covers the audit and export paths at once.

---

### D-SEC-07 API published directly on host port 8000 alongside nginx

- **Severity** Informational · **Confidence** High · **Status** new
- **Location** `docker-compose.yml:43`, `:54-55`; `frontend/nginx.conf:15`
- **Evidence**
  ```yaml
  FORWARDED_ALLOW_IPS: ${DWMON_UI_PROXY_IP:-172.30.253.2}
  ports:
    - "8000:8000"
  ```
  ```nginx
  proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, not append
  ```
- **Leak/exploit path**
  Every secret-bearing endpoint in the delta — `GET/PUT/DELETE /script-cookies`, `GET/POST/DELETE /telegram-sessions*`, `POST /findings/{id}/reveal`, `GET /exports/csv`, `GET /audit`, `GET /sources` — is reachable directly on host port 8000, bypassing nginx entirely. The login throttle's key derivation (`routers.py:158`) trusts `request.client.host`, which uvicorn rewrites from `X-Forwarded-For` only for peers in `FORWARDED_ALLOW_IPS`; a direct connection to :8000 is not in that set, so the throttle keys on the real peer address (correct), but the API is exposed without the proxy layer's rate limiting or buffering. Whether port 8000 is firewalled in the target deployment is **unverified** (host ingress was not determined from the repo).
- **Impact**
  Widens the reachable surface for every finding above. The 30/min-per-IP and 5/min-per-IP+user login throttle is the only brute-force control on `/auth/login`, and it is enforced in Redis regardless of path, so this is an exposure note rather than a bypass.
- **Remediation**
  Bind the published port to loopback (`"127.0.0.1:8000:8000"`) or drop the `ports:` mapping and route everything through `ui`; if direct access is required, document the firewall requirement.

---

## Checked and clean

**Scripted-collector cookie management (`script_cookies.py`, `pipeline_routers.py:813-892`, `frontend/src/pages/SettingsPage.tsx`)**
- Write-only by construction. `ScriptCookieOut` exposes only `host`, `cookie_length`, `updated_at` (`pipeline_routers.py:817-820`); `list_hosts` returns `CookieSummary` built from lengths, never values (`script_cookies.py:92-97`). There is **no read-back route, no export, and no UI path** that returns a cookie value.
- Not in logs: `validate_cookie_value` / `normalize_cookie_host` raise value-free messages; `upsert_script_cookie` returns `detail=str(exc)` (`pipeline_routers.py:857`) and every message was checked to contain no submitted value.
- Not in audit: `script_cookie.update` diff is `{"host", "cookie_length"}` only (`pipeline_routers.py:858-865`); `script_cookie.delete` is `{"host"}` (`:883-890`). Asserted by `backend/tests/integration/test_phase3_extras.py:543-551`.
- Not in errors: the 422 handler strips the submitted `input` from every `RequestValidationError` entry (`backend/app/main.py:57-64`), so an oversized or CRLF-bearing cookie is rejected without echo. Asserted at `test_phase3_extras.py:516-521`.
- Not in the scripted-collector process environment or argv: the sandbox runs `python3 -I -S -B <tmp>/collector.py` with `env={}` and `cwd=<tmpdir>` (`backend/app/script_runtime/sandbox.py:68-84`); the cookie never leaves the broker process except as an outbound `Cookie` header (`broker.py:115-116`). `script-sandbox` has `network_mode: "none"` and mounts only `script_sandbox_sock` (`docker-compose.yml:111-126`), so it cannot reach the jar. `worker` containers are not given `DWMON_COOKIES_FILE` and do not mount `./secrets` (`docker-compose.yml:100-104`).
- File handling: atomic `mkstemp` + `fsync` + `os.replace`, `0600`, chown to the broker uid (`script_cookies.py:76-90`); host regex, printable-ASCII, no CR/LF, ≤16 KiB per cookie, ≤64 KiB file (`script_cookies.py:11-35`).
- UI: `SettingsPage.tsx` keeps the cookie in React state only, sends it via `PUT`, and clears it in `closeCookieModal`; the panel is gated on `isAdmin` (server-side `require_roles(Role.ADMIN, scope="admin")` is authoritative).

**Telegram sessions and interactive login (`telegram_sessions.py`, `telegram_channel.py`, `pipeline_routers.py:895-1040`)**
- OTP and 2FA password are **never persisted**: `_PendingLogin` holds `phone`, `phone_code_hash` and a live client in memory only, with a 300 s TTL and an 8-entry cap (`telegram_sessions.py:108-118`, `:144`, `:221-222`, `:255`). They are not written to the DB, audit, or logs.
- API responses return only `login_id`, `status`, and `session{name, is_default, in_use, updated_at}` (`pipeline_routers.py:914-917`, `:985-1002`). `TelegramLoginVerifyRequest` is `extra="forbid"` with `max_length` on both fields (`:908-911`).
- Error messages are class-only: `type(exc).__name__` is used, never `str(exc)`, for every failure branch (`:233-246`, `:300-311`, `:319-327`). No phone number, code, password, or session material is logged.
- Session files are written `0600` via atomic `os.replace`, with `.session-journal/-wal/-shm` sidecars removed before the rename (`:346-354`). Delete refuses while the flock is held (`:366-378`).
- Pool locking: `_acquire_session_lock` takes an exclusive `fcntl.flock` on the first free `<name>.lock` from the candidate list and polls otherwise (`telegram_channel.py:148-175`); `_should_yield_lock` releases before slow extraction (`:103-104`, `:478-479`). Session names are regex-restricted with no separators and `auto` reserved (`:59-66`), so no path traversal into the sessions directory.
- `_TelegramProgressLogger` (`telegram_channel.py:178-199`) intercepts every Telethon log record and forwards **only** two exact-match strings as `ProgressCode` values, discarding all interpolated arguments — this actively prevents Telethon from logging MTProto material to the root logger during collection.
- The caption-derived `7z` password (`telegram_channel.py:63-71`, `:250-253`) is a single `-p`-prefixed argv element; `subprocess.run` uses `capture_output=True` so 7z's output never reaches a log, and the password is not in `logs`, `error_summary`, or the DB. The `-p` argv exposure to same-container processes via `/proc/<pid>/cmdline` is **pre-existing** and out of scope.

**Source-config redaction round-trip (`pipeline_routers.py:292-355`, `:497-507`)**
- **Cannot recover a masked secret by diffing.** `_serialize_source` emits the fixed literal `***REDACTED***` regardless of the stored value (`:312`), so there is no length, prefix, or timing oracle. `GET /sources` for a non-admin returns `config: {}` (`:340-341`, `:431`).
- **Cannot overwrite a secret with the sentinel.** `_restore_redacted_config` (`:325-335`) restores from `previous` when the key exists and **drops the key entirely** when it does not, so a client can neither read nor clobber a secret through the placeholder.
- **Cannot smuggle a secret into a non-redacted key.** `_validate_collector_keys` enforces per-kind allowlists on create and update (`:358-372`, `:441`, `:498`); `headers` is redacted wholesale (`:292-294`); `fields`/`pagination` sub-objects have their own allowlists (`:75-78`, `:366-372`). `_redact_sensitive_config` recurses into nested dicts (`:313-314`).
- The only defect found is D-SEC-02 (the `rest_api` `fields` override) and D-SEC-06 (query-string credentials in URLs).

**Encryption and key material**
- `DWMON_ENCRYPTION_KEY` is **fail-closed**: `resolved_encryption_key` raises on empty or non-Fernet input and validates by constructing a `Fernet` (`config.py:33-41`); `docker-compose.yml:39,74,96` uses `${DWMON_ENCRYPTION_KEY:?…}`. This is a correct fix of #11 — no plaintext or ephemeral fallback remains.
- `FernetPasswordCipher` (`security/crypto.py:14-45`) is the only cipher; Fernet provides AES-128-CBC + HMAC-SHA256 with a random 128-bit IV and a timestamp, so there is no nonce/IV reuse surface. No new primitive, KDF, or custom crypto was introduced anywhere in the delta.
- `DWMON_JWT_SECRET` is fail-closed and entropy-validated: hex-only, ≥32 bytes, with empirical-bits ≥128 plus repeated/sequential rejection (`security/auth.py:45-61`, `config.py:43-49`). The hardcoded `dev-insecure-jwt-secret-change-in-prod-32b` default was removed from both `config.py` and `docker-compose.yml`; `backend/tests/unit/test_security.py:72` asserts it is now rejected.
- API keys: 256-bit `secrets.token_urlsafe(32)`, stored as unsalted SHA-256, compared with `hmac.compare_digest` (`security/auth.py:102-116`). Raw key returned exactly once at creation (`routers.py:225-226`); the `api_key.create` audit diff records only `name`, `scopes`, `expires_at` (`routers.py:228-238`).
- JWT revocation digest is SHA-256 of the signed input, not the signature (`security/auth.py:90-98`) — no key material derived from it.
- `cli.py export-openapi` generates an ephemeral Fernet key and `secrets.token_hex(32)` for offline schema export only; nothing is persisted.
- `backend/app/security/ssrf.py` contains no cryptographic logic.

**Hardcoded secrets**
- Scanned every added line in `git diff daf1257..HEAD` for key/token/password/private-key patterns, high-entropy hex and base64 runs, and cookie/session literals. **No embedded key, token, password, or private key was found** in application code, tests, fixtures, Dockerfiles, `docker-compose.yml`, `.env.example`, CI, or the frontend.
- Test fixtures are unambiguously synthetic: `UltraSecret99!`, `SyntheticFixture42!`, `SyntheticPipeline99!`, `AnalystFixturePass!`, `sid=SuperSecretCookieToken999; cf_clearance=xyz`, `synthetic-ui-session`, `SyntheticRevealMarker`.
- `.env.example` contains only `change_me_*` placeholders. `docker-compose.yml` retains the pre-existing `dwmon_dev_password` PostgreSQL fallback (`:7`, `:37`) and `config.py:12` retains the matching default DSN — both pre-existing and out of scope, but worth noting that the delta left them while hardening every other credential.
- The three new/rewritten Dockerfiles (`backend/Dockerfile`, `script-broker.Dockerfile`, `script-sandbox.Dockerfile`) contain no `ENV` or `ARG` secret, no `COPY` of a runtime file, and no build-time credential.

**Outputs: Redis Streams, webhooks, notifications, exports**
- `FindingEventDTO` (`publishers/mappers.py:7-31`) is a frozen dataclass with **no** `password` or `password_encrypted` field; only `password_status`, `password_length`, `password_masked`. All three mappers (`dwmon`, `ECS`, `OCSF`) map from that DTO, so no plaintext password can reach Redis Streams or the webhook. `CompositePublisher._dispatch` adds no fields (`publishers/sinks.py:76-90`).
- `RunEventDTO.metrics` for a published run contains integers only (`runner.py:482-491`). The `sample` list with `password_masked` is populated only when `dry_run` is true (`:492-500`) and `publish_output` is false for dry runs (`:449`), so it never reaches a sink.
- Notifications carry `f"New P1 candidate: {f.username}"` / `f"Exposed plaintext on {f.domain} ({f.source_label})"` (`runner.py:453-459`) and `safe_failure`-derived failure bodies (`:259`, `:558-563`) — no plaintext password, no session material.
- `ExportService.export_xlsx_redacted` (`export_service.py:176-230`) masks every password and asserts the mask shape (`:209`); `export_csv` and `export_xlsx_full` are the intended plaintext exports, Admin/Analyst + `exports:read` scoped, rate-limited, row-capped, and audited with `includes_plaintext` (`routers.py:706-766`, `export_service.py:66-88`). False-positive and verified-invalid findings are excluded (`:98-105`). No new export path emits session material or cookies.
- No plaintext password or session material enters `run_log_events` (all rows come from `ProgressCode.format`, which rejects non-int arguments — `domain/run_logs.py:33-41`) or `run_stages` (see D-SEC-01).

**Other secret-adjacent checks**
- `GET /api/v1/settings` (which returns `output_settings`, including `webhook_url`) is admin-only in the delta (`routers.py:614`); `GET /api/v1/audit` is admin + `admin` scope (`routers.py:670`).
- `RequestValidationError` `input` stripping is registered app-wide (`main.py:57-64`), so it covers all three routers. Every validator message in the delta was checked and none embeds a submitted value. `ScriptUploadRoute` additionally collapses script-upload validation errors to a fixed string (`script_routers.py:20-30`).
- Redis: the login-throttle Lua script takes only SHA-256 key digests and integer ARGV (`services/login_rate_limiter.py:11-28`, `:41-44`); no credential is placed in a Redis key or value.
- Retained artifacts are Fernet-encrypted to `0600` in a `0700` directory with a sanitised, length-bounded name (`retention_service.py:43-57`); `purge_expired` unlinks only when no un-purged row references the path (`:89-99`).
- The bearer token in `localStorage` (`frontend/src/api/client.ts:5-17`) is **pre-existing**, unchanged by the delta apart from the 204/empty-response handling and the SSE parser.
- The HIBP enricher still sends only the first 5 SHA-1 hex characters (`enrichers/hibp.py:22-24`) — k-anonymity preserved.
- `bounded_upload.py` spools the OathNet HTML body (which contains plaintext credentials) to a `TemporaryFile` in `settings.scratch_dir` created with mode `0700` (`bounded_upload.py:27-29`); `tempfile.TemporaryFile` uses `0600`.
