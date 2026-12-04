# RCE Analysis Results: dwmon

## Executive Summary
- Sinks analyzed: 7
- Vulnerable: 0
- Likely Vulnerable: 3
- Not Vulnerable: 4
- Needs Manual Review: 0

**Highest severity: High** (3 Likely Vulnerable findings — all one root cause: unvalidated Admin-controlled source `config` reaching a ripgrep argument vector, enabling `--pre` argument injection and arbitrary program execution inside the worker/API containers).

Key context:
- No `shell=True`, `os.system`, `os.popen`, `eval`, `exec`, `compile`, `importlib.import_module`, `__import__`, `pickle`, `marshal`, `yaml.load`, `jsonpickle`, or `shelve` usage exists anywhere in `backend/app`, `backend/alembic`, `backend/tests`, or `frontend/src`.
- All dynamic deserialization uses `json.loads` / `json.dumps` (safe format). `backend/pyproject.toml` contains no gadget-prone deserializers.
- `frontend/src` contains no `eval`, `new Function`, `vm.*`, dynamic `require`, or `child_process` usage; the only `setTimeout` calls pass function references. `frontend/scripts/gen-api.mjs` uses `execSync` but only with hardcoded constant paths and is developer build tooling with no runtime entry point.
- Every `subprocess.run` call in the codebase uses list form without `shell=True`; the findings below are **argument injection**, not shell metacharacter injection.
- No unauthenticated, Read-only, or Analyst path reaches any sink. The `POST /uploads/oathnet-html` endpoint's `config_override` only supplies `filename` and `content_bytes` to `ManualUploadCollector`, which executes no subprocesses.

## Findings

### [LIKELY VULNERABLE] Admin-controlled `rg_pattern` is passed as an unvalidated ripgrep argument, allowing `--pre` argument injection and arbitrary program execution
- **Severity**: High
- **File**: `backend/app/collectors/telegram_channel.py` (lines 119-126, 150, 152, 205, 276-284)
- **Endpoint / function**: `TelegramChannelCollector.rg_scan` / `TelegramChannelCollector.extract_and_scan`; reached from `POST /api/v1/sources/{source_id}/run` and `POST /api/v1/sources/{source_id}/test` (Admin), and from the ARQ job `run_source_job` (scheduler)
- **Category**: OS Command Injection
- **Issue**: `rg_pattern` occupies the positional PATTERN slot of `rg` in a list-form `subprocess.run` call. There is no `shell=True` (so no metacharacter injection), but the value is never validated to be a regex rather than a ripgrep option. A value beginning with `--` is parsed by ripgrep as an option. ripgrep supports `--pre=<COMMAND>`, which makes ripgrep **execute that program** for every file it searches. This converts an application-level Admin into an executor of arbitrary binaries inside the `worker-fast`/`worker-heavy`/`api` container.
- **Taint trace**:
  1. `POST /api/v1/sources` / `PATCH /api/v1/sources/{source_id}` body field `config` (arbitrary JSON, only `exclude_filename_keywords` is validated) → `Source.config` column in PostgreSQL. Guard: `require_roles(Role.ADMIN, scope="admin")`.
  2. `PipelineRunner.run_source` → `cfg = {**source.config, **(config_override or {})}` (`backend/app/pipeline/runner.py:103`).
  3. `plugin.collect(cfg, dict(source.checkpoint), dry_run=dry_run)` (`runner.py:112`).
  4. `rg_pattern = str(config.get("rg_pattern") or _DEFAULT_RG_PATTERN)` (`telegram_channel.py:205`).
  5. `asyncio.to_thread(self.extract_and_scan, dest, pw, label, msg_date, int(msg.id), rg_pattern)` (`telegram_channel.py:276-284`).
  6. `subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(target)], ...)` (`telegram_channel.py:121-125`).
- **Concern**: Verified locally (ripgrep 15.1.0, same `--pre` semantics as the Debian `ripgrep` package installed by `backend/Dockerfile`). With `rg_pattern = "--pre=<cmd>"`, ripgrep consumes `rg_pattern` as an option, treats the single remaining positional (the target file path) as the *pattern*, finds no path arguments, and therefore **searches the process working directory** (`/app` in the image) — executing `<cmd> <file>` once per file found. This was confirmed with a side-effect preprocessor (`PREPROC sample.txt` / `PREPROC sample2.txt` were logged for both files in the CWD). No shell is involved, so the injected command is a single program path (absolute, or resolved via `PATH`, or relative to the CWD) invoked with the searched file path as its only argument — an arbitrary-binary-execution primitive rather than a fully arbitrary command string.
- **Impact**: An authenticated Admin (or an attacker holding a stolen admin session / an admin-scoped `dwmon_` API key / DB write access to `sources.config`) gains arbitrary binary execution inside the worker and API containers, which hold `DWMON_ENCRYPTION_KEY`, the database credentials, the Telegram session, and the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` host directories. This crosses the documented Admin boundary (architecture §Trust Boundaries #5 and §Privilege Levels), which only grants "source administration", not OS-level code execution. A full arbitrary-code-execution chain is available by combining this with the Admin-controlled `config["scratch_dir"]`: setting `scratch_dir` to a directory inside the process CWD (`/app`) causes attacker-controlled Telegram attachments to be downloaded under the CWD, where `--pre=sh` would then execute them as shell scripts.
- **Remediation**:
  1. Pass the pattern after an explicit end-of-options marker so it can never be parsed as a flag: `subprocess.run(["rg", "-i", "-N", "--no-heading", "--", rg_pattern, str(target)])`.
  2. Validate `rg_pattern` at the API boundary (e.g. reject any value starting with `-`, cap its length, and/or compile it with `re.compile` to prove it is a regex) in `_validate_source_config` (`backend/app/api/pipeline_routers.py:36-41`).
  3. Consider invoking ripgrep's library bindings (`ripgrep` Python wrapper or a pure-Python scan) instead of shelling out, and restrict the search to an explicit directory rather than relying on the implicit CWD fallback.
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
  ```

### [LIKELY VULNERABLE] Admin-controlled `rg_pattern` reaches the Secretline `rg` invocation, enabling `--pre` argument injection and arbitrary program execution
- **Severity**: High
- **File**: `backend/app/collectors/custom/secretline.py` (lines 221, 307-308)
- **Endpoint / function**: `SecretlineCollector._collect_sync`; reached from `POST /api/v1/sources/{source_id}/run` and `POST /api/v1/sources/{source_id}/test` (Admin), and from the ARQ job `run_source_job` (scheduler)
- **Category**: OS Command Injection
- **Issue**: `rg_pattern` is placed in the positional PATTERN slot of `rg` in a list-form `subprocess.run` call. There is no `shell=True`, but the value is not validated to be a regex rather than a ripgrep option, so a value starting with `--` is parsed as an option. ripgrep's `--pre=<COMMAND>` option makes ripgrep execute the given program for each searched file.
- **Taint trace**:
  1. `POST /api/v1/sources` / `PATCH /api/v1/sources/{source_id}` body `config` (arbitrary JSON; only `exclude_filename_keywords` is validated) → `Source.config` in PostgreSQL. Guard: `require_roles(Role.ADMIN, scope="admin")`.
  2. `PipelineRunner.run_source` → `cfg = {**source.config, **(config_override or {})}` (`backend/app/pipeline/runner.py:103`) → `plugin.collect(cfg, ...)` (`runner.py:112`).
  3. `rg_pattern = str(config.get("rg_pattern") or _DEFAULT_RG_PATTERN)` (`secretline.py:221`).
  4. `subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(dest)], capture_output=True, text=True)` (`secretline.py:307`).
- **Concern**: This is the same primitive as the Telegram `rg_scan` finding, verified locally against ripgrep 15.1.0 (the Debian `ripgrep` package installed by `backend/Dockerfile` exposes the same `--pre` option). With `rg_pattern = "--pre=<cmd>"`, ripgrep consumes the token as an option, promotes the remaining positional (`str(dest)`) to the pattern, finds no path operands, and falls back to searching the process working directory (`/app`), executing `<cmd> <file>` once per file found (confirmed with a side-effect preprocessor that logged `PREPROC sample.txt` / `PREPROC sample2.txt`). The value is a single program path, not a shell command string, so this yields arbitrary binary execution rather than a fully arbitrary command line. `str(dest)` itself is always absolute (`dl_dir / f"{fid}.txt"` with `dl_dir` derived from `scratch_dir`), so it cannot be turned into an option.
- **Impact**: An authenticated Admin (or an attacker with a stolen admin session, an admin-scoped `dwmon_` API key, or write access to `sources.config`) gains arbitrary binary execution inside the `worker-fast`/`worker-heavy`/`api` container, which holds `DWMON_ENCRYPTION_KEY`, database credentials, the Telegram session, and the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` host directories. This exceeds the documented Admin capability set (architecture §Privilege Levels: "source administration"), which does not include OS-level code execution.
- **Remediation**:
  1. Insert an end-of-options marker so the pattern can never be parsed as a flag: `subprocess.run(["rg", "-i", "-N", "--no-heading", "--", rg_pattern, str(dest)], ...)`.
  2. Validate `rg_pattern` at the API boundary in `_validate_source_config` (`backend/app/api/pipeline_routers.py:36-41`): reject values starting with `-`, cap the length, and compile with `re.compile` to prove it is a regex.
  3. Pass an explicit search directory so ripgrep cannot fall back to scanning the process CWD.
- **Dynamic Test**:
  ```
  # 1. As Admin, set an option-shaped rg_pattern on the secretline source:
  curl -X PATCH https://<host>/api/v1/sources/<source_id> \
    -H "Authorization: Bearer <admin-jwt>" -H "Content-Type: application/json" \
    -d '{"config": {"base_url": "https://secretline.top", "rg_pattern": "--pre=/bin/sh"}}'

  # 2. Trigger the run:
  curl -X POST https://<host>/api/v1/sources/<source_id>/run -H "Authorization: Bearer <admin-jwt>"

  # Expected: ripgrep executes `/bin/sh <file>` for each file under /app instead of grepping the
  # downloaded dump; `GET /api/v1/runs/{run_id}/stages` shows rg_hits=0 or a fetch failure, and the
  # preprocessor's side effects are visible inside the container.
  ```

### [LIKELY VULNERABLE] Unvalidated source `config` JSON is the common taint origin for the ripgrep argument-injection primitives
- **Severity**: High
- **File**: `backend/app/collectors/telegram_channel.py` (lines 189-206), `backend/app/collectors/custom/secretline.py` (lines 218-221), `backend/app/api/pipeline_routers.py` (lines 36-41, 44-71, 178-226)
- **Endpoint / function**: `POST /api/v1/sources`, `PATCH /api/v1/sources/{source_id}` → `PipelineRunner.run_source` → `TelegramChannelCollector.collect` / `SecretlineCollector._collect_sync`
- **Category**: OS Command Injection
- **Issue**: `SourceCreateRequest.config` / `SourceUpdateRequest.config` accept an arbitrary `dict[str, Any]`. The only validation performed is `_validate_source_config`, which checks that `exclude_filename_keywords` is a `list[str]` and nothing else. Every other key — including `rg_pattern`, `scratch_dir`, `session_path`, `base_url`, `max_gb`, `max_bytes` — is stored verbatim in `sources.config` and later read by the collectors and forwarded into `subprocess.run` argument vectors. `rg_pattern` is the one key that reaches an executable's option parser.
- **Taint trace**:
  1. Admin HTTP body `config` → `SourceCreateRequest` / `SourceUpdateRequest` (`pipeline_routers.py:51`, `:66`), validated only by `_validate_source_config` (`pipeline_routers.py:36-41`).
  2. Persisted to `Source.config` (`pipeline_routers.py:194`, `:223`) — second-order storage in PostgreSQL.
  3. Read back by the scheduler (`workers/scheduler.py:69-84`) or by a manual run (`pipeline_routers.py:247-262`) → `PipelineRunner.run_source` → `cfg = {**source.config, **(config_override or {})}` (`pipeline/runner.py:103`).
  4. `plugin.collect(cfg, ...)` (`runner.py:112`) → `rg_pattern = str(config.get("rg_pattern") or _DEFAULT_RG_PATTERN)` (`telegram_channel.py:205`, `secretline.py:221`).
  5. `subprocess.run(["rg", "-i", "-N", "--no-heading", rg_pattern, str(target)], ...)` (`telegram_channel.py:121`, `secretline.py:307`).
- **Concern**: The authorization boundary is intact — both write endpoints require `require_roles(Role.ADMIN, scope="admin")` (`pipeline_routers.py:181`, `:207`), and the manual-upload endpoint's `config_override` only supplies `filename` and `content_bytes` to the `ManualUploadCollector`, which executes no subprocesses. So no Analyst, Read-only, or unauthenticated caller can reach these sinks. The risk is that an Admin is a *web application* principal, whereas the sinks execute inside a container that holds the Fernet encryption key, the database credentials, the Telegram session file, and bind-mounted host directories. Because `rg_pattern` is never checked to be a regex, the Admin can convert a "source administration" capability into arbitrary binary execution via ripgrep's `--pre` option (see the two findings above). `scratch_dir` and `session_path` are likewise unvalidated `Path` values, which additionally provides the file-placement step of the full chain (download attacker-controlled Telegram content under the process CWD so that `--pre=sh` executes it) and is a path-traversal concern in its own right.
- **Impact**: Privilege escalation from the highest application role to OS-level code execution inside the `api`, `worker-fast`, and `worker-heavy` containers, with access to `DWMON_ENCRYPTION_KEY` (all stored plaintext leaked credentials), `DATABASE_URL`, the Telegram session, and the bind-mounted `data/artifacts`, `data/scratch`, and `sessions` host directories. It is also a persistence/escalation step for an attacker who compromises a single admin session, an admin-scoped API key, or obtains write access to the `sources` table.
- **Remediation**:
  1. Add a strict per-kind allowlist/schema for `config` in `SourceCreateRequest` / `SourceUpdateRequest` (e.g. Pydantic models per `SourceKind`) instead of accepting `dict[str, Any]`; reject unknown keys.
  2. Validate `rg_pattern` (must not start with `-`; must compile with `re.compile`; length cap) and `scratch_dir` / `session_path` (must resolve inside the configured scratch and session roots).
  3. Add `--` before the dynamic pattern in every `rg` invocation and pass an explicit search path so ripgrep cannot fall back to scanning the process CWD.
  4. Consider separating the Admin role from the ability to execute collectors, or requiring a second factor for source-configuration changes, since source configuration is a de-facto code-execution capability.
- **Dynamic Test**:
  ```
  # Confirm the option-shaped value survives API validation:
  curl -X PATCH https://<host>/api/v1/sources/<source_id> \
    -H "Authorization: Bearer <admin-jwt>" -H "Content-Type: application/json" \
    -d '{"config": {"rg_pattern": "--pre=/bin/sh", "scratch_dir": "/app"}}'

  # Read it back — the API echoes the unvalidated config:
  curl https://<host>/api/v1/sources -H "Authorization: Bearer <admin-jwt>"

  # Trigger execution:
  curl -X POST https://<host>/api/v1/sources/<source_id>/run -H "Authorization: Bearer <admin-jwt>"
  # Expected: `/bin/sh <file>` is executed for each file ripgrep finds under /app.
  ```

### [NOT VULNERABLE] `7z` archive extraction with a Telegram-caption-derived password
- **File**: `backend/app/collectors/telegram_channel.py` (lines 143-148)
- **Endpoint / function**: `TelegramChannelCollector.extract_and_scan`
- **Reason**: The command is built as a list and executed without `shell=True`, so shell metacharacters in the password cannot inject a new command. The password is inserted as a single argv token via `cmd.insert(2, f"-p{password}")`; 7-Zip treats everything after the `-p` prefix in that token as the password value, so the value cannot be re-parsed as an additional switch. `str(archive)` is an absolute path built from `scratch_dir` plus a sanitized filename (`re.sub(r"[^A-Za-z0-9._-]+", "_", fname)`, line 271), and `ext_dir` is derived from `archive.parent` plus `ext_{channel_label}_{msg_id}` where `channel_label` is a Telegram username (alphanumeric/underscore only) and `msg_id` is an integer. No argument injection is reachable.
  - Out-of-scope note (path-traversal class, not RCE): `7z x -y -o<ext_dir>` is run against a fully untrusted archive with no member-path filtering, so a malicious archive can write outside `ext_dir` (zip-slip / absolute paths / symlinks). This is a separate vulnerability class and should be reported by the path-traversal assessment.

### [NOT VULNERABLE] `curl` mediafire download with a scraped URL
- **File**: `backend/app/collectors/custom/secretline.py` (lines 178-190)
- **Endpoint / function**: `SecretlineCollector._download_file`
- **Reason**: Both `subprocess.run` calls use list form with no `shell=True`. The only dynamic tokens are single argv elements: `mirrors["mediafire"]` (a raw `href` scraped from the remote page) and `m.group(1)` (constrained by `re.search(r'href="(https://download[^"]+)"', ...)` to always start with `https://`). A single injected curl option cannot reach a code-execution primitive: curl requires a URL operand, and with the one dynamic token consumed as an option there is no URL left, so curl aborts with exit code 2 before performing any transfer (verified locally: `curl -sSLf --connect-timeout 15 --max-time 30 "--stderr=/tmp/out.log"` → `curl: (2) no URL specified`).
  - Residual low-severity issue (not RCE): options that write a file without requiring a URL — `--stderr=<file>`, `--trace-ascii=<file>`, `--libcurl=<file>` — allow whoever controls the scraped Secretline page HTML to truncate or overwrite an arbitrary container file with curl's own diagnostic output. This is a destructive file-write/DoS primitive reachable from the external-service trust boundary (#6), not code execution. Recommend prefixing the dynamic URL with `--` or validating that the href starts with `https://` before use.

### [NOT VULNERABLE] `megadl` download with a scraped mega URL
- **File**: `backend/app/collectors/custom/secretline.py` (lines 194-200)
- **Endpoint / function**: `SecretlineCollector._download_file`
- **Reason**: `subprocess.run(["megadl", "--path", str(dest), mirrors["mega"]], ...)` uses list form with no `shell=True`, so shell metacharacters in the scraped href cannot inject a command. The href is a single argv element. Even if it begins with `-` and is parsed as a megatools option, megatools exposes no option that executes a command or a shell; and because the one dynamic token is consumed as an option, megadl is left with no URL operand and aborts without downloading, so the `--path` override cannot be leveraged to write attacker-controlled content to an arbitrary location. `str(dest)` is always an absolute path under `dl_dir`, so it cannot be reinterpreted as an option.

### [NOT VULNERABLE] `curl` pixeldrain download with a scraped URL
- **File**: `backend/app/collectors/custom/secretline.py` (lines 202-209)
- **Endpoint / function**: `SecretlineCollector._download_file`
- **Reason**: The command is `subprocess.run(curl_flags + ["-o", str(dest), mirrors["pixeldrain"]], ...)` — list form, no `shell=True`. `mirrors["pixeldrain"]` is constructed as `f"https://pixeldrain.com/api/file/{fid}"` in `extract_mirrors` (lines 71-73), so the token always begins with `https://` and can never be parsed by curl as an option. `str(dest)` is an absolute path under `dl_dir`. No argument or command injection is reachable.

## Sinks Analyzed
| # | Sink | File | Classification |
|---|---|---|---|
| 1 | `rg_scan` (`rg` with dynamic pattern) | `backend/app/collectors/telegram_channel.py:121` | LIKELY VULNERABLE |
| 2 | `7z` extraction with caption-derived password | `backend/app/collectors/telegram_channel.py:148` | NOT VULNERABLE |
| 3 | `curl` mediafire download | `backend/app/collectors/custom/secretline.py:180,188` | NOT VULNERABLE |
| 4 | `megadl` download | `backend/app/collectors/custom/secretline.py:196` | NOT VULNERABLE |
| 5 | `curl` pixeldrain download | `backend/app/collectors/custom/secretline.py:204` | NOT VULNERABLE |
| 6 | `rg` scan in Secretline | `backend/app/collectors/custom/secretline.py:307` | LIKELY VULNERABLE |
| 7 | Source `config` → collector subprocess data flow | `telegram_channel.py:189-206`, `secretline.py:218-221`, `pipeline_routers.py:36-41` | LIKELY VULNERABLE |
