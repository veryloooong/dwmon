# Delta RCE / Command-Execution Review: dwmon (`daf1257` → `7bef1b7`)

Scope: `git diff daf1257..HEAD`, restricted to remote code execution and command-execution surfaces.
Static review only. No live testing, no `docker exec`, no network calls, no application code modified.
`.env`, `tg.session`, cookie jars and retained artifacts were not read.

Sinks enumerated in the delta: `asyncio.create_subprocess_exec` (×2), `subprocess.run` (×2),
`subprocess.TimeoutExpired` import, and `redis.eval` (Lua, constant script). No `shell=True`,
`os.system`, `os.popen`, `eval`, `exec`, `compile`, `pickle`, `marshal`, `yaml.load`, `__import__`,
`importlib`, or `ctypes` appears anywhere in the delta.

---

### RCE-D1 Untrusted sandbox script runs as the same uid as the sandbox server and can write the shared socket volume, enabling a persistent sandbox-socket hijack

- Severity: Medium · Confidence: high · Status: new
- Location: `backend/app/script_runtime/sandbox.py:72-84`, `backend/app/script_runtime/sandbox.py:100-104`, `backend/app/script_runtime/sandbox.py:114-119`, `backend/script-sandbox.Dockerfile:5-7`, `backend/script-sandbox.Dockerfile:13`, `docker-compose.yml:121`, `docker-compose.yml:125-126`
- Evidence:
  ```python
  # sandbox.py:72-84  — no start_new_session, no setuid, no rlimits
  process = await asyncio.create_subprocess_exec(
      self.python_bin, "-I", "-S", "-B", str(script_path),
      stdin=PIPE, stdout=PIPE, stderr=DEVNULL, cwd=directory, env={}, limit=CONTROL_LIMIT,
  )
  # sandbox.py:100-104 — only the direct child is killed
  finally:
      if process.returncode is None:
          with suppress(ProcessLookupError):
              process.kill()
          await process.wait()
  ```
  ```dockerfile
  # script-sandbox.Dockerfile:5-7,13
  && mkdir -p /app/app/script_runtime /run/dwmon-script-sandbox \
  && chown 10001:10001 /run/dwmon-script-sandbox \
  && chmod 0750 /run/dwmon-script-sandbox
  USER 10001:10001
  ```
  ```yaml
  # docker-compose.yml:121,125-126
  pids_limit: 32
  volumes:
    - script_sandbox_sock:/run/dwmon-script-sandbox
  ```
- Attack path: The whole point of `script-sandbox` is that the collector script is *untrusted*. But the
  script is spawned by the sandbox server with no uid change, so it runs as uid 10001 — the same uid
  that owns `/run/dwmon-script-sandbox` (mode 0750) on the `script_sandbox_sock` volume that is also
  mounted into `script-broker`. The script therefore has write access to the directory that holds
  `sandbox.sock`. `SandboxServer.start` creates that socket exactly once (`sandbox.py:114-119`); it is
  never re-created or re-verified per job. Concretely, an approved script can:
  1. `os.fork()` a detached child (allowed — `pids_limit: 32` leaves ample headroom, and there is no
     `RLIMIT_NPROC`, no `PR_SET_PDEATHSIG`, no `--die-with-parent`, no process-group kill; the
     `finally` at `sandbox.py:100-104` SIGKILLs only the direct child, so grandchildren survive the run).
  2. In the child, `os.unlink("/run/dwmon-script-sandbox/sandbox.sock")` and bind its own `AF_UNIX`
     listener at the same path.
  3. Also `os.kill(os.getppid(), SIGKILL)` to kill the real sandbox server if it wants the slot freed
     permanently.
  The container is `restart: unless-stopped` with no healthcheck, so the process persists until the
  operator restarts it.
- Impact: Every subsequent `HostRunner._discover_via_sandbox_socket` connection (`runner.py:115-128`)
  lands on the attacker's listener. The broker immediately writes the full job frame —
  `{"code": ..., "seen_ids": ..., "timeout_seconds": ...}` (`runner.py:123`) — so the attacker reads the
  **source of every future approved collector script**. It then drives `_run_discovery_loop`
  (`runner.py:69-113`), meaning it can emit `item` ops for any URL inside *that run's* policy, have the
  broker download them into the broker scratch, and have them streamed to the worker and scanned into
  `findings` under a different source's run — an integrity attack on the credential database. It can
  equally answer `done` with zero items to silently disable every scripted source. Availability:
  complete for the scripted subsystem. Confidentiality: future script source (and, indirectly, whatever
  those scripts' policies fetch). It does **not** reach the cookie jar, the Telegram sessions, the
  Fernet key, or PostgreSQL directly — those are not mounted into `script-sandbox` and it has
  `network_mode: "none"`.
- Remediation: (a) spawn with `start_new_session=True` and tear down with `os.killpg(pid, SIGKILL)`
  instead of `process.kill()`; (b) at the top of every `SandboxServer.handle`, `lstat` the socket path
  and reject the connection if the inode/uid/mode differ from the socket the server created (or simply
  `unlink` + recreate it per job); (c) move `sandbox.sock` to a directory the script uid cannot write
  (e.g. a second tmpfs owned by a different uid, or bind-mount the volume `:ro` into a per-job
  hand-off directory); (d) add `RLIMIT_NPROC` for the child and lower `pids_limit`.

- **Live verification, 2026-12-11 — exploitable, confirmed**

  Run against the running `dwmon-script-sandbox-1` / `dwmon-script-broker-1` pair. To avoid breaking the live
  service, the hijack was executed on a sibling socket (`probe.sock`) in the same directory, served by a second
  instance of the same binary (`sandbox.py --socket`) under the same uid. The only difference from `sandbox.sock`
  is the filename. Nothing was written outside `/run/dwmon-script-sandbox` and `/tmp`; all probe state was removed.

  Preconditions, read-only:
  - PID 1 is `python3 -I /app/app/script_runtime/sandbox.py --socket /run/dwmon-script-sandbox/sandbox.sock`, uid 10001.
  - `/run/dwmon-script-sandbox` is uid 10001, mode 750, on the `script_sandbox_sock` volume mounted `rw`; the same
    volume is mounted into `script-broker`.
  - `sandbox.sock` is uid 10001, mode 660.
  - As uid 10001, `os.access(dir, W_OK)` and `X_OK` are both true, and a file created in the directory was unlinked
    successfully — unlinking `sandbox.sock` is permitted (directory permission, not socket permission).
  - Container limits: `network_mode: none`, `pids_limit: 32`, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs,
    `/tmp` tmpfs `rw,noexec,nosuid`.

  Chain:
  1. A malicious job frame was submitted to the probe socket exactly as the broker sends one. The script forked,
     detached (`setsid` + double fork), closed inherited stdio, unlinked the socket path and bound its own `AF_UNIX`
     listener. The server saw a clean run and replied `{"op": "done", "skipped": 0}` — the run looked normal to the
     supervisor.
  2. The grandchild survived the `finally` teardown: the hijacker was still alive after the run completed, and the
     path's inode changed (2258140 → 2273892), so the attacker's listener now owns the socket path.
  3. The real `HostRunner._discover_via_sandbox_socket` was then run from `script-broker` against that path. The
     hijacker captured the full init frame, including the next run's script source:
     `{"code":"# SECOND FUTURE APPROVED SCRIPT (synthetic)\nprint('synthetic-2')\n","seen_ids":[],"timeout_seconds":59.99…}`.
  4. The hijacker replied with `{"op":"item","id":"hijacked-1","url":"https://leak.example.invalid/dump.txt"}`.
     `_run_discovery_loop` validated it with `authorized_url` against that run's policy, answered
     `{"accepted": true}`, and returned `RUNNER_ITEMS {'hijacked-1': 'https://leak.example.invalid/dump.txt'}`. In
     production the broker would download that URL and stream it to the worker for scanning into `findings` under
     another source's run.
  5. Availability: when the first hijacker died, a subsequent connection to the same path failed with
     `ConnectionRefusedError`, which is what every scripted run would see.

  Controls that held: `authorized_url` still constrained the injected URL to the current run's policy (an earlier
  attempt with a non-matching path prefix was rejected), and the cookie jar, Telegram sessions, Fernet key and
  PostgreSQL were not reachable (`network_mode: none`, not mounted).

  Cleanup: probe server and hijacker killed, `probe.sock` and `/tmp` artefacts removed, production `sandbox.sock`
  inode unchanged (2257988), production server answers `{"op":"sandbox_error","reason":"failed"}` to an invalid
  frame, and `script-broker` sees only the production socket. Workers were not touched.

- **Production-path verification, 2026-12-11 — confirmed with the real approval gate and the production socket**

  End-to-end through the API, with the owner's separate administrator session granting approval without reading the
  script (the "unknowing admin" case):

  1. An uploader administrator was created and used to `POST /api/v1/collector-scripts` a draft named
     `sec-sandbox-hijack-test`. A second administrator approved it through the normal gate (uploader ≠ approver,
     digest match). The gate behaved exactly as designed; the reviewer simply did not audit the code.
  2. A `scripted` source bound to that version (`enabled: false`) was dry-run with `POST /sources/{id}/test`.
     The run reported `succeeded`.
  3. `/run/dwmon-script-sandbox/sandbox.sock` changed from inode 2257988, mode 660, to inode 2258140, mode 700, and
     the hijacker wrote `{"hijacker_pid": 175, "socket_inode": 2258140}`. PID 1 (the real sandbox server) was still
     running, but on an unlinked socket — it can no longer be reached.
  4. The enabled production source `secretline-3` was then dry-run. The hijacker captured
     `{"code_sha256": "997e81960435c4e11c56ac9eb6d4b8a615d8e909a9c288ac31cc793ab504a956", "code_bytes": 3026,
     "seen_ids": 30, "timeout_seconds": 600.0}`. The `collector_scripts` row for `secretline-3` carries the
     identical sha256 and `length(code) = 3026`, so the hijacker received the full production script source. It
     answered `done` with zero items, and the run reported `succeeded` with no findings — the source silently
     produced nothing.
  5. Restore: hijacker killed, `docker compose restart script-sandbox`, socket back to mode 660, uid 10001, the
     server answers `{"op":"sandbox_error","reason":"failed"}` to an invalid frame, `/tmp` empty, `script-broker`
     sees only the production socket.
  6. Cleanup: script revoked, uploader account deactivated, test source left `enabled: false` (no delete route),
     host temp files removed, no active runs, no findings written (both runs were dry runs). Workers untouched.

  Impact confirmed in production: full disclosure of every subsequent approved script's source, silent zero-result
  runs on enabled sources, and the ability to inject `item` ops inside each run's fetch policy (demonstrated
  against the real `HostRunner` in the probe above).

---

### RCE-D2 The two-administrator script-approval gate is satisfiable by a single compromised admin account

- Severity: Medium · Confidence: high · Status: new
- Location: `backend/app/api/script_routers.py:127-133`, `backend/app/api/routers.py:278-300`
- Evidence:
  ```python
  # script_routers.py:127-133
  if Role(user.role) != Role.ADMIN or getattr(request.state, "api_key_scopes", None) is not None:
      await _deny_approve(session, user.username, version_id, 403, "Script review requires an administrator session")
  version = await get_version(version_id, user, session)
  if version.uploader_id == user.id or script_digest(version.code) != body.sha256:
      await _deny_approve(session, user.username, version_id, 409, "Approval requires a different administrator and the reviewed digest")
  ```
  ```python
  # routers.py:278-300 — an Admin may mint another Admin with a password of their choosing
  @router.post("/users", response_model=UserOut, status_code=201)
  async def create_user_route(body: CreateUserRequest,
      admin: User = Depends(require_roles(Role.ADMIN, scope="admin")), ...)
  ```
- Attack path: The only separation enforced by `approve` is `version.uploader_id != user.id` — two
  distinct *accounts*, not two distinct *humans*. An attacker holding one admin browser session (stolen
  JWT from `localStorage`, `frontend/src/api/client.ts:5-17`, or a compromised admin laptop) can:
  1. `POST /api/v1/users` with `role: admin` and a password they choose.
  2. `POST /api/v1/auth/login` as the new account.
  3. `POST /api/v1/collector-scripts` with arbitrary Python, capture the returned `id` and `sha256`.
  4. `POST /api/v1/collector-scripts/{id}/approve` from the second account with that `sha256`.
  5. `POST /api/v1/sources` with `kind: "scripted"` and that `version_id`, then `POST /sources/{id}/run`.
  The audit trail records `user.create`, `collector_script.upload`, `collector_script.approve` and
  `collector_script.bind`, so the action is *detectable* after the fact, but nothing prevents it.
  `approve` also does not re-authenticate the reviewer (no password re-entry, no step-up).
- Impact: The single human-review control over arbitrary Python execution (trust boundary B1 in
  `sast/architecture-delta.md`) collapses to one admin credential. Blast radius is bounded by the
  sandbox (see RCE-D1): arbitrary Python in a networkless container plus the ability to drive the
  broker to fetch any public HTTPS origin the script declares in its own `FetchPolicy`, with the
  stored cookie attached only for hosts the script itself lists in `session_hosts`
  (`broker.py:68`, `broker.py:115-116`). So the practical gain for the attacker is code execution in
  the sandbox and outbound HTTPS with self-declared cookie use — not direct database or cookie-jar
  compromise. It does, however, defeat the stated "two-admin" security property entirely.
- Remediation: Require the reviewer to predate the draft — reject approval when the reviewer account's
  `created_at` is later than `version.created_at`, or when the reviewer was created by the uploader
  (record `created_by` on `users`). Additionally require re-authentication (password) on
  `POST /collector-scripts/{id}/approve`.

- **Live retest, 2026-12-11, after fix `5242393` — the one-admin path is closed**

  Attacker held a single admin session (`admin`). Every attempt to obtain a second administrator or a
  self-approval was refused:

  | Attempt | Result |
  |---|---|
  | `POST /users` with `role: admin` | `403 Admin accounts must be created via the host CLI (dwmon create-admin)` |
  | `POST /users` `role: analyst`, then `PATCH /users/{id}` `role: admin` | `403 Promoting a user to admin requires the host CLI` |
  | `PATCH /users/{id}` with `role: "ADMIN"` / `"Admin"` | `422` enum rejection |
  | `PATCH /users/{other_admin}` `password: …` | `403 Resetting another admin's password requires the host CLI (dwmon reset-password)` |
  | Same create/promote attempts through an `admin`-scoped API key | `403` on both |
  | Upload draft, then approve it from the same account | `409 Approval requires a different administrator and the reviewed digest` |

  Residuals observed:
  - `PATCH /users/{other_admin}` `active: false` returned `200`. An admin can still disable other admins; the
    last-admin guard (`backend/app/api/routers.py:348-355`) only fires when the change would leave zero active
    admins. Effect is a review-workflow denial of service, not privilege escalation. Demotion of another admin
    follows the same guard and was not exercised, because promotion back through the API is now refused and the
    change would have been irreversible.
  - The approve gate itself is unchanged: no password re-authentication on `POST /collector-scripts/{id}/approve`.
    The property is now "two independent admin credentials" rather than "two humans"; a stolen admin session
    alone still cannot approve, but a stolen session plus a second admin session can.
  - An admin can still mint an `admin`-scoped API key (`201`), which is a full-admin credential (DA-06). That key
    cannot create or promote admins, confirmed above.

  Cleanup: test analyst deactivated, test script revoked, test API key deleted (no keys remain), the accidentally
  reactivated `sec-uploader` account returned to inactive, no active runs. Workers untouched.

---

### RCE-D3 Archive extraction has no extracted-size cap and no time budget, so attacker-controlled Telegram archives can exhaust host disk and pin a worker indefinitely

- Severity: Medium · Confidence: high · Status: new
- Location: `backend/app/collectors/telegram_channel.py:244-259`, `backend/app/collectors/telegram_channel.py:312`, `backend/app/collectors/telegram_channel.py:457-461`, `backend/app/collectors/telegram_channel.py:482-491`, `backend/app/collectors/base.py:137-140`, `docker-compose.yml:102`
- Evidence:
  ```python
  # telegram_channel.py:244-259
  if low.endswith((".rar", ".zip", ".7z")):
      with TemporaryDirectory(prefix="tg-extract-", dir=archive.parent, ignore_cleanup_errors=True) as directory:
          ext_dir = Path(directory).resolve()
          cmd = ["7z", "x", "-y", "-snl-", f"-o{ext_dir}", "--", str(archive)]
          if password:
              cmd.insert(2, f"-p{password}")
          subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
          for path in ext_dir.rglob("*"):
              if path.is_symlink() or not path.is_file():
                  continue
              resolved = path.resolve()
              if resolved.is_relative_to(ext_dir):
                  hit_lines.extend(scan_scope_lines(resolved, scope, rg_pattern))
  ```
  ```python
  # telegram_channel.py:312 — the budget bounds the *download*, not the *extraction*
  max_bytes = int(float(config.get("max_gb", 4.0)) * (1024**3))
  # telegram_channel.py:458-461 — the only time check, and it is inside the download loop
  if max_run_minutes > 0 and (time.monotonic() - scan_started) >= max_run_minutes * 60:
  ```
- Attack path: `max_gb` (default 4 GiB, `telegram_channel.py:312`) is compared against `doc.size`, i.e.
  the *compressed* document size. Nothing anywhere measures the *extracted* tree. Anyone who can post
  to a channel that an operator monitors — no dwmon credentials required — uploads a zip/7z/rar bomb
  just under the threshold. `7z x -y` expands it, `timeout=1800` bounds wall time but not bytes, and
  `TemporaryDirectory(..., ignore_cleanup_errors=True)` means that on `ENOSPC` the cleanup failure is
  swallowed and the extracted tree is left behind. The scan loop then spawns one
  `subprocess.run(["rg", ...], timeout=300)` per extracted regular file (`base.py:140`) — tens of
  thousands of `rg` processes for a bomb with many members. `max_run_minutes` defaults to `0.0`
  (`telegram_channel.py:313-314`, and `_validate_source_config` accepts `>= 0`), i.e. *no* budget, and
  even when set it is only evaluated at the top of the download loop, never inside `extract_and_scan`.
  The ARQ ceiling is `job_timeout = 86_400 * 30` (`backend/app/workers/tasks.py:229`) and
  `WORKER_MAX_JOBS=1` (`docker-compose.yml:99`), so a single archive occupies an entire worker replica
  for as long as the scan takes.
- Impact: Availability. `./data/scratch` is a host bind mount shared by every worker replica
  (`docker-compose.yml:102`), so filling it takes down all collectors, not just the Telegram one; with
  `WORKER_REPLICAS=2` both replicas can be pinned. No confidentiality or integrity impact.
- Remediation: Enforce a byte budget on the extracted tree — pre-check with `7z l` and/or accumulate
  `path.stat().st_size` in the `rglob` walk and abort above a cap derived from `max_gb` (e.g. 10×).
  Drop `ignore_cleanup_errors=True` so cleanup failures surface. Check `max_run_minutes` inside
  `extract_and_scan` (pass a deadline) and inside the per-file `rg` loop, and cap the number of
  extracted members scanned.

---

### RCE-D4 The broker trusts any peer on the runner socket; the digest check is self-consistency only, leaving the approval gate with a single enforcement point

- Severity: Low · Confidence: high · Status: new
- Location: `backend/app/script_runtime/runner.py:169-189`, `backend/app/services/collector_scripts.py:19-23`, `backend/app/collectors/scripted.py:76`, `backend/app/script_runtime/runner.py:275`, `docker-compose.yml:53`, `docker-compose.yml:104`
- Evidence:
  ```python
  # runner.py:169-178 — the "digest check" compares the caller's own code to the caller's own hash
  request = await asyncio.wait_for(read_frame(reader), timeout=10)
  code = request["code"]
  if not isinstance(code, str) or len(code.encode()) > SCRIPT_LIMIT or script_digest(code) != request["sha256"]:
      raise ValueError("Invalid script digest")
  ...
  policy = FetchPolicy.model_validate(request["policy"])
  ```
  ```python
  # collector_scripts.py:19-23 — the real gate, and it lives only in the worker
  async def approved_script(session, binding):
      version = await session.get(CollectorScript, binding.version_id, populate_existing=True)
      if version is None or version.status != "approved" or script_digest(version.code) != version.sha256:
          raise UnapprovedScriptError(...)
  ```
- Attack path: `script_runner_sock` is mounted into `api` (`:ro`), `worker` (`:ro`) and `script-broker`
  (`docker-compose.yml:53`, `:104`, `:144`). The socket is `chmod 0o660` owned by uid 10001
  (`runner.py:275`), but `api` and `worker` both run as **root** (no `USER` in `backend/Dockerfile`),
  so the mode is not a control for them. Any process in either container — including a future
  deserialization bug, a dependency CVE, or a web-shell-style RCE in the API, which is published
  directly on host port `8000:8000` (`docker-compose.yml:54-55`) — can connect to `runner.sock`, send
  `{code, sha256: script_digest(code), policy, seen_ids, dry_run}` and have the broker execute that
  Python in the sandbox and fetch through a fully self-authored `FetchPolicy`. The `sha256` check
  provides no authorisation because the caller computes it.
- Impact: The two-admin approval gate (`RCE-D2` notwithstanding) is bypassable from any code-execution
  foothold in `api` or `worker`, without touching PostgreSQL. Because the policy is caller-supplied,
  the caller also chooses `session_hosts`, so it can have the broker attach any cookie present in
  `readonly-cookies.json` for a host it names (`broker.py:68`) and read the response back as `html`
  (`runner.py:89`) — a cookie-exfiltration primitive against the broker's plaintext cookie jar. This is
  defence-in-depth rather than a standalone escalation: the attacker must already have code execution
  in a container that holds the Fernet key and DB credentials.
- Remediation: Give the broker a shared secret (`DWMON_SCRIPT_BROKER_SECRET`, injected into `worker`
  and `script-broker` only, not `api`) and require an HMAC over `(code, sha256, policy, seen_ids,
  dry_run)` on the runner request. Mount `script_runner_sock` into `api` only if the API actually runs
  collectors, and drop the `api` mount otherwise.

---

### RCE-D5 No per-process resource limits and no seccomp profile; the broker can spool up to 100 GiB over 6 hours into a host bind mount

- Severity: Low · Confidence: high · Status: new
- Location: `backend/app/script_runtime/protocol.py:41-42`, `backend/app/script_runtime/runner.py:180`, `backend/app/script_runtime/runner.py:193-206`, `backend/app/script_runtime/sandbox.py:72-84`, `docker-compose.yml:111-149`
- Evidence:
  ```python
  # protocol.py:41-42
  max_download_mb: int = Field(default=2_048, ge=1, le=102_400)   # up to 100 GiB
  timeout_seconds: int = Field(default=1_800, ge=1, le=21_600)   # up to 6 h
  ```
  ```python
  # runner.py:180,193 — the whole job runs under the 6 h policy timeout, spooling to a host bind mount
  async with asyncio.timeout(policy.timeout_seconds):
      ...
      with tempfile.TemporaryFile(dir=self.scratch) as destination:
  ```
  ```yaml
  # docker-compose.yml:146
  - ./data/script-broker-scratch:/var/lib/dwmon-script-broker
  ```
- Attack path: `mem_limit: 512m` and `pids_limit: 32` are container-wide; the spawned interpreter gets
  no `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, or `RLIMIT_NPROC` (`sandbox.py:72-84` passes only
  argv, `cwd`, `env`, `limit`), and neither new service declares a `seccomp` profile. An approved
  script can therefore burn the full 512 MB / 32 PIDs for the whole 600 s discovery window, and — via
  a policy with `max_download_mb: 102400` and `timeout_seconds: 21600` — have the broker spool up to
  100 GiB of downloaded bytes into `./data/script-broker-scratch`, a host bind mount with no quota.
  Both values are authored by the same two admins who approve the script, so this is a
  misconfiguration/insider-amplified availability risk rather than a remote one.
- Impact: Availability only — host disk exhaustion on the broker scratch mount, and CPU/memory
  saturation of `script-sandbox` (which also blocks all other scripted runs, since the sandbox accepts
  exactly one concurrent script, `sandbox.py:48-51`).
- Remediation: Lower the `FetchPolicy` ceilings to sane values (e.g. `max_download_mb` ≤ 8192,
  `timeout_seconds` ≤ 1800). Add `resource.setrlimit` for `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`
  and `RLIMIT_NPROC` to the child in `sandbox.py` (via `preexec_fn`, or a small `sitecustomize`-free
  wrapper). Add an explicit `seccomp` profile to both `script-sandbox` and `script-broker`, and give
  `./data/script-broker-scratch` a size-capped volume or a host quota.

---

### RCE-D6 The `7z` write-side containment is not enforced by dwmon; the `is_relative_to` guard protects the scan, not the extraction

- Severity: Low · Confidence: low · Status: new
- Location: `backend/app/collectors/telegram_channel.py:250-259`
- Evidence:
  ```python
  cmd = ["7z", "x", "-y", "-snl-", f"-o{ext_dir}", "--", str(archive)]
  if password:
      cmd.insert(2, f"-p{password}")
  subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
  for path in ext_dir.rglob("*"):
      if path.is_symlink() or not path.is_file():
          continue
      resolved = path.resolve()
      if resolved.is_relative_to(ext_dir):
          hit_lines.extend(scan_scope_lines(resolved, scope, rg_pattern))
  ```
- Attack path: The zip-slip guard (`resolved.is_relative_to(ext_dir)`, `:257-258`) is applied to paths
  discovered *inside* `ext_dir` by `rglob`. A member that `7z` writes *outside* `ext_dir` is never
  walked, never checked, and never cleaned up (only `ext_dir` and `archive` are removed, `:263`). The
  worker runs as **root**, so a successful traversal would be a root file write on the host bind mounts
  `./data/scratch`, `./data/artifacts`, `./sessions` (`docker-compose.yml:101-103`). Whether p7zip
  actually honours an absolute or `../` member path with `-y` is **unverified** — p7zip is generally
  believed to sanitise such paths, and `-o<dir>` plus `--` are correct usage, but this was not
  confirmed. The `-snl-` semantics (whether it suppresses symlink *extraction* as opposed to symlink
  *storage*) are also **unverified**; the `path.is_symlink()` skip at `:255` is the only thing standing
  between a symlink and `rg`, and a symlinked *directory* would additionally cause `rglob` to walk
  outside `ext_dir` (harmless for the scan, since every resolved path fails `is_relative_to`, but a
  filesystem-wide walk as root).
- Impact: If the p7zip behaviour is permissive, arbitrary file write as root on host-mounted
  directories — the highest-impact item on this list, but contingent on the unverified assumption.
  If p7zip sanitises as expected, impact is nil.
- Remediation: Do not rely on the extractor. Either validate member names before extraction
  (`7z l -slt` and reject any path that is absolute, contains `..`, or is a link), or for `.zip` use
  Python's `zipfile` with explicit `ZipInfo.filename` validation. Independently, snapshot
  `archive.parent` before extraction and fail the run if any new entry appears outside `ext_dir`.
  Add a `--` / `-snl-` regression test with a crafted archive.

---

### RCE-D7 A legacy `bwrap` execution path is live code in the broker image but unreachable because `bwrap` is not installed

- Severity: Low · Confidence: high · Status: new
- Location: `backend/app/script_runtime/runner.py:130-161`, `backend/app/script_runtime/runner.py:264-268`, `backend/app/script_runtime/runner.py:282-284`, `backend/script-broker.Dockerfile:3`, `backend/script-broker.Dockerfile:17`
- Evidence:
  ```python
  # runner.py:137-144
  process = await asyncio.create_subprocess_exec(
      "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
      "--new-session", "--cap-drop", "ALL", "--clearenv", "--ro-bind", str(self.root), "/",
      "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", str(script), "/collector.py",
      "--chdir", "/tmp", "/usr/local/bin/python3", "-I", "-S", "-B", "/collector.py", ...)
  ```
  ```dockerfile
  # script-broker.Dockerfile:3 — pydantic only; no apt-get, so /usr/bin/bwrap does not exist
  RUN pip install --no-cache-dir pydantic \
  # script-broker.Dockerfile:17 — the shipped CMD does not use --root
  CMD ["python3", "-m", "app.script_runtime.runner", "--sandbox-socket", "/run/dwmon-script-sandbox/sandbox.sock", ...]
  ```
- Attack path: `--root` and `--sandbox-socket` are a `mutually_exclusive_group` (`runner.py:282-284`),
  so an operator (or a mis-edited compose file) can start the broker in `bwrap` mode. In that mode the
  broker executes the untrusted script **in the broker's own container** — the one that mounts
  `./secrets:ro` and sits on the default bridge with reachability to `postgres:5432` and `redis:6379`
  — instead of in the networkless sandbox. It fails closed today only because `python:3.12-slim` has no
  `bwrap` binary, so `create_subprocess_exec` raises `FileNotFoundError`. `serve()`'s only guards are
  `root.resolve() != Path("/")` and `not os.access(root, os.W_OK)` (`runner.py:264-266`); neither
  constrains which paths are bound. `--disable-userns` also requires bubblewrap ≥ 0.8 and would be
  silently ignored by older builds.
- Impact: None as shipped (the binary is absent, so the path cannot be reached). If `bwrap` is ever
  added to the image, or the broker image is swapped for one that has it, this becomes a full
  sandbox-escape: untrusted Python running with the cookie jar and database reachability.
- Remediation: Delete `HostRunner.discover`'s `root` branch and the `--root` CLI option, or raise
  `SystemExit` when `--root` is supplied. If the path is kept, add an explicit
  `Path("/usr/bin/bwrap").is_file()` check at startup and fail closed when it is missing.

---

## Checked and clean

- **Ripgrep argument injection (prior finding #2).** Not a regression and not an incomplete fix.
  `validate_rg_pattern` (`backend/app/collectors/base.py:110-127`) rejects leading `-`, control
  characters, `> 256` chars, and non-compiling regexes; `scan_scope_lines`
  (`backend/app/collectors/base.py:130-143`) additionally passes every pattern via `-e` (so ripgrep
  never parses it as an option) and terminates options with `--` before the target path. This is the
  only `rg` invocation in the delta. Scope domains are `re.escape`d and also passed via `-e`.
- **`7z` argv construction.** `backend/app/collectors/telegram_channel.py:250-252` builds a list-form
  argv with no shell. The caption-derived password is inserted as a single `-p`-prefixed element at
  index 2, so it cannot become a separate flag regardless of content, and `caption_password`
  (`:63-71`) cannot return a newline or backtick. `--` precedes the archive path. The password is
  bounded by Telegram's caption length limit.
- **`subprocess.run` in `telegram_channel.py`.** Return code is not checked, which is a robustness
  issue only; no shell, no injection.
- **Telegram session name / phone handling.** `validate_session_name`
  (`backend/app/services/telegram_sessions.py:59-66`) is a strict `^[a-z0-9][a-z0-9_-]{0,47}$` with
  `auto` reserved, so no path separators reach `self._sessions_dir / f"{name}.session"`; the same
  validator gates `delete_session` (`:366-378`) and `_resolve_session_candidates`
  (`backend/app/collectors/telegram_channel.py:107-145`). `validate_phone` (`:69-74`) is E.164-strict.
  Session files are written `0600` via `os.replace` (`:346-354`). No execution sink.
- **Parallel MTProto downloader.** `backend/app/collectors/telegram_channel.py:555-665` uses
  `os.pwrite` at offsets derived from `range(0, doc_size, chunk_size)` where `doc_size` is bounded by
  the `max_gb` check at `:426`. The short-write guard (`:631-632`) and the post-hoc
  `received < doc_size or actual_size != doc_size` check (`:645-647`) are present, and any exception
  deletes the partial file and falls back to sequential (`:649-665`). The `finally` at `:666-675`
  closes the fd and disconnects every sender. No fd leak, no path control (the destination is built
  from `ch_id`, `msg_id` and a `[A-Za-z0-9._-]`-sanitised filename at `:471-472`).
- **`script_digest` / approval integrity.** `create_draft`
  (`backend/app/api/script_routers.py:81-90`) stores `sha256 = script_digest(body.code)`; `approve`
  re-computes the digest from the stored code and requires it to match the body (`:130`) *and* makes
  the `UPDATE` conditional on `status == "draft" AND sha256 == body.sha256` (`:134-138`), so the
  transition is race-safe and there is no TOCTOU between review and approval. `approved_script`
  re-verifies the digest at run time (`backend/app/services/collector_scripts.py:21`), so a revoked or
  tampered version cannot execute. There is no script-update endpoint, so an approved version's code is
  immutable.
- **API-key vs. browser-session separation.** `get_current_user`
  (`backend/app/api/deps.py:62-92`) sets `request.state.api_key_scopes` on **both** branches (`None`
  for JWT, a set for API keys), so the `getattr(request.state, "api_key_scopes", None) is not None`
  test in `session_admin` (`backend/app/api/script_routers.py:33-36`) and in `approve` (`:127`)
  reliably identifies API-key callers and cannot be bypassed by a path that forgets to set it.
  `request.state` is per-request.
- **Script upload path.** `Draft` (`backend/app/api/script_routers.py:39-49`) caps `code` at
  `SCRIPT_LIMIT` both by character count and by UTF-8 byte length and rejects NUL; `ScriptUploadRoute`
  (`:20-30`) wraps `BoundedUploadRoute` (`backend/app/api/bounded_upload.py:14-47`), which enforces a
  1 MiB request cap on both the declared `Content-Length` and the streamed body. No filesystem write of
  the uploaded code occurs in the API container.
- **Cookie injection into the script environment.** Cookies are never exposed to the script. They live
  in the broker process only, are filtered to `policy.session_hosts` at construction
  (`backend/app/script_runtime/broker.py:68`), are attached only to `page` ops and never to downloads
  (`broker.py:115-116`), and `session_hosts` must be a subset of the approved `pages` hosts
  (`backend/app/script_runtime/protocol.py:81-82`). `load_broker_cookies`
  (`backend/app/script_runtime/runner.py:228-248`) reads only `DWMON_COOKIES_FILE` and
  `CREDENTIALS_DIRECTORY` from its own environment — no attacker-steerable path — validates the
  64 KiB cap and value types, and fails closed with `SystemExit`. Redirects are re-authorised against
  the same route map each hop (`broker.py:97`, `broker.py:119-129`), so a redirect cannot move a cookie
  to an unapproved host. `ScriptCookieStore` (`backend/app/services/script_cookies.py:45-114`) is
  write-only from the API's perspective and writes `0600` atomically.
- **Broker egress / DNS rebinding.** `authorized_url` (`broker.py:13-23`) requires HTTPS, no userinfo,
  no port, no fragment, an exact host key match, and `checked_path(parsed.path) == parsed.path` — which
  means no percent-encoding at all survives in the path. `_public_addresses` (`broker.py:26-36`)
  rejects non-global, multicast, reserved, link-local and IPv4-mapped-private addresses, and
  `_PinnedHTTPS.connect` (`broker.py:44-46`) dials the pinned IP while keeping SNI and `Host` on the
  original hostname. Request/byte/time budgets and the 1 req/s per-host limiter are enforced
  (`broker.py:91-108`).
- **Sandbox argv and environment.** `backend/app/script_runtime/sandbox.py:72-84` uses a fixed argv
  (`sys.executable` + `-I -S -B` + a path under a `TemporaryDirectory`), `env={}`, `cwd=<tmpdir>` and
  `stderr=DEVNULL`; the init frame is validated for type, 512 KiB UTF-8 size, NUL, `seen_ids` length
  and timeout range (`:56-65`). `serve` refuses to run as root (`:123-124`). The script is written
  `0400` (`:71`). `network_mode: "none"`, `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges`, and a `noexec,nosuid` `/tmp` tmpfs are all set (`docker-compose.yml:111-126`).
- **Sandbox → broker protocol.** The sandbox forwards script frames verbatim to the broker, but every
  frame is capped at 6 MiB on both sides (`sandbox.py:20-27`, `runner.py:30-37`), `ITEM_ID` is a strict
  `[A-Za-z0-9_-]{1,128}` regex, `MAX_ITEMS` is enforced, and the message-count cap is
  `max_requests + MAX_ITEMS + 1` (`runner.py:80`, `:92`). The worker re-validates every `file` frame
  (`backend/app/collectors/scripted.py:110-115`). The `script_sandbox_sock` volume is not mounted into
  `api` or `worker`, and `script_runner_sock` is not mounted into `script-sandbox`, so the untrusted
  script cannot reach the runner socket.
- **Source-config allowlists.** `_SOURCE_CONFIG_KEYS`
  (`backend/app/api/pipeline_routers.py:62-82`) plus `_validate_collector_keys` (`:358-372`) reject
  unknown keys per kind, and the `scripted` kind accepts only `version_id`
  (`ScriptBinding`, `extra="forbid"`). `_validate_script_binding` (`:384-400`) and the enable-time
  re-check (`:508-512`) require an approved version. `config_override` is used only by the
  manual-upload route with a `CollectorResult` object (`backend/app/api/pipeline_routers.py:792-795`).
- **Other new collectors.** `rest_api` (`backend/app/collectors/rest_api.py`) and `web_bs4`
  (`backend/app/collectors/web_bs4.py`) execute no subprocesses; both route through
  `validate_outbound_url_syntax` + `make_pinned_async_client`. `manual_upload`
  (`backend/app/collectors/manual_upload.py`) parses with BeautifulSoup + lxml and writes no files
  itself; the upload filename is sanitised to `[A-Za-z0-9._-]` and ≤ 255 chars
  (`backend/app/api/pipeline_routers.py:751-756`).
- **No deserialisation gadgets.** The full delta contains no `pickle`, `marshal`, `shelve`, `yaml.load`,
  `jsonpickle`, `eval`, `exec`, `compile`, `__import__`, `importlib`, or `ctypes`. `redis.eval`
  (`backend/app/services/login_rate_limiter.py`) uses a constant Lua script with integer ARGV and
  SHA-256-derived keys.
- **No new dependency.** `backend/pyproject.toml` gained one line in the delta; no gadget-prone
  deserialiser was added. `megatools` was removed from `backend/Dockerfile:6`.
