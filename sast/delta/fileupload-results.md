# File Upload / Download Analysis — Delta (`daf1257` → `7bef1b7`)

## Scope and method

- Repository: `/home/ubuntu/Downloads/dwmon`, delta `git diff daf1257..HEAD` (64 commits, 137 files, ~15.4k insertions).
- Static, read-only review. No application code was modified; no containers, network, or live testing.
- `.env`, `tg.session`, cookie jars, and runtime artifact contents were **not** read.
- Focus: `backend/app/api/bounded_upload.py`, `backend/app/api/script_routers.py`,
  `backend/app/services/collector_scripts.py`, `backend/app/collectors/scripted.py`,
  `backend/app/collectors/manual_upload.py`, the OathNet HTML upload route,
  `backend/app/collectors/telegram_channel.py`, `backend/app/services/script_cookies.py`,
  plus the download side of `backend/app/script_runtime/{broker,runner,protocol}.py`.
- Baseline note: at `daf1257` the OathNet route had **no** size bound, **no** extension check,
  **no** filename sanitisation, and **no** audit event (`git show daf1257:backend/app/api/pipeline_routers.py`,
  lines 345-380). The tracker records #12 and #32 as fixed in `4c83d6d`, which is not an ancestor
  of `daf1257` in this history — those fixes are therefore **inside this delta** and are reviewed here
  as "incomplete fix" candidates rather than assumed correct.

## Summary

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 8 |

No upload path in the delta permits unauthenticated write, path traversal, or pre-review execution.
The residual issues are budget/bound gaps, revocation semantics, and resource-exhaustion surfaces.
Two findings are labelled as residuals of already-closed/accepted items (`#12` and the accepted
"Telegram archive extraction" manual-review entry); the rest are new.

---

### FU-01 Revoking an approved collector script does not stop an in-flight run

- Severity: **Medium** · Confidence: **High** · Status: **new**
- Location: `backend/app/collectors/scripted.py:76`, `:84-127`; `backend/app/services/collector_scripts.py:19-23`; `backend/app/api/script_routers.py:147-158`
- Evidence:
  ```python
  # scripted.py:75-77 — the only approval check, executed once
  async with self.factory() as session:
      version = await approved_script(session, binding)
      policy = FetchPolicy.model_validate(version.policy)
  ...
  # scripted.py:91 — the transfer loop never re-reads the row
  while True:
      frame = await read_frame(reader)
  ```
  `revoke` (`script_routers.py:150-153`) only flips `status` in PostgreSQL; nothing in the worker
  re-reads it. `policy.timeout_seconds` may be up to `21_600` (6 h) and `max_download_mb` up to
  `102_400` (100 GiB) (`backend/app/script_runtime/protocol.py:41-42`).
- Attack path:
  1. Admin A uploads and Admin B approves a script whose `FetchPolicy` sets `timeout_seconds: 21600`
     and `max_download_mb: 102400`.
  2. A `scripted` source bound to that version is triggered (cron or `POST /runs`).
  3. Admin B notices the script is exfiltrating or looping and clicks **Revoke**.
  4. The running job keeps executing the script and keeps downloading for up to 6 hours / 100 GiB.
  Only an explicit `POST /runs/{id}/cancel` (ARQ `allow_abort_jobs = True`, `backend/app/workers/tasks.py:235`)
  stops it, and that is a separate action the operator must remember.
- Impact: the documented emergency control for a malicious or compromised approved script is
  ineffective against active execution. Revocation is advisory until the next run starts.
- Remediation: re-check approval inside the frame loop, e.g. between items in `scripted.py:91-127`
  call `approved_script` again (or a cheap `SELECT status, sha256`) and raise
  `CollectorRuntimeError("Script version is no longer approved")` on mismatch. One extra query per
  item is negligible against a ≤1000-item run.

---

### FU-02 Telegram download budget is per-file only, and `max_run_minutes` does not bound a single message

- Severity: **Medium** · Confidence: **High** · Status: **residual of the accepted manual-review item "Telegram archive extraction"** (`sast/TRACKER.md`) — see "what is new" below
- Location: `backend/app/collectors/telegram_channel.py:312`, `:426`, `:458-461`, `:474`, `:478-483`; `backend/app/collectors/base.py:131-142`; `backend/app/api/pipeline_routers.py:85-111`
- Evidence:
  ```python
  # telegram_channel.py:312 — per-file, not cumulative
  max_bytes = int(float(config.get("max_gb", 4.0)) * (1024**3))
  # telegram_channel.py:313-314 — opt-in, disabled by default
  raw_budget = config.get("max_run_minutes")
  max_run_minutes = float(raw_budget) if raw_budget is not None else 0.0
  # telegram_channel.py:458 — the ONLY budget check, at the top of the per-message loop
  if max_run_minutes > 0 and (time.monotonic() - scan_started) >= max_run_minutes * 60:
  ```
  Between that check and the next iteration the worker performs an unbounded download
  (`:474`, no timeout), then `extract_and_scan` (`:483` → `:253`, `7z x` with `timeout=1800`), then
  one `rg` subprocess **per extracted file** (`base.py:140`, `timeout=300` each). There is no
  cumulative byte counter anywhere in the run.
- Attack path:
  1. Operator configures a channel source with the defaults (`max_gb: 4`, no `max_run_minutes`).
  2. The threat actor posts many archives, each just under 4 GiB compressed, containing thousands of
     members. `doc.size > max_bytes` never triggers (`:426`).
  3. The worker downloads every archive sequentially into `./data/scratch/tg_dl` and expands each one
     with `7z x`, with no cap on extracted bytes or member count.
- Impact:
  - Scratch-disk exhaustion of the host bind mount `./data/scratch` (`docker-compose.yml:102`).
  - Worker memory growth: `subprocess.run(..., capture_output=True)` at `:253` buffers all `7z`
    stdout in the worker process, and the `worker` service has **no** `mem_limit` or `pids_limit`
    (`docker-compose.yml:82-109`).
  - CPU/PID amplification: N extracted members spawn N `rg` processes.
  - Even with `max_run_minutes` set, a single message can exceed it by download + 1800 s extraction +
    300 s per member.
- What is new (and why this is not a restatement of the accepted item): the accepted item covers
  symlink suppression and the extractor running with the worker's filesystem permissions. The
  **delta** added `max_run_minutes` (`20fa727`) as the run-level control and `download_connections`
  (`:315-316`) as a throughput increase, and neither bounds the operation the accepted risk depends
  on. The `7z x` + `capture_output=True` + per-file `rg` shape itself is **pre-existing** at
  `daf1257` and unchanged.
- Remediation: add a cumulative `downloaded_bytes` counter checked against `max_bytes` (or a new
  total budget) before each download at `:474`; pass `stdout=subprocess.DEVNULL` instead of
  `capture_output=True` at `:253`; and check the time budget inside `extract_and_scan` before the
  `rg` fan-out.

---

### FU-03 Parallel MTProto downloader sleeps on an unbounded, server-supplied `FloodWaitError`

- Severity: **Low** · Confidence: **Medium** · Status: **new** · **unverified**
- Location: `backend/app/collectors/telegram_channel.py:620-625`, `:474`
- Evidence:
  ```python
  except FloodWaitError as exc:
      await asyncio.sleep(int(exc.seconds) + 1)
  ```
  `await self._download(...)` at `:474` has no `asyncio.timeout` wrapper. `WorkerSettings.job_timeout`
  is `86_400 * 30` (`backend/app/workers/tasks.py:231`) and `WORKER_MAX_JOBS` defaults to `1`.
- Attack path: a hostile or compromised Telegram DC (or an attacker who can influence the flood-wait
  value returned for a document) returns a very large `seconds`. The downloader sleeps for that long
  inside `asyncio.gather(*tasks)` with no ceiling, parking a whole worker replica and holding the
  source advisory lock.
- Impact: denial of service on a worker replica and on the source until an operator cancels the run.
  Exploitability depends on MTProto server behaviour, which was not verified — hence `unverified`.
- Remediation: clamp the wait, e.g. `await asyncio.sleep(min(int(exc.seconds) + 1, 300))` and raise
  after N consecutive flood-waits; wrap `self._download(...)` at `:474` in
  `asyncio.timeout(max_run_minutes * 60 or 3600)`.

---

### FU-04 `BoundedUploadRoute` spools the whole body to disk before authentication runs

- Severity: **Low** · Confidence: **High** · Status: **incomplete fix of #12**
- Location: `backend/app/api/bounded_upload.py:29-36`, `:45`; handlers at `backend/app/api/pipeline_routers.py:743` and `backend/app/api/script_routers.py:81`
- Evidence:
  ```python
  with TemporaryFile(dir=scratch) as body:
      remaining = 0
      async for chunk in request.stream():
          remaining += len(chunk)
          if remaining > MAX_UPLOAD_REQUEST_BYTES:
              raise too_large
          if chunk:
              await run_in_threadpool(body.write, chunk)
      await run_in_threadpool(body.seek, 0)
      ...
      return await handler(Request(request.scope, receive=receive))   # auth resolves in here
  ```
  `handler` is FastAPI's route handler, which is where `require_roles` / `session_admin` resolve.
  The spool therefore happens for anonymous callers.
- Attack path: an unauthenticated client sends `POST /api/v1/uploads/oathnet-html` (or
  `POST /api/v1/collector-scripts`) with a 1 MiB chunked body and no `Authorization` header, and
  repeats it over many concurrent connections. Each in-flight request holds a 1 MiB `TemporaryFile`
  in `./data/scratch` and consumes threadpool slots.
- Impact: unauthenticated write amplification into the API's scratch mount and threadpool pressure.
  This is strictly better than the baseline (which did `await file.read()` with **no** bound), so it
  is a residual, not a regression — but the bound is enforced at the wrong point in the request.
- Remediation: reject requests without a bearer credential before spooling, or resolve the auth
  dependency ahead of the spool. Minimal version inside `BoundedUploadRoute.handle`, before
  `TemporaryFile(...)`:
  ```python
  if not request.headers.get("authorization"):
      raise HTTPException(401, "Missing credentials")
  ```
  (cheap, and the real `require_roles` check still runs afterwards).

---

### FU-05 Script upload accepts a 1 MiB body for a 512 KiB script, and can reject a legitimate max-size script

- Severity: **Low** · Confidence: **High** · Status: **new** (not attacker-exploitable)
- Location: `backend/app/api/bounded_upload.py:10`; `backend/app/api/script_routers.py:41`, `:44-49`, `:161-163`
- Evidence: `MAX_UPLOAD_REQUEST_BYTES = 1024 * 1024` is shared by both bounded routes, while
  `SCRIPT_LIMIT = 512 * 1024` (`backend/app/script_runtime/protocol.py:7`). The body is JSON, so a
  512 KiB script containing many `"`, `\`, or control characters expands up to ~2× in the encoded
  body.
- Impact: an admin uploading a legitimate 512 KiB script that is escape-heavy receives `413` instead
  of a draft. Conversely the route tolerates a body twice the intended script limit, which is harmless
  because `Draft.code` is validated separately.
- Remediation: give `ScriptUploadRoute` its own bound (`SCRIPT_LIMIT * 2 + 64 KiB` of headroom) and
  leave the OathNet route at 1 MiB, or leave as-is and document the 413 as expected behaviour.

---

### FU-06 Script cookie store read-modify-write is not serialised

- Severity: **Low** · Confidence: **High** · Status: **new**
- Location: `backend/app/services/script_cookies.py:99-105`, `:107-114`
- Evidence:
  ```python
  def set_cookie(self, host: str, cookie: str) -> CookieSummary:
      norm_host = normalize_cookie_host(host)
      clean_cookie = validate_cookie_value(cookie)
      data, _ = self._read_raw()          # read
      data[norm_host] = clean_cookie
      updated_at = self._write_atomic(data)   # write — last writer wins
  ```
  `os.replace` makes each individual write atomic, but there is no lock around the read+write pair.
- Attack path: two admins (or two browser tabs of one admin) `PUT /script-cookies/{host}` for
  different hosts concurrently. Both read the same base map; the second `os.replace` silently drops
  the first host's cookie. `delete_cookie` can likewise be clobbered.
- Impact: silent loss of a session cookie, which surfaces later as an unexplained
  `session_expired` scripted-collector failure. No disclosure. Admin-only.
- Remediation: take an exclusive `fcntl.flock` on a sibling lock file around `_read_raw()` +
  `_write_atomic()`.

---

### FU-07 Cookie write chmods and chowns the host-mounted `./secrets` directory

- Severity: **Low** · Confidence: **High** · Status: **new**
- Location: `backend/app/services/script_cookies.py:71-75`; `docker-compose.yml:52`; `backend/Dockerfile` (no `USER` directive)
- Evidence:
  ```python
  parent = self._path.parent
  parent.mkdir(parents=True, exist_ok=True)
  os.chmod(parent, 0o700)
  if os.geteuid() == 0:
      os.chown(parent, self._owner_uid, self._owner_gid)
  ```
  `parent` is `/run/dwmon-secrets`, i.e. the host bind mount `./secrets`. `backend/Dockerfile`
  declares no `USER`, so the API runs as root and the `chown` to `10001:10001` always executes.
- Attack path: the first `PUT /api/v1/script-cookies/{host}` after deployment silently changes the
  ownership and mode of the operator's host `./secrets` directory.
- Impact: host-side tooling that relied on the previous owner/mode loses access; uid 10001 (the
  broker's uid) becomes the owner of a host directory. No secret is disclosed by this action itself.
- Remediation: only `chmod`/`chown` the file, not the parent — move the two parent calls behind
  `if not parent.exists():`, or drop them entirely since compose creates the mount.

---

### FU-08 A 1 MiB OathNet upload can derive an unbounded number of findings

- Severity: **Low** · Confidence: **High** · Status: **incomplete fix of #12**
- Location: `backend/app/collectors/manual_upload.py:34-84`, `:87-96`; `backend/app/api/pipeline_routers.py:743-807`; `backend/app/pipeline/runner.py:359-445`
- Evidence:
  ```python
  # manual_upload.py:34 — no cap on the derived record count
  cards = soup.select("[data-stealer-results] [data-log-index]")
  observations: list[RawObservation] = []
  for card in cards:
      ...
  ```
  `prepare_upload` returns every card as a `RawObservation`; `PipelineRunner` has no observation cap
  (the only cap in the delta is `_MAX_FINDINGS = 250_000` in `scripted.py:27`, which does not apply here).
- What #12's fix already covers (present in this delta): 1 MiB request bound
  (`bounded_upload.py:10`), `.html`/`.htm` extension check and filename sanitisation
  (`pipeline_routers.py:752-757`), `oathnet_html.upload` audit event with filename/sha256/size
  (`:800-806`), and alert suppression — `publish_output = not dry_run and source.kind !=
  SourceKind.MANUAL_UPLOAD.value` (`pipeline/runner.py:449`) means no P1 notification, no Redis
  stream entry, and no webhook fires for an upload.
- What is new / still missing: a record-count cap. A ~1 MiB HTML containing ~17 000 minimal
  `[data-log-index]` cards yields ~17 000 `RawObservation`s → ~17 000 `findings` rows and ~17 000
  HIBP k-anonymity lookups (quota-gated) from one Analyst-level request, repeatable at will.
- Impact: findings-table and account-table pollution and HIBP quota burn by any Analyst. Findings are
  `verification_status = unverified` and generate no alerts, so the blast radius is contained, but the
  rows are indistinguishable from real ones in the workbench.
- Remediation: cap `len(observations)` in `ManualUploadCollector.prepare_upload` (e.g. 5 000) and
  return `422` from the route when exceeded.

---

### FU-09 Script download budget allows 100 GiB, written twice to two host bind mounts

- Severity: **Low** · Confidence: **High** · Status: **new**
- Location: `backend/app/script_runtime/protocol.py:41`; `backend/app/script_runtime/runner.py:193`; `backend/app/collectors/scripted.py:117`; `docker-compose.yml:102`, `:146`
- Evidence: `max_download_mb: int = Field(default=2_048, ge=1, le=102_400)`. The broker spools each
  accepted item to `tempfile.TemporaryFile(dir=self.scratch)` (`runner.py:193`,
  `./data/script-broker-scratch`), then streams the bytes to the worker, which spools them again to
  `tempfile.TemporaryFile(dir=Path(self.settings.scratch_dir))` (`scripted.py:117`, `./data/scratch`).
- Attack path: an approved `FetchPolicy` with `max_download_mb: 102400` and a script that emits many
  large `item` ops. One job writes up to ~100 GiB to each of two host bind mounts, with no free-space
  check and no per-run disk quota.
- Impact: host disk exhaustion from a single approved policy. Gated by two-admin approval of both the
  script and its policy, so this is a hardening gap rather than an attacker-reachable path.
- Remediation: lower the `le=` ceiling on `max_download_mb` to a value the deployment can absorb
  (e.g. 20 GiB), or add a `shutil.disk_usage(self.scratch).free` check before each download in
  `FetchBroker.download`.

---

### FU-10 `max_gb` has no upper bound while every sibling Telegram config key does

- Severity: **Low** · Confidence: **High** · Status: **new**
- Location: `backend/app/api/pipeline_routers.py:85-111` (validator), `:62-68` (allowlist), `backend/app/collectors/telegram_channel.py:312`
- Evidence: `_validate_source_config` validates `exclude_filename_keywords`, `max_run_minutes`
  (non-negative number), `download_connections` (int 1-4), `session_name`, `rg_pattern`, and
  `base_url` — but `max_gb`, which is in `_SOURCE_CONFIG_KEYS[TELEGRAM_CHANNEL]`, has no validator.
  The collector does `int(float(config.get("max_gb", 4.0)) * (1024**3))` with no clamp.
- Impact: an admin can set `max_gb` to an arbitrary value, defeating the only per-file download bound;
  a non-numeric value raises `ValueError` at collect time and surfaces as a generic run failure.
  The parallel downloader's `offsets = list(range(0, doc_size, chunk_size))` (`:592`) is sized from
  `doc_size`, so an inflated `max_gb` also inflates the in-memory offset list.
- Remediation: add to `_validate_source_config`:
  ```python
  if "max_gb" in v and v["max_gb"] is not None:
      g = v["max_gb"]
      if isinstance(g, bool) or not isinstance(g, (int, float)) or not 0 < g <= 64:
          raise ValueError("config.max_gb must be a number between 0 and 64")
  ```

---

## Checked and clean

**`backend/app/api/bounded_upload.py` — the size bound itself**
- The bound is enforced **per request** during streaming, before the handler ever sees the body
  (`:31-36`), and it is a module constant shared by both bounded routes — there is no per-route
  override that could be widened by config.
- The check is `remaining += len(chunk)` then `if remaining > MAX: raise`, so at most
  `MAX_UPLOAD_REQUEST_BYTES` plus one chunk is ever written (`:32-36`). It is not a
  post-hoc check on a fully buffered body.
- Chunked / `Content-Length`-less requests are handled identically: `declared_size is None` falls
  through to the streaming counter, which counts the raw bytes (`:20-36`).
- A malformed `Content-Length` is rejected with `400` (`:22-23`); `isascii()` before `isdecimal()`
  correctly excludes Unicode digit forms, and `len > 20` prevents huge-int parsing.
- On oversize the handler raises `413` **before** writing the offending chunk; the `TemporaryFile`
  is closed by the `with` block and the body is never materialised in memory.
- The replayed `receive()` (`:39-43`) decrements the same `remaining` counter, so the handler cannot
  read more than was spooled; `more_body` terminates correctly at zero.
- The spool is `tempfile.TemporaryFile` (O_TMPFILE / mkstemp+unlink), so no predictable name is
  exposed in `settings.scratch_dir`.
- No multipart bypass: Starlette's own `MultiPartParser` caps (1000 files, 1000 fields, 1 MiB per
  non-file part) apply on top of the 1 MiB request bound, and the OathNet route reads
  `await file.read(MAX_UPLOAD_REQUEST_BYTES)` (`:759`).

**Collector-script upload — `script_routers.py`, `collector_scripts.py`, `scripted.py`**
- `Draft.code` is validated to ≤512 KiB **UTF-8 bytes** and no NUL (`:41`, `:44-49`).
- The digest is `sha256(code.encode("utf-8"))` computed at creation (`:83`), re-derived and compared
  against the reviewer's submitted digest at approve (`:130`), re-verified at run time
  (`collector_scripts.py:21`, with `populate_existing=True` so a stale identity-map row cannot be
  used), and re-verified a fourth time at the broker (`runner.py:171`).
- The approve UPDATE is conditional on `id AND status='draft' AND sha256=<reviewed>` and uses
  `RETURNING` (`:134-140`), so concurrent approvals are atomic — a second approver gets `409`.
- `uploader_id == caller` is rejected (`:130`); API-key callers are rejected both by `session_admin`
  (`:33-36`) and inline (`:127`); anonymous callers are rejected and audited (`:125-126`).
- **No review/run TOCTOU**: `CollectorScript` has exactly one writer in the tree
  (`script_routers.py:82`; verified by grep over `backend/app` and `backend/alembic`). No route
  mutates `code`, `sha256`, or `policy` after creation, so the bytes a reviewer reads via
  `GET /{version_id}` are the bytes that will run.
- **No pre-review execution**: `approved_script` requires `status == "approved"`, and every execution
  path (`scripted.py:76`, `pipeline_routers.py:394`, `:510`) goes through it. Drafts and revoked
  versions cannot run, including in dry-run.
- The execution sink is `sys.executable` + fixed flags + a path inside a `TemporaryDirectory`, with
  `env={}` and `stderr=DEVNULL` — no `shell=True`, no `eval`/`exec`/`os.system`, no `pickle` anywhere
  in the delta.
- There is no server-side `.py` extension or content-type check on the script upload. This is not a
  gap: the body is a JSON string, the bytes are only ever written as `collector.py` and interpreted
  by Python after two-admin approval, so an extension check would add nothing. The UI's
  `accept=".py,text/x-python"` (`frontend/src/components/CollectorScriptsModal.tsx:88`) is cosmetic.
- `RequestValidationError` is converted to a fixed `422` string (`script_routers.py:25-30`), and the
  global 422 handler strips `input` (`backend/app/main.py:56-64`), so uploaded script text is never
  echoed back.

**OathNet HTML upload — `pipeline_routers.py:743-807`, `manual_upload.py`**
- Extension check runs on the basename after `\\` → `/` normalisation (`:752-754`); the sanitiser
  restricts the name to `[A-Za-z0-9._-]` and rejects >255 chars (`:755-757`). NUL bytes cannot
  survive the suffix check.
- The filename is re-sanitised at the storage sink (`retention_service.py:43-44`) and the artifact
  name is prefixed with `<uuid12>_<sha16>_` and suffixed `.enc`, so no traversal is possible even if
  the route's sanitiser were bypassed.
- `BeautifulSoup(html, "lxml")` — lxml's HTML parser does not resolve external entities, so no XXE.
  Input is bounded to 1 MiB, so the DOM is bounded.
- `[data-stealer-results]` is required (`manual_upload.py:32-33`), so arbitrary HTML is rejected.
- Uploads never publish: `publish_output` is false for `manual_upload` (`pipeline/runner.py:449`).
- The reserved source is created under an advisory lock and requires Admin for first-time creation
  (`:768-771`), preserving the #33 fix.

**Telegram download and extraction — `telegram_channel.py`**
- Destination name is `f"{ch_id}_{item.msg_id}_{safe}"` with integer `ch_id`/`msg_id` and
  `safe = re.sub(r"[^A-Za-z0-9._-]+", "_", fname)` (`:471-472`), inside a `0700` directory (`:454-455`),
  opened `0600` (`:606`). No traversal.
- `-snl-` disables symlink creation, symlinked entries are skipped, and every scanned path is
  `resolve()`d and checked with `is_relative_to(ext_dir)` before `rg` (`:254-259`) — the zip-slip
  guard is applied to the resolved path.
- `--` precedes the archive path (`:252`); the caption password is a single `-p`-prefixed argv element
  and cannot become a separate flag; no shell is used.
- The parallel downloader has a short-write guard (`:645-647`), an `fstat`-vs-`doc_size` check
  (`:646-647`), unlinks the partial file before the sequential fallback (`:663`), and closes the fd
  and all senders in `finally` (`:666-675`).
- `max_gb`, `max_run_minutes`, and `download_connections` are all in the per-kind config allowlist
  (`pipeline_routers.py:62-68`), so no other key can reach the collector.

**Scripted-collector downloads — `broker.py`, `runner.py`**
- `authorized_url` requires HTTPS, no userinfo, no port, no fragment, an exact host key, and a
  decoded path equal to the raw path within an approved prefix (`broker.py:13-23`).
- Downloads are bounded by a `Content-Length` pre-check **and** a hard streaming cap
  `read1(min(CHUNK_SIZE, limit - size + 1))` followed by `size > limit` (`broker.py:139-152`), so a
  lying or absent `Content-Length` cannot exceed `remaining_bytes`.
- `remaining_bytes` decrements after each download (`broker.py:83`), so the run total is bounded by
  `max_download_mb` and not merely per-file.
- Cookies are attached only to `page` ops and only for `policy.session_hosts`, never to downloads
  (`broker.py:68`, `:115-116`); redirects are re-authorised each hop (`:119-129`).
- The worker cross-checks the broker's declared `size` against `policy.max_download_bytes - received`
  and reads exactly that many bytes (`scripted.py:110-122`).

**Script cookie import — `script_cookies.py`, `pipeline_routers.py:830-889`**
- No file upload; the cookie is a JSON string. Host is regex-validated to a public domain
  (`:16-20`); the value must be printable ASCII with no CR/LF and ≤16 KiB (`:23-35`); the whole file
  is capped at 64 KiB (`:13`, `:59-61`, `:69-70`).
- The write is `mkstemp` + `fsync` + `chmod 0600` + `os.replace` (`:76-86`).
- Only `host`, `cookie_length`, and `updated_at` are ever returned; there is no read-back path. The
  audit diff records host and length only (`pipeline_routers.py:858-865`).
- No header injection: CR/LF and non-printable characters are rejected before the value can reach
  `headers["Cookie"]` in `broker.py:116`.
