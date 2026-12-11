# Delta security assessment — 2026-12-11

**Scope:** `git diff daf1257..HEAD` — 64 commits, 137 files, ~15.4k insertions. Baseline `daf1257` is the commit that recorded the December 4 assessment (`sast/final-report.md`, 35 findings + 10 manual-review items, all fixed or owner-accepted per `sast/TRACKER.md`).

**Method:** architecture delta (`sast/architecture-delta.md`), then 12 parallel detection passes writing `sast/delta/*-results.md`. Static review only, except three read-only runtime checks listed under "Independent verification". No application code was modified.

**Non-duplication rule:** none of the 35 closed findings are restated. Where the delta reopens, weakens or incompletely fixes one, the entry says so (`incomplete fix of #N`, `residual of #N`).

## Summary

| Severity | New | Incomplete fix / residual | Total |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 2 | 0 | 2 |
| Medium | 11 | 5 | 16 |
| Low | 29 | 3 | 32 |
| Informational | 4 | 0 | 4 |
| **Total** | **46** | **8** | **54** |

Closed findings reopened by the delta: **#4** (structural only), **#6/#8/#9** (SSRF guard), **#12** (upload bounds), **#17** (run-log disclosure), **#18** (revocation), **#23** (regex DoS, twice).

No SQL injection, no XSS sink, no XXE/SSTI/GraphQL, no hardcoded secret, no new crypto primitive, and no missing authentication on any delta route. The scripted-collector egress path held under review.

## High

### D-01 Deterministic `sched:` job id freezes a `catch_up` source for up to 24 h when a run does not advance `checkpoint.last_run`
- Source: `sast/delta/businesslogic-results.md` BL-01 · Severity High · Confidence High · new
- Location: scheduler job-id derivation from `checkpoint.last_run`; ARQ job-key TTL
- Path: any run that finishes without advancing `last_run` — one `ingest_errors` row, a Telegram time-budget stop, or a crashed worker — leaves the deterministic `sched:` key present, so the next scheduled enqueue is rejected as a duplicate until ARQ's key TTL expires (up to 24 h). With the default `catch_up=True` the gap is silent: no failure, no notification, no coverage.
- Impact: undetected monitoring outage on credential sources, which is the product's core function.
- Fix: derive the job id from the scheduled fire time rather than the checkpoint, or delete the key when a run completes without advancing `last_run`.

### D-02 Telegram archive handling has no cumulative byte budget, no extracted-size cap, no member cap, and no time budget during extraction
- Sources: `businesslogic-results.md` BL-02 (High), `pathtraversal-results.md` PT-02, `fileupload-results.md` FU-02, `rce-results.md` RCE-D3 · new
- Location: `backend/app/collectors/telegram_channel.py:231-259`, `:471-483`
- Path: `max_gb` bounds a single downloaded file only, and `max_run_minutes` is checked between messages, not inside extraction. An attacker who can post to a monitored channel uploads an archive that expands far beyond its compressed size; `7z x` runs with `timeout=1800`, then the scan loop spawns one `rg` per extracted member.
- Impact: host `./data/scratch` bind mount filled, worker pinned for up to 30 minutes per archive, other sources starved on the unified pool.
- Fix: cap cumulative downloaded bytes per run, cap extracted bytes and member count (measure after extraction, before scanning), check the run deadline inside the extraction/scan loop, and batch the `rg` scan instead of one process per member.

## Medium

### D-03 Sandbox script can hijack the shared sandbox socket and persist across runs — **confirmed exploitable live, 2026-12-11**
- Source: `rce-results.md` RCE-D1 · new · `backend/app/script_runtime/sandbox.py:46-112`, `runner.py:163-225`
- The untrusted script runs as uid 10001, the same uid that owns the shared `script_sandbox_sock` volume, and `process.kill()` reaps only the direct child. A forked grandchild survives, unlinks `sandbox.sock` and rebinds it, so every later scripted run talks to attacker code: it reads future script source and can inject observations into other sources' findings.
- Fix: run the script under a different uid than the socket server, or use an abstract/namespaced socket the script cannot reach, and kill the whole process group.
- Live proof (`sast/delta/rce-results.md`, RCE-D1): on the running pair, a malicious job unlinked and rebound a sibling socket in the same directory; the grandchild survived the teardown, the real `HostRunner` then handed it the next run's script source and accepted an injected `item` (`RUNNER_ITEMS {'hijacked-1': 'https://leak.example.invalid/dump.txt'}`).
- Production-path proof, same day: a draft uploaded through the API and approved by a second administrator without review hijacked the production `sandbox.sock` (inode 2257988 → 2258140, mode 660 → 700); the enabled source `secretline-3` then handed it its full script source (sha256 and 3026 bytes match the database row) and silently returned zero findings. Restored by restarting `script-sandbox`; script revoked, uploader deactivated.

### D-04 Two-administrator script approval is satisfiable by one compromised admin
- Source: `rce-results.md` RCE-D2 · new · `backend/app/api/script_routers.py`, `backend/app/services/collector_scripts.py`
- The gate only checks `uploader_id != caller.id`. An admin who can `POST /api/v1/users` mints a second admin account and self-approves arbitrary Python.
- Fix: require two distinct pre-existing admins with independent sessions (e.g. record approver and uploader both as accounts that existed before the upload), or require a second approver with a separate credential.
- Fixed in `5242393` (CLI-only admin lifecycle) and **retested live 2026-12-11**: from one admin session, `POST /users role=admin` → `403`, analyst-then-promote → `403`, role case variants → `422`, other-admin password reset → `403`, the same through an `admin`-scoped API key → `403`, self-approve → `409`. Residuals: an admin can still deactivate other admins (`200`, last-admin guard only), approve has no password re-authentication, and an `admin`-scoped API key is still mintable.

### D-05 Run cancel is not enforced after the fetch stage, and an API-triggered run overwrites `CANCELLED` with `SUCCEEDED`
- Source: `businesslogic-results.md` BL-04 · new
- Cancel is probed only at fetch boundaries, and API-triggered manual runs register no `dwmon:run:job` key, so `POST /runs/{id}/cancel` is a no-op; the run continues and its final commit replaces the `CANCELLED` status.
- Impact: an operator cannot stop a run that is ingesting or publishing; a cancelled run can still emit findings, alerts and SIEM output.
- Fix: register the job key for manual runs, probe the cancel flag at every stage boundary and before the final commit, and refuse to overwrite a terminal `CANCELLED` row.

### D-06 `web_bs4.skip_if_regex` is an unvalidated, unbounded `re` pattern applied to untrusted scraped text on the worker event loop
- Sources: `parsing-results.md` PARSE-01, `businesslogic-results.md` BL-06 · **incomplete fix of #23** · independently verified
- `skip_if_regex` is an allowed config key (`backend/app/api/pipeline_routers.py:69`) but `_validate_source_config` validates only `rg_pattern` (`:107-108`). `backend/app/collectors/web_bs4.py:54` compiles it with `re.compile(..., re.IGNORECASE)` and matches it against page text inline on the worker loop; `pagination.max_pages` (`:51`) is unbounded.
- Impact: the #23 catastrophic-backtracking control does not cover this second regex input; an admin-supplied pattern can stall a worker.
- Fix: route `skip_if_regex` through the same bounded matcher as `is_excluded_match` (`regex` module with the shared 5 ms budget), validate it at write time, and cap `max_pages`.

### D-07 Bounded exclusion matching fails open
- Sources: `businesslogic-results.md` BL-05, `parsing-results.md` PARSE-07 · **incomplete fix of #23**
- On budget exhaustion or an uncompilable pattern, `is_excluded_match` returns "not excluded" and moves on, so an out-of-scope credential silently passes the filter. The write-time validator compiles with `re` while the match-time engine is `regex`, so a pattern accepted at write time can still fail at match time.
- Impact: scope enforcement (#13) can be bypassed by pattern shape rather than by an attacker; excluded credentials surface as in-scope findings.
- Fix: fail closed on timeout (treat as excluded and log), compile with `regex` in the validator so both sides agree, and surface a warning when the budget is hit.

### D-08 Shared SSRF guard treats CGNAT `100.64.0.0/10` as public, and `rest_api` passes no host allowlist and does not require HTTPS
- Sources: `ssrf-results.md` D1, D2 · **incomplete fix of #6/#8/#9** · independently verified at runtime
- `_is_public_ip` (`backend/app/security/ssrf.py:13-22`) tests `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified` but never `is_global`. Verified in the running API container (Python 3.12.16): `100.100.100.200` reports `is_private=False, is_global=False` and therefore passes the guard. `backend/app/collectors/rest_api.py:71-75` calls `validate_outbound_url_syntax` without `require_https` or `allowed_hosts`, so the Secretline successor accepts plain `http://` to any host.
- Impact: on a cloud whose metadata service sits in CGNAT (Alibaba Cloud `100.100.100.200`), an admin-configured `rest_api` source can read instance metadata; the JSON body is parsed into observations and shown in the UI, so it is a read-back SSRF. AWS metadata (`169.254.169.254`) remains blocked.
- Fix: `return ip.is_global` in `_is_public_ip` (handle IPv4-mapped IPv6), and give `rest_api` `require_https=True` plus a host allowlist as the retired Secretline collector had.

### D-09 Login throttle keying — **withdrawn; verified correct on the dev setup** (now informational)
- Sources: `jwt-results.md` D-JWT-01, `ssrf-results.md` D4 · originally Medium, re-rated after live verification
- Original claim was that uvicorn ignores `FORWARDED_ALLOW_IPS` without `--proxy-headers`, collapsing both buckets into one global limit. Wrong for the deployed image: uvicorn 0.56.0 defaults `proxy_headers=True` and resolves `forwarded_allow_ips` from the environment, which is `172.30.253.2` (nginx). `ProxyHeadersMiddleware` is installed with that single trusted host.
- Live check, three failed sign-ins with synthetic usernames, keys read from Redis: through nginx the ip key is `sha256("172.30.253.1")` (the real client address nginx reports), a spoofed `X-Forwarded-For` is overwritten by nginx, and a direct `:8000` request with a spoofed header keys on `172.19.0.1` because its peer is untrusted.
- Remaining at informational weight: the correct behaviour depends on the `FORWARDED_ALLOW_IPS` compose key; successful logins consume budget; host traffic to `:8000` shares one bucket and bypasses nginx; failed attempts stay unaudited (D-43).

### D-10 SSE run-log stream has no concurrency cap and no lifetime bound
- Sources: `missingauth-results.md` DA-01, `sqli-results.md` SQLI-D05, `businesslogic-results.md` BL-11 · new
- Each stream polls every second and opens two pooled DB sessions per poll; there is no per-user or global stream cap, and streams self-renew on orphaned runs.
- Impact: an Analyst or a `findings:read` API key can exhaust the API connection pool.
- Fix: cap concurrent streams per principal and globally, add a maximum stream lifetime, and reuse one session per poll iteration.

### D-11 SSE run-log stream never revalidates API-key callers mid-stream
- Sources: `jwt-results.md` D-JWT-03, `missingauth-results.md` DA-02, `businesslogic-results.md` BL-11 · **incomplete fix of #18** · independently verified
- `backend/app/api/run_logs.py:51` gates the recheck on `jwt_claims is not None`, and `backend/app/api/pipeline_routers.py:683` passes `None` for API-key callers. A revoked, expired or deactivated key keeps receiving collector logs until the run terminates.
- Fix: pass the API-key identity and scopes into `run_log_events` and re-resolve them on the same cadence as the JWT path.

### D-12 New `run_id` filter on `GET /findings` has no supporting index
- Source: `sqli-results.md` SQLI-D01 · new
- Two sequential scans per request on `findings.first_run_id`, reachable by `read_only`, no rate limit. Severity assumes a large findings table, which could not be sized statically.
- Fix: add an index in a new Alembic revision and keep the existing pagination bounds.

### D-13 `PATCH /notifications/read-all` is an unbounded single-transaction write
- Sources: `sqli-results.md` SQLI-D02, `businesslogic-results.md` BL-10 · new
- Unbounded `INSERT … SELECT … RETURNING` plus one audit row per notification in one transaction; P1 notifications are also created one per finding with no cap.
- Fix: batch the update and write a single audit event with a count, with a per-request row cap.

### D-14 Run-log events are append-only with no retention
- Sources: `sqli-results.md` SQLI-D03, `parsing-results.md` PARSE-03 · new
- No purge, no retention job, no per-run cap below 2000 rows; `CollectorResult.logs` is unbounded and lands in `run_stages.log_excerpt`.
- Fix: extend artifact/run retention to `run_log_events`, cap `CollectorResult.logs`, and truncate `log_excerpt`.

### D-15 Deactivating and reactivating a user resurrects every JWT issued to that account
- Source: `jwt-results.md` D-JWT-02 · **residual of #18** · independently verified
- `backend/app/services/auth_service.py:49-56` rotates `jwt_version` only when a password is set. Deactivation blocks tokens via the `active` check; reactivation restores them unchanged, so a token captured during a compromise regains access.
- Fix: rotate `jwt_version` on any change to `active` or `role`.

### D-16 Revoking an approved collector script does not stop an in-flight run
- Source: `fileupload-results.md` FU-01 · new · `backend/app/collectors/scripted.py:76`
- Approval is checked once at start; execution continues up to 6 h / 100 GiB after revocation.
- Fix: recheck approval between fetch chunks and at each checkpoint write.

### D-17 Telegram seen-id checkpoint truncation causes repeated re-downloads
- Source: `businesslogic-results.md` BL-07 · new
- The checkpoint keeps 5000 ids while `last_run` is deliberately not advanced on a budget-reached run, so older messages are re-downloaded on every run.
- Fix: advance a separate watermark when the id window is truncated, or store the window as a range.

### D-18 Telegram session-pool lock wait has no timeout and is not cancellable
- Source: `businesslogic-results.md` BL-08 · new
- A stuck session pins the source and can hold an HTTP request open indefinitely.
- Fix: bound the wait, propagate request cancellation, and fall back to another pool session.

### D-19 Failed `7z` extraction is treated as "zero hits" and permanently marks the message seen
- Source: `businesslogic-results.md` BL-03 · new
- A failed extraction is indistinguishable from a clean scan, so the message is never retried and its credentials are never ingested.
- Fix: distinguish extraction failure from empty result, leave the message unseen, and emit a notification.

## Low (grouped)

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

## Informational

- **D-52** `rest_api` `config.fields` is written back after `_redact_sensitive_config` (`backend/app/api/pipeline_routers.py:352`), a structural bypass of the #4 redaction. Verified harmless today: config is returned only to admins (`_has_admin_config_access`, `:431`), and `fields` values are constrained to dotted JSON paths by `RestSourceConfig.validate_fields`, so no secret material can occupy them. Re-check if `fields` ever accepts free-form values.
- **D-53** `admin`-scoped API keys are unrestricted full-admin credentials that can create further keys (DA-06).
- **D-54** The API is published directly on host port 8000 in addition to the nginx path (D-SEC-07).
- **D-09** Login throttle keying is correct as deployed (uvicorn 0.56.0 `proxy_headers=True`, trusted host `172.30.253.2`); retained only as a configuration-fragility note. Details and evidence above.

## Phase 4 readiness

Full review in `sast/delta/phase4-readiness.md` (contract, gaps, reuse targets). Blocking items before the BYOK assistant ships:

1. No arbitrary-host outbound call site — DNS-at-write validation would reject the contract's `base_url`; needs syntax-only validation plus connect-time pinning from `security/ssrf.py`.
2. No `assistant_settings` table or migration; the provider key must be encrypted with the existing Fernet helpers.
3. `PipelineRunner.run_source` always persists a `PipelineRun` with a NOT NULL `sources` FK, so it cannot back the dry-run endpoint — SQLite does not enforce FKs, so a test can pass and Postgres fail.
4. No runtime redaction: `source_url` and `legacy_metadata.extra_tokens` are attacker-controlled credential channels, and other free text is a prompt-injection vector. `FindingOut` is the existing redaction boundary.
5. Run-log redaction was removed (D-25), so the assistant must not consume `log_excerpt` or `error_summary` unredacted.
6. No assistant audit actions; no durable rate limit, round cap or message cap; no mid-stream re-check for API-key callers (D-11).
7. `openai` is absent from `pyproject.toml`, and `safe_failure` does not match `openai` exception types.

## Independent verification

| Check | Result |
|---|---|
| 7-Zip symlink and traversal handling in the running worker (`dwmon-worker-1`, synthetic archives in `/tmp`, removed afterwards) | Image resolves `/usr/bin/7z` to **7-Zip 25.01** (`p7zip-full` is transitional). With `-snl-`: symlink members dropped, `../escape.txt` confined to the output directory. Control without `-snl-`: symlink created. `.7z` archive with a symlink member: dropped. Arbitrary root write **not reproducible** — PT-01 downgraded Medium → Low |
| CGNAT classification at runtime (`dwmon-api-1`, Python 3.12.16) | `100.100.100.200` → `is_private=False`, `is_global=False` → passes `_is_public_ip`; `169.254.169.254` and `10.0.0.1` blocked. Confirms D-08 |
| Source-config redaction audience | `GET /sources` passes `include_config` only when `_has_admin_config_access` is true; `fields` values are dotted paths. D-SEC-02 downgraded Low → Informational |

## Unverified

- ARQ job-key TTL behaviour was read from the vendored `arq 0.28` source, not observed at runtime (D-01).
- `FloodWaitError` behaviour depends on the MTProto server (D-33).
- Host-side ownership and mode of `./secrets` and `./sessions` before first write (D-24).
- `.rar` symlink handling (D-35); p7zip path sanitisation under `-y` (D-36).
- Whether pre-`07f1588` rows contain sensitive `error_summary` text (D-25).
- nginx read-timeout behaviour on port 8000, and effective connection ceilings (D-10, D-12).
- `vitest` / `chai` / `lodash` advisory status — no network access during the review.
