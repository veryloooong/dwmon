# Delta SAST — Path Traversal / Arbitrary File Write-Read-Delete / Archive Extraction

- Scope: `git diff daf1257..HEAD` (64 commits, 137 files, ~15.4k insertions)
- Focus: path traversal, arbitrary file write/read/delete, archive-extraction safety
- Method: static review only. No application was run, no containers started, no network calls.
- Two third-party behaviour probes were run **outside the repository** in a scratch `/tmp` directory to establish
  `7z` switch semantics (7-Zip 26.00, the version present on the review host). They are labelled as such below.
  The review host's `7z` is **not** the binary the worker image ships — see PT-01.
- `.env`, `tg.session`, cookie jars, and runtime data directories were not read.

Baseline context: the December 4 audit recorded 35 findings plus 10 manual-review items, all fixed or owner-accepted.
Two of those manual-review items are directly relevant here and are **not** re-reported as new findings; where the
delta changed their blast radius, that is stated explicitly.

| ID | Title | Severity | Confidence | Status |
|---|---|---|---|---|
| PT-01 | Zip-slip defence rests solely on `-snl-`; container formats and version drift are untested | Low | High (verified on the deployed 7-Zip 25.01) | new |
| PT-02 | Archive extraction is unbounded in bytes and member count; the new `max_gb` / `max_run_minutes` budgets are not enforced during extraction | Medium | High | new |
| PT-03 | `Artifact.storage_path` is unlinked with no containment check, and the delta added a new admin trigger that makes any row immediately due | Low | High | new |
| PT-04 | `_download_parallel` opens the destination with no `O_NOFOLLOW` / `O_EXCL` | Low | High | new |
| PT-05 | `_download_parallel` FloodWait retry loop has no timeout and no cancellation | Low | High | new |

Counts: 0 Critical, 0 High, 1 Medium, 4 Low. (PT-01 was Medium until the deployed extractor was verified live on 2026-12-11.)

---

### PT-01 Zip-slip defence rests solely on `-snl-`; the worker image ships a different `7z` than the one the regression test validates

- **Severity** Low (was Medium before live verification) · **Confidence** High · **Status** new
- **Location** `backend/app/collectors/telegram_channel.py:250`, `backend/Dockerfile:6`, `backend/tests/unit/test_collectors.py:186-207`
- **Evidence**

```python
# backend/app/collectors/telegram_channel.py:249-259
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

```dockerfile
# backend/Dockerfile:6
&& apt-get install -y --no-install-recommends ripgrep p7zip-full curl \
```

- **Analysis**

  The delta *improved* this code relative to the baseline. At `daf1257` the extraction target was
  `archive.parent / f"ext_{channel_label}_{msg_id}"` with an unsanitised `channel_label`, there was no `--`, no
  `-snl-`, no symlink skip and no `is_relative_to` check. The delta replaced that with a `TemporaryDirectory`, added
  `--`, added `-snl-`, and added the symlink + `is_relative_to` guards. That is a fix, not a regression.

  The residual problem is that **the post-extraction guard cannot prevent the write it is checking for.**
  `Path.rglob` does not descend into symlinked directories (CPython's `_RecursiveWildcardSelector` yields a child
  only when `entry.is_dir() and not entry.is_symlink()`), and a symlink entry is skipped by `path.is_symlink()`.
  So an archive containing `evil -> /etc` plus a member `evil/pwned.txt` would write to `/etc/pwned.txt` during
  `7z x` and the loop would never see it. `-snl-` is therefore the *only* control that prevents the write, and it is
  a third-party switch whose behaviour is version-dependent.

  Verified on the review host (7-Zip 26.00, isolated `/tmp` scratch, no repository files touched):

  | Probe | Result |
  |---|---|
  | zip with `alias.txt -> nested/drop.txt` and `evil -> /etc` + `evil/pwned.txt`, extracted **without** `-snl-` | symlinks created; `evil` re-rooted to `<outdir>/etc`; exit 2 |
  | same archive extracted **with** `-snl-` | no symlinks; `evil` became a real directory; `/etc/pwned.txt` not created |
  | zip with `../../../../tmp/x` and `/tmp/y` members, **with** `-snl-` | both confined under `<outdir>/tmp/`; nothing written to `/tmp` |

  So `-snl-` and 7-Zip's own member-path sanitisation both work on 7-Zip 26.00 for **zip**.

  What is **unverified**: whether the same holds for the `.rar` container that `:245` also extracts, and
  whether a future base-image bump changes the behaviour.

- **Live verification, 2026-12-11 (supersedes the assumption above)**

  The premise that the image ships p7zip 16.02 was wrong. `p7zip-full` is a transitional package; the running
  `dwmon-worker-1` image resolves `/usr/bin/7z` to **7-Zip 25.01 (x64)**, which does accept `-snl`. Probes run
  read-only inside the worker container against a synthetic zip in `/tmp` (removed afterwards, no repository or
  runtime data touched):

  | Probe | Result |
  |---|---|
  | zip with a symlink member `link -> /etc/passwd` and a `../escape.txt` member, extracted **with** `-snl-` | symlink entry dropped entirely; `../escape.txt` confined to `<outdir>/escape.txt`; nothing written outside |
  | same archive extracted **without** `-snl-` (control) | symlink created inside `<outdir>` (target re-rooted under the output directory) |
  | `.7z` archive authored with `7z a -snl` containing a symlink member, extracted **with** `-snl-` | symlink entry dropped; only the real directory and file remained |

  So on the deployed binary the flag is load-bearing and effective for both zip and 7z containers, and 7-Zip's own
  member-path sanitisation confines `..` members. The arbitrary-root-write impact described below was **not
  reproducible** on the shipped image. `.rar` could not be authored in the container, so that container format
  remains untested. Severity is reduced accordingly; what remains is the version-drift and `.rar` gap.

  The regression test at `backend/tests/unit/test_collectors.py:186-207` does exercise the real binary (it wraps
  `subprocess.run` and re-runs it), but it is `skipif(shutil.which("7z") is None)` and therefore validates whatever
  `7z` is on the CI/developer host — not the one inside the image. It also covers only zip, and only a **relative**
  in-archive symlink target.

- **Attack path**
  1. Prerequisite: an attacker can post to a Telegram channel that an operator monitors with a
     `telegram_channel` source (or can get the operator to add such a channel).
  2. Post a `.zip`, `.rar`, or `.7z` whose members include a directory symlink to an absolute path plus a member
     written through it.
  3. The worker downloads it to `<scratch>/tg_dl/<ch_id>_<msg_id>_<sanitised name>` (`:471-472`) and calls
     `7z x -y -snl- -o<tmpdir> -- <archive>` (`:250-253`).
  4. If the shipped `7z` does not honour `-snl-`, the file is written outside `<tmpdir>`. The scan loop never
     observes it.
- **Impact** Arbitrary file write as **root** inside the `worker` container, which bind-mounts host `./sessions`
  (plaintext MTProto auth keys), `./data/artifacts`, and `./data/scratch` (`docker-compose.yml:99-103`). Overwriting a
  `.session` file, an encrypted artifact, or a path the container later executes (`/etc/cron.d`, a Python module on
  `sys.path`) escalates to session theft or container code execution. The `api` container shares `./sessions`, so a
  poisoned session file is read by the API too.
- **Remediation** Smallest change that removes the dependence on a third-party switch:

  Pre-screen the archive before extracting — `7z l -slt -- <archive>` and refuse if any member's `Attributes` line
  contains `l` (symlink) or `h` (hardlink), or if `Path` is absolute or contains a `..` segment. One extra
  `subprocess.run` on an already-untrusted file, no new dependency.

  Alternatively, pin the extractor: replace `p7zip-full` with the `7zip` package in `backend/Dockerfile:6` so the
  image ships the implementation the behaviour was verified against, and extend
  `test_telegram_extraction_disables_symbolic_links` to cover `.rar`/`.7z` and an absolute symlink target.

  Neither option removes the post-hoc `is_relative_to` check — keep it as defence in depth.

---

### PT-02 Archive extraction is unbounded in bytes and member count; the new `max_gb` / `max_run_minutes` budgets are not enforced during extraction

- **Severity** Medium · **Confidence** High · **Status** new
- **Location** `backend/app/collectors/telegram_channel.py:246-259`, `:312`, `:458-461`, `:635-639`
- **Evidence**

```python
# backend/app/collectors/telegram_channel.py:246-259
with TemporaryDirectory(
    prefix="tg-extract-", dir=archive.parent, ignore_cleanup_errors=True,
) as directory:
    ext_dir = Path(directory).resolve()
    cmd = ["7z", "x", "-y", "-snl-", f"-o{ext_dir}", "--", str(archive)]
    ...
    subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    for path in ext_dir.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        resolved = path.resolve()
        if resolved.is_relative_to(ext_dir):
            hit_lines.extend(scan_scope_lines(resolved, scope, rg_pattern))
```

- **Analysis**

  `max_gb` (default `4.0`, `:312`) caps the **download** size only. Nothing caps what `7z x` writes, and nothing
  caps the number of members. `extract_and_scan` then spawns one `rg` subprocess **per extracted file**
  (`:254-259` → `backend/app/collectors/base.py:137-140`), with a 300 s timeout per invocation and no aggregate cap.

  The delta introduced `max_run_minutes` (`:313-314`) and checks it **only at the top of the download loop**
  (`:458-461`). `extract_and_scan` runs to completion regardless, and it is the dominant cost for archive messages.

  `ignore_cleanup_errors=True` on the `TemporaryDirectory` is new in the delta (the baseline used an explicit
  `shutil.rmtree(ext_dir, ignore_errors=True)` in a `finally`). Both swallow failures, but the new form also means a
  partially extracted multi-hundred-gigabyte tree can be left behind in `<scratch>/tg_dl` with no signal.

  Note: the underlying unbounded `7z x` predates the delta. What is new is the pair of budget knobs that make the
  pipeline *look* bounded, plus the 4-connection downloader (`:555-665`) that makes reaching the 4 GB cap faster.

- **Attack path**
  1. Post a compression bomb (or a zip with hundreds of thousands of tiny members) to a monitored channel, under the
     `max_gb` cap so it is downloaded.
  2. `7z x` expands it. A 4 GB zip of zeros expands ~1000×; a 4 GB zip can hold tens of millions of ~76-byte
     members.
  3. The `rglob` loop then spawns one `rg` per member. At ~5 ms of `fork`/`exec` overhead per spawn, 100 k members
     is ~8 minutes of pure spawn cost; millions of members is hours.
- **Impact** Denial of service. `<scratch>` is the host bind `./data/scratch`, shared by every worker replica and
  every source (`docker-compose.yml:101`), so exhausting it degrades all collection. `WORKER_MAX_JOBS=1` and
  `job_timeout = 86_400 * 30` (`backend/app/workers/tasks.py:228-229`) mean one crafted archive can hold a worker
  slot for hours, and a poisoned tree can survive the run.
- **Remediation** Two lines in the existing loop:

  ```python
  budget = max_bytes * 4          # or a dedicated extraction_max_gb setting
  seen_bytes = seen_files = 0
  for path in ext_dir.rglob("*"):
      ...
      seen_bytes += path.stat().st_size
      seen_files += 1
      if seen_bytes > budget or seen_files > 100_000:
          break                    # TemporaryDirectory still cleans up
  ```

  and drop `ignore_cleanup_errors=True` so a failed cleanup surfaces in the run log instead of leaking silently.

---

### PT-03 `Artifact.storage_path` is unlinked with no containment check, and the delta added a new admin trigger that makes any row immediately due

- **Severity** Low · **Confidence** High · **Status** new
- **Location** `backend/app/services/retention_service.py:99`, `backend/app/repositories/sqlalchemy.py:353-388`, `backend/app/services/reclassify_service.py:99-104`
- **Evidence**

```python
# backend/app/services/retention_service.py:92-99
remaining_refs = await self._session.scalar(
    select(func.count(Artifact.id)).where(
        Artifact.storage_path == art.storage_path,
        Artifact.purged_at.is_(None),
    )
)
if not remaining_refs:
    Path(art.storage_path).unlink(missing_ok=True)
```

```python
# backend/app/repositories/sqlalchemy.py:384-387  (new in the delta)
due |= Artifact.storage_path.is_not(None) & (
    (Artifact.created_at <= now - timedelta(days=rule.artifact_retention_ttl_days))
    | (Artifact.size_bytes > rule.artifact_retention_max_mb * 1024 * 1024)
)
```

- **Analysis**

  `storage_path` is only ever written by `retain_if_small` (`retention_service.py:43-57`), where the name is
  `f"{artifact_id.hex[:12]}_{digest[:16]}_{safe_name}.enc"` with `safe_name` reduced to `[A-Za-z0-9._-]` and
  truncated to 200 bytes. There is no path separator in the generated name and no API writes the column, so no
  attacker-reachable escape exists today. The owner already accepted the residual "incorrect database paths" risk
  (`sast/TRACKER.md`, manual review, "Retained artifact path containment — Accepted").

  What the delta added is a **second, admin-reachable trigger**. Before, a row was only due when its own
  `expires_at` passed. Now `shorten_retention` (`sqlalchemy.py:353-378`, called from
  `reclassify_service.py:99-104` on any lowering of `artifact_retention_max_mb` or `artifact_retention_ttl_days`)
  plus `_expired_artifacts`' current-limits clause (`:379-388`) make **every** un-purged row with a non-null
  `storage_path` immediately due the moment the limits drop. The purge then runs `Path(storage_path).unlink()` in a
  container running as **root**, with no `is_relative_to(self._dir)` check.

  The delta's own changes to this function (the uuid prefix in the filename and the `remaining_refs` guard) fixed
  the collision half of #35. Containment was not addressed.

- **Attack path**
  1. Prerequisite: an actor who can write a row to `artifacts.storage_path` — i.e. direct database write, a future
     importer, or a bug in a collector that constructs an `Artifact` itself. No such path exists in the delta.
  2. Admin lowers `artifact_retention_max_mb` or `artifact_retention_ttl_days` in Settings (a normal operation).
  3. `shorten_retention` marks the row due; the daily `04:00 UTC` purge job unlinks the path as root.
- **Impact** Arbitrary file **delete** as root in the `worker` container (`purge_expired_artifacts_job`,
  `backend/app/workers/tasks.py:197-215`). The worker mounts `./sessions`, `./data/artifacts`, `./data/scratch`;
  the path is not confined to `settings.artifact_dir`.
- **Remediation** One line before the unlink, which also gives the owner-accepted residual risk a real bound:

  ```python
  target = Path(art.storage_path)
  if not target.resolve().is_relative_to(self._dir.resolve()):
      continue          # or raise; do not unlink
  target.unlink(missing_ok=True)
  ```

---

### PT-04 `_download_parallel` opens the destination with no `O_NOFOLLOW` / `O_EXCL`

- **Severity** Low · **Confidence** High · **Status** new
- **Location** `backend/app/collectors/telegram_channel.py:606`
- **Evidence**

```python
fd = os.open(str(dest), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
...
written = os.pwrite(fd, view[pos:], offset + pos)
```

- **Analysis**

  `dest` is `dl_dir / f"{ch_id}_{item.msg_id}_{safe}"` (`:471-472`) where `safe = re.sub(r"[^A-Za-z0-9._-]+", "_", item.fname)`.
  `/` and `\` are both collapsed to `_`, `ch_id` and `msg_id` are integers, so the name cannot escape `dl_dir`.
  `dl_dir` is created `0700` (`:453-455`) and owned by root, and the only writer is the worker itself. The path
  component handling is correct — this is a defence-in-depth gap, not an exploitable traversal.

  It is worth noting anyway because the new sink writes up to `max_gb` bytes at attacker-influenced offsets with a
  plain `O_TRUNC` open. If PT-01 ever yields a write outside `ext_dir`, `dl_dir` is the natural landing zone (the
  extraction `TemporaryDirectory` is a sibling of `dest`), and a planted symlink at a future `dest` name would then
  be followed. The two findings chain; neither is independently exploitable today.
- **Attack path** Requires a prior arbitrary write into `<scratch>/tg_dl` (see PT-01). Then a subsequent message whose
  `<ch_id>_<msg_id>_<safe>` name matches the planted symlink causes `os.open` to follow it and `os.pwrite` to write
  up to `max_gb` through it.
- **Impact** Arbitrary file overwrite as root in the `worker` container, amplified from PT-01.
- **Remediation** `os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW` (and `| os.O_EXCL` if a pre-existing
  stale file should be an error rather than a truncate).

---

### PT-05 `_download_parallel` FloodWait retry loop has no timeout and no cancellation

- **Severity** Low · **Confidence** High · **Status** new
- **Location** `backend/app/collectors/telegram_channel.py:616-623`
- **Evidence**

```python
while True:
    try:
        result = await sender.send(
            GetFileRequest(location=location, offset=offset, limit=chunk_size)
        )
        break
    except FloodWaitError as exc:
        await asyncio.sleep(int(exc.seconds) + 1)
```

- **Analysis**

  The `while True` has no iteration cap and the enclosing `await asyncio.gather(*tasks)` (`:644`) has no
  `asyncio.timeout`. `exc.seconds` comes from Telegram and can be hours. The sequential fallback path
  (`:677-696`) has no equivalent loop, so this is specific to the new parallel downloader.

  The `finally` block (`:666-675`) cancels tasks and closes the fd correctly, so there is no fd leak — but
  cancellation only happens when something else raises. Nothing raises while the loop sleeps.
- **Attack path** An attacker who can induce Telegram flood-wait responses on the account (e.g. by triggering
  rate limits from other clients, or simply by posting enough large files) makes the worker's download task sleep
  for the reported duration. Repeatable per message.
- **Impact** Worker slot denial. `WORKER_MAX_JOBS=1` (`backend/app/workers/tasks.py:228`) means one stuck download
  blocks that replica's queue; `job_timeout` is 30 days.
- **Remediation** Bound the wait and the retries:

  ```python
  for _ in range(5):
      try:
          result = await sender.send(...)
          break
      except FloodWaitError as exc:
          if exc.seconds > 60:
              raise                       # fall back to the sequential path
          await asyncio.sleep(int(exc.seconds) + 1)
  else:
      raise RuntimeError("Flood wait persisted")
  ```

  The existing `except Exception` at `:649` already deletes the partial file and falls back to sequential.

---

## Checked and clean

Items reviewed against `git diff daf1257..HEAD` with no finding.

**Telegram archive extraction (`backend/app/collectors/telegram_channel.py`)**
- Extraction target: the delta replaced `archive.parent / f"ext_{channel_label}_{msg_id}"` (unsanitised
  `channel_label`) with `TemporaryDirectory(prefix="tg-extract-", dir=archive.parent)` (`:246-249`). Fix, not a
  regression.
- `--` before `str(archive)` (`:250`) prevents a leading-`-` archive name from becoming a flag. Matches the #2 fix.
- Caption-derived password is a single `-p`-prefixed argv element (`:251-252`); it cannot become a separate flag.
  Unbounded in length, but argv is not a shell and there is no `shell=True` anywhere in the delta.
- Zip-slip / symlink / absolute-path / `..` handling: see PT-01. With 7-Zip 26.00, `-snl-` plus 7-Zip's own member
  sanitisation confines all four cases; verified in an isolated `/tmp` probe.
- Download destination (`:453-455`, `:471-472`): `dl_dir` is `0700`, `ch_id`/`msg_id` are integers, and
  `re.sub(r"[^A-Za-z0-9._-]+", "_", fname)` removes every separator. A `fname` of `..` yields
  `<ch_id>_<msg_id>_..`, a normal filename. No traversal.
- Per-source path overrides: the delta **removed** `config.get("session_path")` and `config.get("scratch_dir")`
  from the collector, and `_SOURCE_CONFIG_KEYS[TELEGRAM_CHANNEL]` (`backend/app/api/pipeline_routers.py:62-72`)
  contains neither. Legacy values already in the database are ignored. This matches the "Collector scratch and
  session paths — Fixed" tracker entry; no regression.
- `max_gb` (`:312`) has no validator in `_validate_source_config` (`:85-111`), but it only gates
  `doc_size > max_bytes`; the `offsets` list in `_download_parallel` (`:592`) is derived from Telegram's reported
  document size (≤ 4 GB → ≤ 8192 offsets), so a large `max_gb` cannot cause a memory blow-up.

**Retention (`backend/app/services/retention_service.py`)**
- `retain_if_small` (`:43-57`): `Path(filename).name` then `[A-Za-z0-9._-]` reduction then a 200-byte truncation
  with `errors="ignore"`. The `uuid12_sha16_` prefix guarantees a non-empty, separator-free leading component, so
  `safe_name` of `.`, `..`, or an empty string cannot escape `self._dir`.
- The delta's uuid prefix (`:46`, `:54`) removes the content-hash collision from #35, and the `remaining_refs`
  guard (`:92-99`) prevents deleting a file another un-purged row still references. Both correct.
- `read_retained` (`:75-78`) is dead code — no route calls it, so there is no artifact-download read path.
- Alembic `0002`–`0007` create/drop tables, columns and indexes only. **No migration reads, moves, or rewrites a
  stored path.** `artifacts.storage_path` is untouched by the delta's migrations.

**Scripted collector runtime (`backend/app/script_runtime/`, `backend/app/collectors/scripted.py`, `backend/app/services/collector_scripts.py`, `backend/app/api/script_routers.py`)**
- Uploaded scripts are stored in `collector_scripts.code` (PostgreSQL `Text`, migration `0002`), **not on the
  filesystem**. There is no upload directory, no hot-reload path, and no script name that becomes a filename.
- The only filesystem writes are `Path(directory) / "collector.py"` inside a `tempfile.TemporaryDirectory`
  (`sandbox.py:68-71`, `runner.py:134-136`) and `tempfile.TemporaryFile(dir=self.scratch)` (`runner.py:193`,
  `scripted.py:117`). All names are constants; no attacker-influenced component reaches a path.
- Digest gate: `script_digest(code) == request["sha256"]` in `runner.py:171`, `script_digest(version.code) != version.sha256`
  in `collector_scripts.py:21`, and a conditional `UPDATE ... WHERE sha256 = :body.sha256 AND status = 'draft'` in
  `script_routers.py:134-138`. Three independent checks, all correct for path-integrity purposes.
- `load_broker_cookies` (`runner.py:228-248`) reads only `DWMON_COOKIES_FILE` and `CREDENTIALS_DIRECTORY` from the
  environment. No request-derived value influences the path.
- `checked_path` (`protocol.py:19-27`) rejects `//`, `\`, residual `%`, whitespace/control characters, and any
  `.`/`..` segment after a single `unquote` — a URL-path traversal guard, not a filesystem one, and it is complete
  for its purpose.
- The legacy `bwrap` path (`runner.py:130-161`) is not wired in compose, and `serve` (`:264-268`) refuses a
  writable or `/` root. Not reachable in the deployed configuration.

**Cookie jars and Telegram sessions**
- `backend/app/services/script_cookies.py`: `normalize_cookie_host` (`:11`, `:16-20`) requires a
  `[a-z0-9](…)+(\.[a-z0-9]…)+` full match, so `host` (a path parameter on
  `PUT`/`DELETE /api/v1/script-cookies/{host}`) can never contain `/`, `..`, or a leading dot. The file path comes
  from `settings.dwmon_cookies_file` (`:48`), not from `host`. `_write_atomic` (`:67-90`) uses `mkstemp` in the
  fixed parent + `fsync` + `os.replace`. Clean.
  - Out of scope for this report but noted: `_write_atomic` `chmod 0700` + `chown 10001:10001` the **parent
    directory** (`:72-75`) when the API runs as root, mutating the host `./secrets` directory's mode and owner.
    Already flagged in `sast/architecture-delta.md` §4.
- `backend/app/services/telegram_sessions.py`: `validate_session_name` (`:29`, `:59-66`) is
  `^[a-z0-9][a-z0-9_-]{0,47}$` — no dots, no separators, `auto` reserved. It is applied on
  `start_login` (`:213`), `delete_session` (`:367`), the route (`pipeline_routers.py:1024`), the source-config
  validator (`pipeline_routers.py:103-107`), **and** again inside the collector
  (`telegram_channel.py:117`). Regression tests exist at `backend/tests/unit/test_collectors.py:864-871` and
  `backend/tests/integration/test_phase3_extras.py:654-674` (`session_name: "../evil"` → `ValueError`; `"../etc"`
  → HTTP 422).
- `temp_stem = self._sessions_dir / f".pending-{login_id}"` (`:228`) uses `secrets.token_urlsafe(18)`, not the
  admin-supplied name. `_finalize_pending` (`:330-357`) `os.replace`s into `self._sessions_dir / f"{pending.name}.session"`
  with the validated name, `0600`, after unlinking the SQLite sidecars.
- `delete_session` (`:366-378`) refuses while the flock is held and only unlinks `<name>.session`, the three
  sidecars, and `<name>.lock` — all built from the validated name.
- `_resolve_session_candidates` (`telegram_channel.py:107-145`): the "auto" pool branch skips dotfiles, non-`.session`
  suffixes, symlinks and non-regular files, and re-validates every stem. The `session_name` branch re-validates too.

**Uploads and other collectors**
- `backend/app/api/bounded_upload.py:27-45`: spools the body to `TemporaryFile(dir=settings.scratch_dir)` with a
  1 MiB cap enforced both on `Content-Length` and on the streamed byte count. No attacker-named file.
- `POST /api/v1/uploads/oathnet-html` (`backend/app/api/pipeline_routers.py:752-756`): `file.filename` is
  backslash-normalised, reduced to `Path(...).name`, extension-checked against `{.html, .htm}`, reduced to
  `[A-Za-z0-9._-]`, and length-capped at 255. Correct.
- `backend/app/collectors/manual_upload.py`: parses HTML in memory, emits `FetchArtifact(filename=<already
  sanitised>)`. No filesystem write.
- `backend/app/collectors/rest_api.py` and `backend/app/collectors/web_bs4.py`: no filesystem writes at all in the
  delta. Both gained the SSRF guard (`backend/app/security/ssrf.py`).
- `backend/app/collectors/base.py:110-140`: `validate_rg_pattern` rejects a leading `-`, control characters, and
  uncompilable patterns; `scan_scope_lines` always passes `-e <pattern>` and `--` before the path. No `rg --pre`
  or argument-injection regression of #2.
- `backend/app/services/migration_service.py` and `backend/app/services/export_service.py`: no filesystem paths in
  the delta; exports build `io.StringIO` / `io.BytesIO` in memory.
- `backend/app/pipeline/runner.py`, `backend/app/workers/tasks.py`: no new path construction beyond
  `Path(cfg.artifact_dir)` / `Path(cfg.tg_session_path)` from environment configuration.

**Not verified (`unverified`)**
- Whether Debian `p7zip-full`'s `/usr/bin/7z` (p7zip 16.02) on `python:3.12-slim` honours `-snl-` for `.zip`,
  `.rar`, and `.7z`, and whether it re-roots absolute symlink targets the way 7-Zip 26.00 does. This is the single
  load-bearing assumption behind PT-01.
- Whether any deployment or test invokes `app.script_runtime.runner --root` (the `bwrap` path). Not wired in
  `docker-compose.yml`; not a path-traversal issue, but it is live code in the broker image.
- Host-side ownership and permissions of `./secrets`, `./sessions`, `./data/scratch` before container start.
