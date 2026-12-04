# Path Traversal Analysis Results: dwmon

Revision assessed: `6584f13` · Scope: backend, frontend, deployment configuration, CLI, tests.
Static/read-only assessment. No production code was modified, no collectors were run, and no runtime data, `.env`, session, or artifact contents were inspected.

## Executive Summary

- Sinks analyzed: **14**
- Vulnerable: **1**
- Likely Vulnerable: **0**
- Not Vulnerable: **10**
- Needs Manual Review: **3**

Highest severity: **High** (unsanitized external input used to build a filesystem write/delete path in the Secretline collector).

The application exposes **no** file-serving or file-download endpoint, and no user-supplied path reaches any HTTP response. All dynamic-path risk is concentrated in the collector tier, where untrusted external content (Telegram metadata, remote HTML, downloaded archives) and admin-supplied source JSON are converted into filesystem paths.

---

## Findings

### [VULNERABLE] Secretline download path built from unsanitized remote `data-file-id`

- **File**: `backend/app/collectors/custom/secretline.py` (lines 58, 62, 269, 299-315)
- **Endpoint / function**: `SecretlineCollector.parse_index_page` → `SecretlineCollector._collect_sync` (reached via `POST /api/v1/sources/{id}/run`, `POST /api/v1/sources/{id}/test`, the scheduler, and ARQ `run_source_job`)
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
- **Impact**: Arbitrary file **write** of attacker-controlled content and arbitrary file **delete** outside the intended `sl_dl` scratch directory, constrained to a `.txt` suffix for the write/delete primitives. The write primitive reaches `curl -o`, so the file body is whatever the attacker-controlled mirror serves; combined with the container's bind mounts (`./data/artifacts`, `./data/scratch`, `./sessions` per `docker-compose.yml`), this allows corruption of retained artifacts, scratch state, or any `.txt`-suffixed path writable by the `api`/`worker` process. The `rg` scan at line 307 additionally reads the traversed path.
- **Exploit precondition**: The attacker must control content on the crawled index page — i.e. a compromised/malicious Secretline mirror, a hostile `base_url` set in source config, or HTML injection into a `div.file-item[data-file-id]` element. This is within the collector's declared threat model (external content is untrusted input), and the collector is explicitly designed to parse hostile third-party pages.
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

### [NEEDS MANUAL REVIEW] `7z` archive extraction of attacker-supplied Telegram archives (ZipSlip / symlink escape)

- **File**: `backend/app/collectors/telegram_channel.py` (lines 129-155)
- **Endpoint / function**: `TelegramChannelCollector.extract_and_scan`, invoked from `TelegramChannelCollector.collect`
- **Uncertainty**: The extraction directory itself is safely constructed (`archive.parent / f"ext_{channel_label}_{msg_id}"`, where `channel_label` is a Telethon username or numeric channel id and `msg_id` is an `int`). However, `7z x -y -o{ext_dir}` is invoked with **no per-entry path validation** on archives downloaded from attacker-controlled Telegram channels. Whether a crafted archive can write outside `ext_dir` depends entirely on the deployed `7z` build:
  - `backend/Dockerfile` installs `p7zip-full` from Debian slim (p7zip 16.02 / 7-Zip 16.02 era), not the upstream 7-Zip 24.x/26.x line.
  - 7-Zip normalizes `..` components in entry names, but historically **symlink entries** extracted from an archive can be followed by subsequent file entries, producing writes outside the output directory; `p7zip` builds differ from upstream on this behavior.
  - The subsequent `ext_dir.rglob("*")` with `p.is_file()` **follows symlinks**, so a symlink entry pointing at an arbitrary host path would cause `rg` to read that file's contents and potentially surface matching lines into observations and stage logs.
- **Suggestion**: Manually confirm (a) the exact `7z` version present in the built image, and (b) whether it honors symlink entries during extraction. Regardless of the answer, the code should list archive entries and reject any whose resolved path escapes `ext_dir`, and should use `os.lstat`/`Path.is_symlink()` filtering instead of `is_file()` when enumerating extracted content for `rg`.
- **Remediation sketch**:
  ```python
  base = ext_dir.resolve()
  for p in ext_dir.rglob("*"):
      if p.is_symlink():
          p.unlink()
          continue
      if not p.resolve().is_relative_to(base):
          p.unlink()
  ```
  or extract into a dedicated empty directory mounted `noexec,nosymfollow` and enumerate with `follow_symlinks=False`.

---

### [NEEDS MANUAL REVIEW] Admin-controlled `scratch_dir` and `session_path` in source configuration are used as filesystem bases without containment

- **File**: `backend/app/collectors/telegram_channel.py` (lines 191-197, 206, 220-221, 268-270); `backend/app/collectors/custom/secretline.py` (lines 219, 225-226, 263-264)
- **Endpoint / function**: `POST /api/v1/sources`, `PATCH /api/v1/sources/{source_id}` (Admin role or API key with `admin` scope) → collector `collect()`
- **Uncertainty**: `config["scratch_dir"]` and `config["session_path"]` are accepted as arbitrary JSON (`SourceCreateRequest.config` / `SourceUpdateRequest.config` in `backend/app/api/pipeline_routers.py:36-71` validate **only** `exclude_filename_keywords`). These values become:
  - `Path.mkdir(parents=True, exist_ok=True)` on an arbitrary directory (telegram line 269, secretline line 263),
  - `os.open(..., O_CREAT|O_RDWR)` on an arbitrary lock file (telegram line 77, path `f"{session_path}.lock"`),
  - a Telethon SQLite session file created at an arbitrary path (telegram line 221),
  - a cookie file written with `0600` at `scratch_dir / "secretline_cookies.json"` (secretline lines 156-159).
  This is a real absence of path containment, but the required privilege is already the highest application privilege (Admin role or `admin`-scoped API key), and the effect is bounded by the container's bind mounts. It is not reachable by Analyst/Read-only principals or by unauthenticated callers.
- **Suggestion**: Decide whether admin-configured filesystem roots are an intended capability (the architecture's trust boundary 5 treats admin configuration as a distinct control plane) or an unnecessary escalation path. If not intended, add an allowlist of permitted base directories (or reject `scratch_dir`/`session_path` overrides entirely and rely on `Settings`). At minimum, log an audit event whenever a source config changes these two keys, since they are not currently surfaced in the settings/source diff.

---

### [NEEDS MANUAL REVIEW] Retained artifact `storage_path` read/delete relies on DB integrity

- **File**: `backend/app/services/retention_service.py` (lines 71-74, 76-87)
- **Endpoint / function**: `ArtifactRetentionService.read_retained`, `ArtifactRetentionService.purge_expired` (ARQ cron `purge_expired_artifacts_job`, `backend/app/workers/tasks.py:86-94`)
- **Uncertainty**: Both operations use `artifacts.storage_path` verbatim with no `realpath` + base-prefix check against `settings.artifact_dir`. `storage_path` is written only by `retain_if_small` (server-generated, sanitized), and `read_retained` has **no production caller** (only `backend/tests/unit/test_pipeline.py:302`), so no HTTP path currently exposes it. This is therefore a second-order/defence-in-depth gap rather than a reachable traversal: it becomes exploitable only if a future endpoint exposes artifact reads, or if any other writer is added to the `artifacts` table (e.g. a future migration or admin import).
- **Suggestion**: Add a containment assertion before both the read and the unlink, e.g. `if not Path(p).resolve().is_relative_to(self._dir.resolve()): raise ValueError(...)`, so the invariant is enforced at the point of use rather than assumed from the writer.

---

### [NOT VULNERABLE] Artifact retention write path built from artifact filename

- **File**: `backend/app/services/retention_service.py` (lines 30-54)
- **Endpoint / function**: `ArtifactRetentionService.retain_if_small` (reached from `PipelineRunner` line 116 with `FetchArtifact.filename`, which for `manual_upload` is `UploadFile.filename` from `POST /api/v1/uploads/oathnet-html`)
- **Reason**: Two effective mitigations are applied before the write: `Path(filename).name` strips all directory components, and an allowlist filter (`ch.isalnum() or ch in "._-"`) removes separators and any residual special characters. The result is additionally prefixed with a SHA-256 digest (`f"{digest[:16]}_{safe_name}.enc"`), so even a surviving `..` cannot form an escaping path. This is a correct application of the `basename`-before-join pattern.

### [NOT VULNERABLE] Telegram attachment download destination built from Telegram filename

- **File**: `backend/app/collectors/telegram_channel.py` (lines 244, 268-273)
- **Endpoint / function**: `TelegramChannelCollector.collect` → `client.download_media`
- **Reason**: The untrusted Telegram `file_name` is passed through `re.sub(r"[^A-Za-z0-9._-]+", "_", fname)`, which replaces every path separator (`/` and `\`) with `_`, eliminating `../` sequences. The sanitized value is then prefixed with `{ch_id}_{msg.id}_`, so the reserved `..` token cannot form a traversal component either. The pattern matches the skill's "sanitize + prefix" mitigation, though a `realpath` + prefix check would be a stronger belt-and-braces control.

### [NOT VULNERABLE] Retained artifact read (`read_retained`) — no reachable caller

- **File**: `backend/app/services/retention_service.py` (lines 71-74)
- **Endpoint / function**: `ArtifactRetentionService.read_retained`
- **Reason**: The only caller in the repository is `backend/tests/unit/test_pipeline.py:302`. No router in `backend/app/api/routers.py` or `backend/app/api/pipeline_routers.py` exposes artifact retrieval, and there is no `FileResponse`/`StaticFiles` mount in `backend/app/main.py`. Not attacker-reachable. (See the Needs Manual Review entry above for the defence-in-depth note.)

### [NOT VULNERABLE] Expired artifact delete from DB-stored storage path

- **File**: `backend/app/services/retention_service.py` (lines 76-87)
- **Endpoint / function**: `ArtifactRetentionService.purge_expired` / `purge_expired_artifacts_job`
- **Reason**: `storage_path` is only ever assigned by `retain_if_small` (line 54), which builds it from `settings.artifact_dir` plus a digest-prefixed sanitized name. No API surface writes this column. (Containment hardening is still recommended — see Needs Manual Review.)

### [NOT VULNERABLE] Secretline cookie file read/write

- **File**: `backend/app/collectors/custom/secretline.py` (lines 113, 156-159, 225)
- **Endpoint / function**: `SecretlineCollector._build_authenticated_opener`
- **Reason**: The filename component is a hardcoded literal (`"secretline_cookies.json"`); only the parent directory is dynamic, and that parent is the admin-controlled `scratch_dir` covered by the separate Needs Manual Review entry. There is no untrusted filename input.

### [NOT VULNERABLE] Telegram session lock file / Telethon session path — no untrusted component

- **File**: `backend/app/collectors/telegram_channel.py` (lines 73-90, 191-221)
- **Endpoint / function**: `_session_lock`, `TelegramChannelCollector.collect`
- **Reason**: The path originates solely from admin source config, `Settings.tg_session_path`, or the `TG_SESSION_PATH` environment variable — no external-content or lower-privilege user input participates. The admin-config escalation concern is captured separately.

### [NOT VULNERABLE] Telegram scratch directory from source config — no untrusted component

- **File**: `backend/app/collectors/telegram_channel.py` (lines 206, 268-270)
- **Endpoint / function**: `TelegramChannelCollector.collect`
- **Reason**: Same as above — `config["scratch_dir"]` is admin-only configuration; no external content reaches the base directory. Tracked under the admin-config Needs Manual Review entry.

### [NOT VULNERABLE] `rg` scan invoked over dynamically resolved paths

- **File**: `backend/app/collectors/telegram_channel.py` (lines 120-126); `backend/app/collectors/custom/secretline.py` (line 307)
- **Endpoint / function**: `TelegramChannelCollector.rg_scan`, `SecretlineCollector._collect_sync`
- **Reason**: `rg` is passed a path, not a shell string (the argument list is used, so no shell interpolation occurs), and the path's safety is fully determined by the upstream sinks (#4, #5, #8). This sink adds no independent traversal exposure; it inherits the Secretline finding and the Telegram archive-extraction review item.

### [NOT VULNERABLE] Legacy CSV migration file open (CLI)

- **File**: `backend/app/services/migration_service.py` (line 70); `backend/app/cli.py` (lines 54-83)
- **Endpoint / function**: `MigrationService.migrate_csv` / `dwmon migrate-csv`
- **Reason**: The path is supplied exclusively by a local host operator on the command line (trust boundary 11 — operator/CLI). There is no HTTP or queue path that reaches this function; the API process never invokes `MigrationService`.

### [NOT VULNERABLE] Checkpoint JSON import file reads (CLI)

- **File**: `backend/app/cli.py` (lines 129, 154)
- **Endpoint / function**: `dwmon import-checkpoints`
- **Reason**: Operator-supplied CLI options only; Typer additionally constrains them with `exists=True, dir_okay=False`. Not reachable from any network entry point.

### [NOT VULNERABLE] OpenAPI export file write (CLI)

- **File**: `backend/app/cli.py` (lines 202-214)
- **Endpoint / function**: `dwmon export-openapi`
- **Reason**: The `--out` destination is an operator-supplied CLI argument; no remote input participates.

### [NOT VULNERABLE] nginx SPA static file serving

- **File**: `frontend/nginx.conf` (lines 5, 18-20)
- **Endpoint / function**: `location /` → `try_files $uri $uri/ /index.html`
- **Reason**: `root` is a hardcoded literal (`/usr/share/nginx/html`) and there is no `alias` directive (the classic off-by-one `alias` + `location` traversal misconfiguration is absent). nginx decodes and normalizes `$uri` before `try_files` resolution, collapsing `..` segments, so `$uri` cannot escape the document root. The `/api/` proxy uses a trailing-slash `proxy_pass` with a fixed upstream, so path-prefix confusion into the upstream is also not present.

---

## Notes on Absent Attack Surface

For completeness, the following commonly-vulnerable patterns were searched for and are **not present** in this codebase:

- No `FileResponse`, `send_file`, `send_from_directory`, `StreamingResponse` over an opened file, or `StaticFiles` mount anywhere in `backend/app/` — the application serves no file from disk over HTTP. All exports (`/api/v1/exports/csv`, `/xlsx`, `/xlsx-redacted`) are generated in memory in `backend/app/services/export_service.py` with hardcoded `Content-Disposition` filenames.
- No `zipfile`/`tarfile`/`py7zr` `extractall` in Python code; archive handling is delegated to the external `7z` binary (see the Needs Manual Review item).
- No dynamic path in the frontend: `frontend/src/api/client.ts:85-101` downloads exports via `URL.createObjectURL` with a hardcoded `link.download` filename; there is no `fs` access in `frontend/src/`.
- No `open()` on a request-derived path in `backend/app/api/routers.py` (581 lines, reviewed) — all query parameters are typed (`UUID`, bounded `int` via `Query(ge=..., le=...)`) and used only as SQLAlchemy filter values.
