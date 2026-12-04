# File Upload Analysis Results: dwmon

## Executive Summary
- Upload sites analyzed: 1
- Vulnerable: 0
- Likely Vulnerable: 1
- Not Vulnerable: 0
- Needs Manual Review: 0
- Highest severity: Low

## Scope and Method

- Repository: `/home/ubuntu/Downloads/dwmon`, revision `6584f13` (branch `main`).
- Static, read-only assessment. No production code was modified; no collectors were run; no external services were contacted; `.env`, Telegram session files, and runtime artifact contents were not inspected.
- Discovery covered the whole repository for user-supplied file intake: FastAPI `UploadFile`/`File(...)`/`multipart`, Flask/Django `request.files`, `multer`/`busboy`/`formidable`/`express-fileupload`, PHP `$_FILES`, Spring `MultipartFile`, Go `r.FormFile`, Rails `has_one_attached`, ASP.NET `IFormFile`, plus every `open(...)/write_bytes/shutil.copyfileobj` write site in `backend/app`.
- Exactly one multipart upload endpoint exists (`POST /api/v1/uploads/oathnet-html`). Four other untrusted-content-to-filesystem paths (Telegram downloads, Secretline mirror downloads, `web_bs4` responses, CLI CSV/JSON imports) were examined and excluded as upload sites — they are external-download or operator-CLI boundaries handled by the path-traversal / RCE / SSRF skills.

## Findings

### [LIKELY VULNERABLE] OathNet HTML / ULP manual upload endpoint accepts any file type with no validation
- **File**: `backend/app/api/pipeline_routers.py` (lines 345-381); downstream `backend/app/collectors/manual_upload.py` (lines 84-118) and `backend/app/services/retention_service.py` (lines 30-69)
- **Endpoint / function**: `POST /api/v1/uploads/oathnet-html` → `upload_oathnet_html` → `ManualUploadCollector.collect` → `ArtifactRetentionService.retain_if_small`
- **Severity**: Low
- **Issue**: **No extension validation of any kind.** The handler accepts the multipart part, reads the whole body with `await file.read()`, and forwards `file.filename` verbatim as `config_override["filename"]`. There is no filename/extension allowlist, no `Content-Type` check, no magic-byte/content inspection, and no size cap. The client-side `accept=".html,.htm,text/html"` on `frontend/src/components/OathnetUploadModal.tsx` (line 43) is a browser hint only and is not enforced server-side. The collector's branch `if filename.lower().endswith(".html") or "data-stealer-results" in text` (`manual_upload.py` line 94) is a *parser selection* heuristic, not a security control — any non-`.html` file silently falls through to the ULP line parser.
- **Bypass vector**: Upload any file type directly; no bypass is even required.
  ```
  curl -X POST https://dwmon.example.com/api/v1/uploads/oathnet-html \
    -H "Authorization: Bearer <analyst-or-admin-jwt>" \
    -F "file=@shell.php;type=text/html;filename=shell.php"
  ```
  An attacker can also supply an arbitrary/hostile `filename` (`../../../../etc/cron.d/pwn`, a 4 KB string, or HTML/JS markup) because it is taken from the multipart part header without validation.
- **Storage path**: `settings.artifact_dir` (`/var/lib/dwmon/artifacts`, host bind `./data/artifacts`). Written as `<sha256[:16]>_<sanitized_name>.enc` — **not** web-served, **not** in the nginx root (`/usr/share/nginx/html`), and no API endpoint ever reads artifacts back (`ArtifactRetentionService.read_retained` has no production caller). Files above `artifact_retention_max_mb` (default 50 MB, max 2048) are never persisted at all (`purged_at = now`).
- **Impact**: **No RCE path is reachable.** The stored file is (a) Fernet-encrypted before being written, (b) renamed with a server-generated SHA-256 prefix and a forced `.enc` suffix, (c) placed outside any web root with dir mode `0700` / file mode `0600`, and (d) never served, executed, or extracted. Uploaded content is only ever `bytes.decode(...)` + BeautifulSoup/lxml HTML parsing or regex ULP parsing — never `exec`, `eval`, `7z`, `rg`, or any other interpreter. Residual risk from the missing validation is therefore defense-in-depth and out-of-skill-class issues:
  - Unvalidated `filename` is persisted into `artifacts.filename` (String(512)) and `findings.raw_source_file` (String(512)) and echoed into `run_stages.log_excerpt` via `logs=[f"parsed {len(observations)} observations from {filename}"]` — an unvalidated-input-persistence / stored-XSS-and-log-injection surface (covered by the XSS skill, not this one).
  - `await file.read()` buffers the entire upload in memory with no `Content-Length`/size check, and the API is published directly on `8000:8000` in `docker-compose.yml` (bypassing the nginx default `client_max_body_size`), so unbounded memory consumption is possible (availability issue, explicitly out of scope for this skill).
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

## Notes on Excluded Candidates

| Location | Why excluded |
|---|---|
| `backend/app/collectors/telegram_channel.py` (268-284) | Untrusted **external** Telegram attachments, not a user HTTP upload. Filename is sanitized (`re.sub(r"[^A-Za-z0-9._-]+", "_", fname)`), `7z`/`rg` execution and temp-file deletion are handled by the RCE / path-traversal skills. |
| `backend/app/collectors/custom/secretline.py` (263-315) | Untrusted **external** mirror downloads into `scratch_dir/sl_dl/{fid}.txt`, deleted after scan. Not an upload endpoint. |
| `backend/app/collectors/web_bs4.py` | HTTP responses parsed in memory only; no file writes. |
| `backend/app/cli.py`, `backend/app/services/migration_service.py` | Host/CLI operator-supplied local CSV/JSON paths; operator trust boundary, not an HTTP upload. |
| `frontend/src/components/OathnetUploadModal.tsx` | Client-side only; its `accept` attribute is not a server-side control and is accounted for in the finding above. |

## Conclusion

`dwmon` exposes a single multipart upload surface. It performs **no filename, extension, content-type, content, or size validation**, which is a genuine input-validation gap. However, the storage design neutralizes the file-upload-execution class of attack: uploads are Fernet-encrypted, renamed with a server-generated prefix and a forced `.enc` suffix, written to a `0700` directory outside any web root, and are never served, extracted, or executed by any code path. Path traversal via the supplied filename is blocked by `Path(filename).name` plus a character allowlist. Combined with the Admin/Analyst authorization requirement, no remote code execution or web-shell placement is achievable through this endpoint. The recommended remediation is a server-side extension allowlist plus an explicit upload size cap, which closes the remaining defense-in-depth gap and the out-of-scope unvalidated-filename-persistence and memory-consumption issues.
