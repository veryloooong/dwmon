# Delta SAST — Unsafe Parsing, Deserialization, Template Injection, Parser DoS

- Repository: `/home/ubuntu/Downloads/dwmon`
- Scope: `git diff daf1257..HEAD` (64 commits, 137 files, ~15.4k insertions)
- Baseline for known findings: `sast/TRACKER.md` / `sast/final-report.md` (35 findings, all fixed or owner-ignored)
- Method: static read-only review. No containers, no network, no live testing. `.env`, `tg.session`, cookie jars and retained artifacts were **not** read.
- Combined scope: XXE + SSTI + GraphQL + deserialization + archive handling + regex/parser DoS.

## Summary

| Severity | Count |
|---|---:|
| High | 0 |
| Medium | 1 |
| Low | 6 |
| **Total** | **7** |

| Status | Count |
|---|---:|
| new | 6 |
| incomplete fix of #N | 1 |
| regression of #N | 0 |

No XXE, no SSTI, no GraphQL, no unsafe deserialization was found in the delta. The delta adds no XML parser at all; the one new HTML-parser site (`html.parser.HTMLParser`) is in a non-shipped example script and cannot resolve external entities.

---

## Findings

### PARSE-01 `web_bs4.skip_if_regex` is an unvalidated, unbounded admin regex applied to untrusted scraped text on the worker event loop

- **Severity** Medium · **Confidence** High · **Status** incomplete fix of #23
- **Location**: `backend/app/api/pipeline_routers.py:69` (allowlisted), `backend/app/api/pipeline_routers.py:85-111` (validator that skips it), `backend/app/collectors/web_bs4.py:54` (compile), `backend/app/collectors/web_bs4.py:78` (search)
- **Evidence**:
  ```python
  # pipeline_routers.py:68-70 — explicitly whitelisted
  SourceKind.WEB_BS4: frozenset({
      "base_url", "fields", "headers", "item_selector", "pagination", "skip_if_regex", "source_label",
  }),
  # pipeline_routers.py:107-108 — the sibling regex knob IS validated
  if "rg_pattern" in v and v["rg_pattern"] is not None:
      validate_rg_pattern(v["rg_pattern"])
  # web_bs4.py:54 / :78 — the other one is not
  skip_rx = re.compile(config["skip_if_regex"], re.IGNORECASE) if config.get("skip_if_regex") else None
  ...
  if skip_rx and (skip_rx.search(title) or skip_rx.search(card.get_text(" ", strip=True))):
  ```
- **Attack path**:
  1. Principal: an Admin (or an attacker holding a compromised Admin session / `admin`-scoped API key) sets `config.skip_if_regex` on a `web_bs4` source to a catastrophic pattern, e.g. `(a+)+$` or `(?=.*x)(a|a)*b`.
  2. The delta's new per-kind allowlist (`_validate_collector_keys`) accepts the key, and `_validate_source_config` — which validates `rg_pattern`, `base_url`, `session_name`, `max_run_minutes`, `download_connections` and `exclude_filename_keywords` — does not validate `skip_if_regex` at all. There is no length bound and no compile-at-write-time check.
  3. The source is run (scheduled cron, or `POST /sources/{id}/run`). `WebBs4Collector.collect` fetches the admin-chosen page, and for **every** matching card calls `skip_rx.search(card.get_text(" ", strip=True))` with attacker-controlled scraped text of unbounded length.
  4. `re` backtracking is exponential. The call is synchronous inside the worker's asyncio event loop, so it blocks the whole worker process: the ARQ `_lease_heartbeat` task (`backend/app/workers/tasks.py:106-119`) cannot renew the 120 s in-progress lease, and with `WORKER_MAX_JOBS=1` (`docker-compose.yml`) that worker is dead for the duration.
  5. Because the scraped site is the untrusted side in this product's threat model, the site can also supply the adversarial input; a hostile site reached by an innocent-but-careless regex (e.g. `(.*password.*)+`) can trigger the same stall.
- **Impact**: Denial of service of the worker pool (all `worker` replicas running `web_bs4` sources), stalled runs, expired ARQ leases, and a stuck `pg_try_advisory_lock` on the affected source. Recoverable only by killing the container.
- **What is new vs. #23**: The underlying ReDoS on `skip_if_regex` is **not** new — `web_bs4.py:54` and `:78` are unchanged from `daf1257`, and baseline config was free-form, so the pattern was settable then too. What the delta introduced is (a) a per-kind allowlist that explicitly sanctions the key and (b) a new `_validate_source_config` validator that bounds and compile-checks the structurally identical `rg_pattern` but omits `skip_if_regex`. #23's mitigation ("validate syntax and length … share a 5 ms search budget … Pipeline processing runs off the API event loop") therefore does not reach this path: `is_excluded_match` is bounded and runs in `to_thread` (`backend/app/pipeline/runner.py:338-339`), but `skip_rx.search` is neither bounded nor off-loop.
- **Remediation**: In `_validate_source_config` (`backend/app/api/pipeline_routers.py:85`), add alongside the `rg_pattern` block:
  ```python
  if "skip_if_regex" in v and v["skip_if_regex"] is not None:
      if not isinstance(v["skip_if_regex"], str) or len(v["skip_if_regex"]) > 256:
          raise ValueError("config.skip_if_regex must be a string of at most 256 characters")
      try:
          regex.compile(v["skip_if_regex"], regex.I)
      except regex.error as exc:
          raise ValueError(f"Invalid config.skip_if_regex regex: {exc}") from exc
  ```
  and switch `web_bs4.py:54`/`:78` to the `regex` module with the same per-call budget used in `backend/app/domain/classifiers.py:107-118` (`compiled.search(value, timeout=0.005)`), or run the whole card loop under `asyncio.to_thread`.

---

### PARSE-02 `rest_api` bounds the response bytes but not the record count, so an 8 MiB third-party JSON body can produce an unbounded observation set

- **Severity** Low · **Confidence** High · **Status** new
- **Location**: `backend/app/collectors/rest_api.py:20` (`_MAX_RESPONSE_BYTES`), `:83-88`, `:91-109`
- **Evidence**:
  ```python
  _MAX_RESPONSE_BYTES = 8 * 1024 * 1024
  ...
  records = _read_path(json.loads(body), source.records_path)
  if not isinstance(records, list):
      raise ValueError("REST records path must resolve to an array")
  await scope.report(ProgressCode.PARSED_REST, count=len(records))
  observations = []
  for record in records:                       # no length bound on `records`
      ...
      observations.append(RawObservation(source_label="REST API", **mapped))
  ```
- **Attack path**: the principal is the third-party REST endpoint configured by an Admin as a `rest_api` source. That endpoint is untrusted (it is a dark-web data source). It returns an 8 MiB JSON array such as `[{"domain":"a","username":"b"}, …]` (~30 bytes/record → ~280 000 records). The collector materialises ~280 000 `RawObservation` objects in memory, and `backend/app/pipeline/runner.py:338-339` then feeds them all through `_process_observations`, after which `backend/app/pipeline/runner.py:361-440` performs one `get_by_dedupe_key` SELECT plus one `INSERT` per record inside a single transaction that holds the source's `pg_try_advisory_lock` (`backend/app/db/source_runs.py:35-48`) for the entire run.
- **Impact**: worker RSS spike, a multi-hour single transaction, and a source-level lock that blocks every other scheduled/manual run of that source for the duration. Not a compromise, but a cheap resource-exhaustion lever available to any configured third-party endpoint.
- **Remediation**: add a record cap next to `_MAX_RESPONSE_BYTES` and reject above it:
  ```python
  _MAX_RECORDS = 25_000
  ...
  if len(records) > _MAX_RECORDS:
      raise ValueError("REST source returned too many records")
  ```
  (Place the check before the `scope.report` call at `:88`, which currently formats an attacker-influenced count into a progress message.)

---

### PARSE-03 `CollectorResult.logs` is unbounded while the delta capped progress events, so a Telegram dry-run can write an unbounded `run_stages.log_excerpt`

- **Severity** Low · **Confidence** High · **Status** new
- **Location**: `backend/app/collectors/telegram_channel.py:436` (append), `:518` (return), `backend/app/pipeline/runner.py:313-315` (join), `backend/app/pipeline/runner.py:62` (`_MAX_PROGRESS_EVENTS = 2_000`), `backend/app/db/models.py:156` (`log_excerpt` is `Text`)
- **Evidence**:
  ```python
  # telegram_channel.py:433-437 — one line per candidate message, no cap
  if dry_run:
      candidates += 1
      await scope.report(ProgressCode.PREVIEW_FILE, item=msg.id, size=doc_size)
      preview_logs.append(ProgressCode.PREVIEW_FILE.format(item=int(msg.id), size=doc_size)[1])
      continue
  # runner.py:313 — the whole list is joined into an unbounded Text column
  log_excerpt="\n".join(col_res.logs) or (...)
  ```
- **Attack path**: an Admin runs `POST /sources/{id}/test` (dry run) against a Telegram channel that has many document messages inside the `hours` / `max_catchup_days` window. The delta correctly caps `scope.report` at 2 000 events (`runner.py:206-218`), but `preview_logs` is a separate, uncapped list that is returned as `logs` and joined into `run_stages.log_excerpt`. That value is then replayed verbatim into the SSE stream at `backend/app/api/run_logs.py:79-82`.
- **Impact**: an unbounded `Text` row written per dry-run, and an unbounded frame pushed to every connected SSE client for that run. A channel with tens of thousands of document posts in the window produces a multi-megabyte row and frame.
- **Remediation**: truncate at the join site in `backend/app/pipeline/runner.py:313`, e.g.
  ```python
  log_excerpt=("\n".join(col_res.logs) or default)[:8_000]
  ```
  which bounds every collector kind, not just Telegram.

---

### PARSE-04 Telegram `_persist_seen` performs a full source save + commit per filtered, oversized, or non-matching message

- **Severity** Low · **Confidence** High · **Status** new
- **Location**: `backend/app/collectors/telegram_channel.py:327-331` (`_persist_seen`), `:417-421`, `:428-431`, `:497` (call sites), `backend/app/pipeline/runner.py:276-282` (`_save_checkpoint`)
- **Evidence**:
  ```python
  async def _persist_seen(msg_id: int) -> None:
      done_ids.add(msg_id); seen_list.append(msg_id); persisted_seen.append(msg_id)
      await scope.save_checkpoint({**checkpoint, "seen": sorted(set(persisted_seen))[-5_000:]})
  ...
  # runner.py:276-282
  async def _save_checkpoint(cp: dict[str, Any]) -> None:
      if await self._is_cancelled(run): return
      source.checkpoint = cp
      source.updated_at = datetime.now(UTC)
      await self._sources.save(source)
      await self._session.commit()
  ```
- **Attack path**: the principal is a Telegram channel with a high message rate inside the catch-up window (attacker-controlled, since this platform scrapes hostile channels). Every message that is filtered by `exclude_filename_keywords`, exceeds `max_gb`, or yields no scope hit calls `_persist_seen`, which does a `session.refresh(run)` (`runner.py:267-269`), a `sources.save`, and a full `session.commit()` — roughly 3 statements plus a transaction commit per message. The baseline (`git show daf1257:backend/app/collectors/telegram_channel.py`) only appended to an in-memory `seen_list` and saved once at the end.
- **Impact**: a channel with ~10 000 in-window messages turns one scan into ~10 000 transactions, holding the source advisory lock the whole time and starving the worker. This is a new per-message I/O amplification introduced by the checkpoint-durability change, and it is unbounded by any message-count budget.
- **Remediation**: batch the checkpoint writes — only call `scope.save_checkpoint` every N messages (e.g. every 200) or on a time interval, and rely on the existing end-of-run `updated_checkpoint` for the remainder:
  ```python
  if len(persisted_seen) % 200 == 0:
      await scope.save_checkpoint({**checkpoint, "seen": sorted(set(persisted_seen))[-5_000:]})
  ```

---

### PARSE-05 `7z` extraction runs as root in the worker with `ignore_cleanup_errors=True`, so archive-supplied modes/ownership survive a failed cleanup

- **Severity** Low · **Confidence** Low · **Status** new (the extraction tree itself is pre-existing and owner-accepted)
- **Location**: `backend/app/collectors/telegram_channel.py:246-259`, `backend/Dockerfile` (no `USER` directive), `docker-compose.yml` (`worker` service)
- **Evidence**:
  ```python
  with TemporaryDirectory(
      prefix="tg-extract-", dir=archive.parent, ignore_cleanup_errors=True,
  ) as directory:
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
- **Attack path**: a Telegram channel posts a password-protected archive whose caption contains `Password: …` (`caption_password`, `:63-71`; both regexes forbid whitespace/newlines in the captured group, so the value cannot become a separate argv element). The archive is attacker-authored. The `worker` container runs as **root** (no `USER` in `backend/Dockerfile`, unchanged by the delta but the delta merged `worker-fast`/`worker-heavy` into a single root pool). `7z x` therefore restores archive-recorded Unix modes and ownership, which can include a setuid-root binary or a `0700`/`0000` directory. `ignore_cleanup_errors=True` — **new in this delta** — means `TemporaryDirectory.__exit__` swallows `OSError` during `shutil.rmtree`, so an archive containing an unreadable directory leaves the extracted tree (including any setuid file) in place under `./data/scratch/tg_dl` after the run.
- **Impact**: at worst, a setuid-root binary left in the worker scratch bind mount. `./data/scratch` is a host bind mount, so if any other host-side process or lower-privileged container can traverse into it, the setuid binary is reachable. No path traversal is possible — `-snl-` blocks symlinks, `resolve().is_relative_to(ext_dir)` is applied to the *resolved* path before scanning, and `--` precedes the archive argument. `unverified`: whether p7zip restores setuid bits and ownership from RAR/7z Unix metadata in this image, and whether the extracted tree can actually survive `rmtree` in this configuration, was not tested.
- **Remediation**: pass `-snld` is unnecessary; instead drop the extraction privileges and the silent-cleanup flag:
  1. `ignore_cleanup_errors=False` and fail the run loudly if cleanup fails, so a surviving tree is visible.
  2. Add `os.umask(0o077)` around the extraction, or post-extraction `chmod -R go-rwx` / strip setuid bits by walking `ext_dir` before scanning.
  3. Add `USER 10001:10001` to `backend/Dockerfile` so `7z` cannot create root-owned setuid files at all.

---

### PARSE-06 The new example scripted collector parses up to 4 MiB of attacker-controlled HTML with stdlib `html.parser.HTMLParser`

- **Severity** Low · **Confidence** Low (`unverified`) · **Status** new
- **Location**: `backend/examples/secretline_passive.py:12-41` (`Index`), `:44-57` (`Mirrors`), `:73` (`re.findall` on the raw page)
- **Evidence**:
  ```python
  from html.parser import HTMLParser
  FILE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
  class Index(HTMLParser):
      def __init__(self, html):
          super().__init__()
          self.items = []; self.depth = 0; self.current = None
          self.feed(html)                     # html is the full brokered page, up to PAGE_LIMIT = 4 MiB
  ...
  pages = max((int(match) for match in re.findall(r"[?&]page=(\d{1,5})", html)), default=page)
  ```
- **Attack path**: an Admin uploads `secretline_passive.py` (or a derivative) as a collector script; a second Admin approves it; the source is run against `https://secretline.top`. `FetchBroker.page` returns up to `PAGE_LIMIT = 4 MiB` (`backend/app/script_runtime/protocol.py:9`, enforced at `backend/app/script_runtime/broker.py:149-152`) of attacker-controlled HTML, which is fed whole into `HTMLParser.feed`. `unverified`: CPython's `html.parser.HTMLParser` has had reported quadratic-complexity behaviour on crafted malformed markup (CVE-2025-6069); whether the `python:3.12-slim` interpreter in `backend/script-sandbox.Dockerfile` carries a patched build was not determined from the repo.
- **Impact**: bounded. The sandbox has `network_mode: none`, `mem_limit: 512m`, `pids_limit: 32` (`docker-compose.yml`), and the run is wrapped in `asyncio.timeout` (≤ 600 s, `backend/app/script_runtime/sandbox.py:86`). Worst case is one stalled scripted run and one 512 MB sandbox container. No XXE: `html.parser.HTMLParser` resolves only the HTML4 named/numeric character references via `html.unescape`, with no DTD loading and no external-entity resolution.
- **Remediation**: no change required for security. If the file is promoted from an example to a supported script, pin the sandbox base image to a CPython patch level that includes the `html.parser` fix, and add `if len(html) > 1 << 20: html = html[:1 << 20]` before `feed`.

---

### PARSE-07 `is_excluded_match` fails open on a timeout or an uncompilable pattern, and the write-time validator compiles with `re` while the match-time engine is `regex`

- **Severity** Low · **Confidence** High · **Status** new
- **Location**: `backend/app/domain/classifiers.py:92-119`, `backend/app/api/schemas.py:192-209`
- **Evidence**:
  ```python
  # schemas.py:205 — validated with the stdlib engine
  re.compile(p, re.I)
  # classifiers.py:107-118 — matched with a different engine, and both failures are silent
  try:
      compiled = regex.compile(pattern, regex.IGNORECASE | regex.VERSION0)
  except regex.error:
      continue                     # pattern accepted by `re` but rejected by `regex` -> never excluded
  for value in (domain, username):
      remaining = deadline - monotonic()
      if remaining <= 0:
          return False             # budget exhausted -> observation is NOT excluded
      try:
          if compiled.search(value, timeout=remaining) is not None:
              return True
      except TimeoutError:
          continue                 # ReDoS-shaped pattern -> observation is NOT excluded
  ```
- **Attack path**: the principal is an Admin setting `exclusion_patterns` (≤ 64 × 256 chars, `backend/app/api/schemas.py:177`, `:202`). Three silent-failure modes:
  1. A pattern that `re.compile` accepts but `regex.compile` rejects is dropped at match time with no error anywhere, so the exclusion silently stops applying.
  2. A pattern whose single `search` exceeds the shared 5 ms budget sets `TimeoutError` and is skipped; with 64 patterns the budget is already spent after the first few, so `return False` at `:113` means the *remaining* patterns are never tried and the observation is ingested.
  3. An admin who wants to suppress a false-positive class can DoS their own exclusions into a no-op.
  Conversely, a hostile data source can craft `domain`/`username` values that consume the whole 5 ms budget on every observation, effectively disabling all exclusions and inflating finding volume (and P1 alert volume, `backend/app/pipeline/runner.py:451-459`).
- **Impact**: silent under-exclusion. False positives are ingested and alerted as P1 candidates. Not a memory/CPU DoS (the 5 ms budget is enforced), but it is a correctness/security-relevant fail-open in the #23 fix.
- **Remediation**: make the failure visible instead of silent. Validate with the same engine at write time (`regex.compile(p, regex.I | regex.VERSION0)` in `backend/app/api/schemas.py:205`), and on `regex.error` / `TimeoutError` record a metric or log line rather than `continue`/`return False`. At minimum, log the skipped pattern name via `logging.getLogger(__name__).warning(...)` so an operator can see that an exclusion stopped applying.

---

## Checked and clean

**XXE / XML / HTML parsing of untrusted content**
- `backend/app/collectors/manual_upload.py:31` — `BeautifulSoup(html, "lxml")` on an uploaded file. Unchanged builder (`lxml` → `LXMLTreeBuilder` → `lxml.etree.HTMLParser`, `is_xml = False`). The delta **adds** a `[data-stealer-results]` container precondition (`:32-33`) and, more importantly, routes the body through `BoundedUploadRoute` (`backend/app/api/bounded_upload.py:10-34`, `backend/app/api/pipeline_routers.py:743`, `:759`) which caps the whole request at 1 MiB — closing the "unbounded markup" residual risk noted in `sast/xxe-results.md`. `parse_ulp_line` was removed from this collector, so no per-line parsing of the upload remains.
- `backend/app/collectors/web_bs4.py:68` — `BeautifulSoup(html, "lxml")` on a fetched page. Same HTML-parser path; no DTD, no entity resolution, `no_network=True` default. Response body size is still uncapped (`resp.text`, `:27`, `:31`) — **pre-existing**, not introduced by the delta, and covered by the timeout.
- `backend/app/collectors/rest_api.py:83` — `json.loads` only; no XML.
- `backend/app/collectors/telegram_channel.py` — no markup parsing at all; `caption_password` (`:63-71`) is two small regexes over a Telegram caption (≤ 4096 chars, bounded by Telegram itself). Neither pattern is exponential: `Password[^\n]*\n+\s*`([^`\n]+)`` is at worst O(n²) on a newline-only caption, i.e. ≤ ~16 M steps.
- No `xml.etree`, `minidom`, `xml.sax`, `xmltodict`, `defusedxml`, `lxml.etree`, `etree.parse/fromstring/XMLParser/iterparse/objectify`, `DOMParser`, `parseFromString`, `xml2js`, `sax`, or `XMLParser` anywhere in the delta.
- `openpyxl` is still write-only in production (`backend/app/services/export_service.py`); `load_workbook` appears only in tests. No new XLSX/OOXML read path.

**Template injection (SSTI)**
- No Jinja2, no `string.Template`, no `Environment(`, no `render_template`, no `HTMLResponse`, no `markupsafe`/`Markup` anywhere in `backend/app`. The stack is FastAPI JSON + React; there is no server-side template engine to inject into.
- Every f-string / `.format` in the delta is either integer-only (`ProgressCode.format` at `backend/app/domain/run_logs.py:33-41` explicitly `raise TypeError` unless `type(value) is int`) or a fixed string with an integer/UUID interpolation. `backend/app/services/run_log_failures.py:10-33` returns only fixed class strings.
- Client side: no `dangerouslySetInnerHTML`, no `innerHTML`, no `document.write`, no `DOMParser` anywhere in `frontend/src`. `CollectorScriptsModal.tsx` renders uploaded script source through Mantine `<Code>` (React-escaped). `RunDetailPage.tsx` renders SSE log lines as Mantine `<Text>` children.
- No f-string or `.format` into SQL: the new raw SQL is all parameterised or literal (`backend/app/db/source_runs.py:44-47`, `backend/app/repositories/sqlalchemy.py:33-36`, `:434-460`).
- No f-string into a shell: no `shell=True` anywhere in the delta. `backend/app/collectors/base.py:137-140` builds `rg` argv with `-e` per pattern and `--` before the path; `backend/app/collectors/telegram_channel.py:250-253` builds `7z` argv with `--` before the archive and `-p{password}` as a single element.
- `backend/app/services/login_rate_limiter.py:41` is `redis.eval` of a **constant** Lua script with integer ARGV and SHA-256-derived keys — not Python `eval`, no injection.

**Deserialization**
- No `pickle`, `yaml.load`, `marshal`, `shelve`, `jsonpickle`, `eval(`, `exec(`, `ast.literal_eval`, `__import__`, or `compile(` anywhere in `backend/app`.
- Redis payloads: `redis.asyncio` with `decode_responses=True` (`backend/app/main.py:36`, `backend/app/workers/tasks.py:61`); every value written is a `str` or an integer (`backend/app/publishers/sinks.py:28-33` uses `json.dumps`, `backend/app/workers/tasks.py:161-169` uses `str(job_id)`). Nothing is unpickled on the application side.
- ARQ job arguments: ARQ itself unpickles job blobs from Redis (`arq.worker.Worker` / `ArqRedis.enqueue_job`), but this is unchanged from the baseline, and `redis`/`postgres` publish **no** host ports in `docker-compose.yml` (verified against the delta diff). Job args are `source_id_str: str`, `trigger: str`, `retry_of: str | None` (`backend/app/workers/tasks.py:122-123`), parsed with `UUID()`.
- Checkpoint JSON: `Source.checkpoint` is a JSONB column decoded by the driver; there is no custom decoder. Consumers are all defensive: `backend/app/domain/fetch_retry.py:22-38` catches `KeyError/AttributeError/TypeError/ValueError` and range-checks `failure_count`; `backend/app/collectors/telegram_channel.py:55` slices `str(last_raw)[:19]` before `strptime`; `backend/app/collectors/telegram_channel.py:323` and `backend/app/collectors/web_bs4.py:58` read only `seen`/`seen_ids`/`last_run`. `checkpoint` is **not** settable through the API — `SourceCreateRequest` (`backend/app/api/pipeline_routers.py:123-146`) and `SourceUpdateRequest` (`:149-166`) both use `extra="forbid"` and expose only `config`.
- Broker/sandbox frames: `json.loads` only, size-capped at `CONTROL_LIMIT = 6 MiB` before parse (`backend/app/script_runtime/runner.py:30-37`, `backend/app/script_runtime/sandbox.py:20-27`), and `RecursionError` is handled on every path (`runner.py:212` `except Exception`; `backend/app/collectors/scripted.py:134` lists `RecursionError` explicitly).
- Cookie jar: `backend/app/services/script_cookies.py:53-65` reads ≤ 64 KiB then `json.loads`; `backend/app/script_runtime/runner.py:228-248` reads ≤ 64 KiB then `json.loads` and additionally requires every key/value to be `str` with `isascii() and isprintable()`. `_read_raw` does not catch `RecursionError`, but the file is only ever written by `_write_atomic` from validated admin input, so it is not attacker-reachable.
- `backend/app/api/main.py`-level 422 handling strips `input` (`backend/app/main.py:57-64`), so no submitted value is echoed back into a parseable position.

**Archive and compression handling**
- `7z` is the only archive extractor in the delta (see PARSE-05). No `zipfile`, `tarfile`, `gzip`, `bz2`, `lzma`, `zlib`, `shutil.unpack_archive`, or `rarfile` anywhere in `backend/app`.
- The zip-slip guard is intact and strengthened by the delta: `-snl-` is **new** (`backend/app/collectors/telegram_channel.py:250`), the extraction target is now a fresh `TemporaryDirectory` instead of a predictable `ext_{label}_{msg_id}` directory (baseline), `path.is_symlink()` is skipped, and `resolved.is_relative_to(ext_dir)` is applied to the **resolved** path before `rg`.
- `rg_pattern` is bounded and validated (`backend/app/collectors/base.py:107-127`: ≤ 256 chars, no leading `-`, no control chars, must compile) and is passed as `-e` with `--` before the path. `scan_scope_lines` (`:130-143`) **adds** `timeout=300`, which the baseline `rg_scan` lacked — a strict improvement. `re.escape` is applied to every company domain.
- `backend/app/collectors/base.py:146-161` `parse_ulp_line` was re-reviewed for catastrophic backtracking and is linear on all inputs tested by inspection: `[^:/]+` cannot cross `/` or `:`, so the optional `(?::\d+/[^:]*|/[^:]*)?` group has at most one viable partition, and `(.*)$` is a single tail. It is applied to ≤ 8 KiB lines in `backend/app/collectors/scripted.py:30-36` (`_bounded_lines`).
- `_scan` in `backend/app/collectors/scripted.py:39-60` bounds both line length (8 KiB) and match count (`_MAX_FINDINGS = 250_000`), and is off-loop (`asyncio.to_thread`, `:124`).
- HIBP `Retry-After` parsing (`backend/app/services/hibp_service.py:13-22`): `parsedate_to_datetime` on a header whose length is bounded by h11's header limit, and `int(value)` is guarded by `isdecimal()` plus a caught `OverflowError`/`ValueError` (CPython's `int_max_str_digits` cap also applies). Clean.

**Regex / parser DoS in new code**
- `backend/app/script_runtime/protocol.py:12` `ITEM_ID = r"[A-Za-z0-9_-]{1,128}"` with `fullmatch` — linear.
- `backend/app/script_runtime/protocol.py:19-27` `checked_path` — `unquote(errors="strict")` then `str.split("/")`; the caller bounds the URL to 2048 chars first (`backend/app/script_runtime/broker.py:14`).
- `backend/app/script_runtime/protocol.py:68` host regex `[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?` — single character class, linear.
- `backend/app/services/script_cookies.py:11` `_HOST_RE` — length-checked (≤ 253) before `fullmatch`; linear.
- `backend/app/services/telegram_sessions.py:29-30` `_SESSION_NAME_RE`, `_PHONE_RE` — anchored, bounded repetitions; linear. `validate_phone` (`:69-74`) `re.sub(r"[\s\-()]+", ...)` is a single character class.
- `backend/app/security/auth.py:46` `_JWT_SECRET_FORMAT` — bounded repeat, applied to an env var.
- `backend/app/collectors/rest_api.py:13` `_PATH = r"[^.\s]+(?:\.[^.\s]+)*"` — deterministic segment structure, linear; and `_read_path` (`:52-57`) returns `None` as soon as the value is not a dict, so a long `records_path` costs one pass, not one per record.
- `backend/app/domain/classifiers.py:107-118` — the only new pattern applied to genuinely untrusted text with a budget, and it has one (5 ms, shared across all patterns for one observation). See PARSE-07 for the fail-open behaviour.
- `backend/app/api/schemas.py:190-209` bounds `exclusion_patterns` to 64 entries × 256 chars and compile-checks each.
- `backend/app/collectors/telegram_channel.py:471` `re.sub(r"[^A-Za-z0-9._-]+", "_", item.fname)` — single character class, linear.
- The broker's session-expiry detection (`backend/app/script_runtime/broker.py:119-133`) uses no regex at all: `urlsplit(next_url).path.lower().strip("/").split("/", 1)[0]` compared against a 3-element set, plus HTTP status checks. Clean.
- Unbounded loops over scraped content: `broker.py:89` caps redirects at 4; `runner.py:80` caps sandbox frames at `max_requests + MAX_ITEMS + 1`; `scripted.py:111` caps items at `MAX_ITEMS = 1_000`; `telegram_channel.py:458` bounds downloads by `max_run_minutes`; `web_bs4.py:63` iterates `max_pages` (admin-set, unvalidated — **pre-existing**, `int(pagination.get("max_pages", 1))`, and each iteration is a rate-limited network fetch). `telegram_channel.py:402` `iter_messages` is bounded by the date cutoff.

**GraphQL**
- The delta adds **no** GraphQL surface. `git diff daf1257..HEAD` introduces no `graphql`, `strawberry`, `graphene`, `ariadne`, `sangria`, or `gql` dependency, no `*.graphql`/`*.graphqls` schema, no `/graphql` route, and no operation-document assembly. `backend/pyproject.toml`'s only dependency addition is `regex>=2026.12.6`. `frontend/package.json` is unchanged in the delta. `sast/graphql-results.md` remains accurate.

**Other**
- `backend/app/api/bounded_upload.py:18-45` correctly enforces `MAX_UPLOAD_REQUEST_BYTES` twice (declared `Content-Length` and streamed body), validates `Content-Length` as ≤ 20 ASCII decimal digits, and spools to a `TemporaryFile` in `settings.scratch_dir` — no RAM-backed `/tmp`.
- `backend/app/api/script_routers.py:41`, `:44-49` bound script `code` to `SCRIPT_LIMIT = 512 KiB` **in UTF-8 bytes** (not just characters) and reject NUL; `ScriptUploadRoute` inherits the 1 MiB request cap.
- `backend/app/api/run_logs.py:20-27` emits SSE frames as `data: {json.dumps(...)}`, so embedded newlines in `log_excerpt` are escaped and cannot forge an SSE frame. `frontend/src/api/client.ts:136-184` splits on `\n`, requires a blank line to dispatch, and uses `JSON.parse` on the payload.
- `backend/app/services/retention_service.py:41-56` now truncates the sanitised artifact name to 200 UTF-8 bytes (new) and prefixes a `uuid4` hex slice, so a long or multi-byte filename cannot overflow the storage path.
- `backend/app/api/deps.py`, `backend/app/api/routers.py`, `backend/app/security/auth.py`, `backend/app/services/auth_service.py` were reviewed for any parsing of untrusted token material; the only new parsing is `JWT` decode via `pyjwt` and `hashlib.sha256`, both constant-shape.
