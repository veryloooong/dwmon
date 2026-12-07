# Scripted collector

Script versions are immutable. Upload a Python file as a draft from **Sources → Collector scripts**. A different administrator opens the version, reviews the code and fetch policy, and approves the displayed digest. Keep passwords, cookies, and other secrets out of script files and policies. Select the approved version when creating a Scripted source. New Scripted sources start paused so an administrator can dry-run discovery before enabling them.

## Two-container Compose runtime

The scripted collector runs entirely inside Docker Compose with zero host systemd or Bubblewrap setup:

1. **`script-sandbox`** (`backend/script-sandbox.Dockerfile`): executes uploaded Python scripts via `python3 -I -S -B` with an empty environment inside a `network_mode: none`, `read_only: true`, `cap_drop: [ALL]`, non-root (`10001:10001`) container (`pids_limit: 32`, `mem_limit: 512m`, `64m` `/tmp` tmpfs wiped after every run). It has zero network interfaces, zero secrets, and talks only to `script-broker` over the internal `script_sandbox_sock` named volume.
2. **`script-broker`** (`backend/script-broker.Dockerfile`): runs `HostRunner` + `FetchBroker` (`backend/app/script_runtime/runner.py`) as non-root (`10001:10001`) with `read_only: true` and `cap_drop: [ALL]`. It receives zero application `.env`, DB, Redis, or Telegram credentials. It enforces the approved HTTPS host/path policy, DNS-pinned public IP checks, and request/byte/time budgets, and exposes `/run/dwmon-script-runner/runner.sock` to `api`, `worker-fast`, and `worker-heavy` via the `script_runner_sock` named volume.
3. **Optional read-only cookies:** if an existing read-only session is approved, place a JSON mapping (`{"host": "cookie=value"}`) at `./secrets/readonly-cookies.json` owned by `10001:10001` with mode `0600` (`./secrets/` is gitignored). Opt in per host via `policy.session_hosts`. Cookies are mounted `:ro` only into `script-broker` and sent only to approved HTML page requests—never to scripts or download mirrors.
4. Apply Alembic revision `0002_collector_scripts` (`alembic upgrade head`) before starting services that use `scripted` sources.

## Script protocol

Read the first stdin line as JSON with `seen_ids`. Write one JSON object per stdout line and flush after each request. `{"op":"page","url":"…"}` returns `{"html":"…"}` or `{"unavailable":true}`. `{"op":"item","id":"…","url":"…"}` registers an approved download reference and returns `{"accepted":true}`. `{"op":"skip","id":"…"}` marks an unavailable item for the checkpoint on successful completion. Exit successfully after writing `{"op":"done","skipped":0}`. Only `script-broker` downloads files and streams them to trusted ingest. Stdout is a control channel. Stderr is discarded. Dry runs perform discovery only.

Policies take exact HTTPS hosts and path prefixes for `pages` and `downloads`. `/` means the root page only. These route sets cannot overlap. Every request and redirect consumes the same bounded budget. Downloads use one total byte budget per run. A failed run discards its observations and leaves the checkpoint intact.

## Secretline switch

Upload `backend/examples/secretline_passive.py` and approve its policy. The adapter discovers public listing items and supports direct Pixeldrain downloads. Gated entries, paid entries, and unsupported mirror types are skipped. A useful starting policy is:

```json
{
  "pages": {"secretline.top": ["/", "/file"]},
  "downloads": {"pixeldrain.com": ["/api/file"]},
  "session_hosts": ["secretline.top"]
}
```

Compare the adapter and legacy collector against the same authorized passive fixtures before switching. After sign-off, pause the old source and confirm its queue and active runs are drained. `POST /api/v1/collector-scripts/sources/{source_id}/switch` with `{"version_id":"…"}` preserves the source ID, schedule, label, and checkpoint. Dry-run, then enable it after approval. To roll back, pause and drain again, then call `POST /api/v1/collector-scripts/sources/{source_id}/rollback` as an administrator. Rollback restores the original kind, config, and checkpoint. The dedicated collector stays available during this transition.
