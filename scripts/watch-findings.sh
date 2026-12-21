#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${REPO_DIR}/docker-compose.yml"

COLOR_FLAG="--no-color"
if [ -t 1 ]; then
  COLOR_FLAG="--color"
fi

exec docker compose -f "${COMPOSE_FILE}" exec -T api python -u - "${COLOR_FLAG}" "$@" <<'PY'
import argparse
import json
import os
import signal
import sys
from datetime import UTC, datetime

import redis

FINDINGS_STREAM = "dwmon:events:findings"
RUNS_STREAM = "dwmon:events:runs"

SEV_COLORS = {
    "p1_confirmed": "\033[1;31m",
    "p1_candidate": "\033[31m",
    "p2": "\033[33m",
    "p3": "\033[36m",
    "info": "\033[2m",
}
RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="watch-findings.sh",
        description="Tail redacted findings from dwmon Redis Streams.",
    )
    p.add_argument("--tail", type=int, default=10, help="Show last N findings before following (default: 10)")
    p.add_argument("--runs", action="store_true", help="Also display run completion summary events")
    p.add_argument("--json", action="store_true", dest="as_json", help="Print raw JSON lines")
    p.add_argument("--no-follow", action="store_true", help="Exit after printing --tail entries")
    p.add_argument("--color", dest="color", action="store_true")
    p.add_argument("--no-color", dest="color", action="store_false")
    p.set_defaults(color=False)
    return p.parse_args()


def fmt_ts(raw: str | None) -> str:
    if not raw:
        return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    return str(raw)[:19].replace("T", " ")


def extract_finding(payload: dict) -> tuple[str, str, str, str, str, str]:
    # dwmon v1.0 schema
    if isinstance(payload.get("finding"), dict):
        f = payload["finding"]
        return (
            fmt_ts(f.get("retrieved_at") or payload.get("timestamp")),
            str(f.get("severity") or "info"),
            str(f.get("username") or "-"),
            str(f.get("domain") or "-"),
            str(f.get("password_masked") or "-"),
            str(f.get("source_label") or "-"),
        )
    # ECS schema
    if isinstance(payload.get("dwmon"), dict):
        d = payload["dwmon"]
        return (
            fmt_ts(payload.get("@timestamp")),
            str(d.get("severity") or "info"),
            str((payload.get("user") or {}).get("name") or "-"),
            str((payload.get("url") or {}).get("domain") or "-"),
            str(d.get("password_masked") or "-"),
            str(d.get("source_label") or "-"),
        )
    # OCSF / generic fallback
    return (
        fmt_ts(payload.get("time") or payload.get("timestamp")),
        str(payload.get("severity") or "info"),
        str(payload.get("username") or "-"),
        str(payload.get("domain") or "-"),
        str(payload.get("password_masked") or "-"),
        str(payload.get("source_label") or payload.get("event_type") or "-"),
    )


def render(stream: str, msg_id: str, fields: dict[str, str], args: argparse.Namespace) -> None:
    raw_payload = fields.get("payload", "{}")
    if args.as_json:
        print(raw_payload, flush=True)
        return
    try:
        payload = json.loads(raw_payload)
    except json.JSONDecodeError:
        print(f"[{stream} {msg_id}] {raw_payload}", flush=True)
        return

    if stream == RUNS_STREAM:
        ts = fmt_ts(payload.get("timestamp"))
        src = payload.get("source_name") or "-"
        status = payload.get("status") or "-"
        metrics = payload.get("metrics") or {}
        new_rows = metrics.get("new_rows", 0)
        dupes = metrics.get("dupes", 0)
        line = f"{ts}  [RUN] {src} status={status} new={new_rows} dupes={dupes}"
        print(f"{DIM}{line}{RESET}" if args.color else line, flush=True)
        return

    ts, sev, user, domain, pw, src = extract_finding(payload)
    sev_label = sev.upper().ljust(12)
    if args.color:
        col = SEV_COLORS.get(sev, "")
        print(f"{DIM}{ts}{RESET}  {col}{sev_label}{RESET}  {BOLD}{user}{RESET}  @ {domain}  pw={pw}  ({src})", flush=True)
    else:
        print(f"{ts}  {sev_label}  {user}  @ {domain}  pw={pw}  ({src})", flush=True)


def main() -> int:
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    args = parse_args()

    url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
    client = redis.Redis.from_url(url, decode_responses=True)

    last_finding_id = "$"
    if args.tail > 0:
        recent = list(reversed(client.xrevrange(FINDINGS_STREAM, count=args.tail)))
        for msg_id, fields in recent:
            render(FINDINGS_STREAM, msg_id, fields, args)
            last_finding_id = msg_id

    if args.no_follow:
        return 0

    streams: dict[str, str] = {FINDINGS_STREAM: last_finding_id}
    if args.runs:
        streams[RUNS_STREAM] = "$"

    if not args.as_json:
        target = ", ".join(streams.keys())
        msg = f"--- watching {target} (Ctrl+C to stop) ---"
        print(f"{DIM}{msg}{RESET}" if args.color else msg, file=sys.stderr, flush=True)

    while True:
        batch = client.xread(streams, block=5000, count=50)
        for stream, entries in batch:
            for msg_id, fields in entries:
                render(stream, msg_id, fields, args)
                streams[stream] = msg_id


if __name__ == "__main__":
    raise SystemExit(main())
PY
