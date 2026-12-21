#!/usr/bin/env python3
"""Local HTTP webhook receiver for testing dwmon SIEM webhook delivery (requires DWMON_DEBUG=1)."""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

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


def detect_docker_gateway(network: str = "dwmon_default") -> str | None:
    try:
        out = subprocess.check_output(
            ["docker", "network", "inspect", network, "--format", "{{(index .IPAM.Config 0).Gateway}}"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        return out or None
    except Exception:
        return None


def fmt_ts(raw: Any) -> str:
    if not raw:
        return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    return str(raw)[:19].replace("T", " ")


def format_event(payload: dict[str, Any], *, color: bool) -> str:
    # dwmon run summary
    if payload.get("event_type") == "dwmon.run.completed":
        ts = fmt_ts(payload.get("timestamp"))
        src = payload.get("source_name") or "-"
        status = payload.get("status") or "-"
        metrics = payload.get("metrics") or {}
        line = f"{ts}  [RUN] {src} status={status} new={metrics.get('new_rows', 0)} dupes={metrics.get('dupes', 0)}"
        return f"{DIM}{line}{RESET}" if color else line

    # dwmon v1.0 finding
    if isinstance(payload.get("finding"), dict):
        f = payload["finding"]
        ts = fmt_ts(f.get("retrieved_at") or payload.get("timestamp"))
        sev = str(f.get("severity") or "info")
        user = str(f.get("username") or "-")
        domain = str(f.get("domain") or "-")
        pw = str(f.get("password_masked") or "-")
        src = str(f.get("source_label") or "-")
    # ECS finding
    elif isinstance(payload.get("dwmon"), dict):
        d = payload["dwmon"]
        ts = fmt_ts(payload.get("@timestamp"))
        sev = str(d.get("severity") or "info")
        user = str((payload.get("user") or {}).get("name") or "-")
        domain = str((payload.get("url") or {}).get("domain") or "-")
        pw = str(d.get("password_masked") or "-")
        src = str(d.get("source_label") or "-")
    else:
        return json.dumps(payload, ensure_ascii=False)

    sev_label = sev.upper().ljust(12)
    if color:
        col = SEV_COLORS.get(sev, "")
        return f"{DIM}{ts}{RESET}  {col}{sev_label}{RESET}  {BOLD}{user}{RESET}  @ {domain}  pw={pw}  ({src})"
    return f"{ts}  {sev_label}  {user}  @ {domain}  pw={pw}  ({src})"


def make_handler(*, as_json: bool, color: bool, log_path: Path | None) -> type[BaseHTTPRequestHandler]:
    class WebhookHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"invalid json"}\n')
                return

            if log_path is not None:
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

            if as_json or not isinstance(payload, dict):
                print(json.dumps(payload, ensure_ascii=False), flush=True)
            else:
                print(format_event(payload, color=color), flush=True)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}\n')

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ready"}\n')

    return WebhookHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Local HTTP webhook receiver for dwmon (DWMON_DEBUG=1).")
    parser.add_argument("--bind", default=None, help="Bind IP (default: auto-detect dwmon_default Docker bridge gateway)")
    parser.add_argument("--port", type=int, default=9000, help="Port to listen on (default: 9000)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print raw JSON lines")
    parser.add_argument("--log", type=Path, default=None, help="Optional JSONL file to append received events")
    args = parser.parse_args()

    gateway = detect_docker_gateway()
    bind_host = args.bind or gateway or "0.0.0.0"
    display_host = gateway or ("127.0.0.1" if bind_host == "0.0.0.0" else bind_host)
    color = sys.stdout.isatty()

    server = ThreadingHTTPServer((bind_host, args.port), make_handler(as_json=args.as_json, color=color, log_path=args.log))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    print(f"Listening on http://{bind_host}:{args.port}", file=sys.stderr, flush=True)
    print(f"Paste into dwmon Settings -> Webhook URL:  http://{display_host}:{args.port}/events", file=sys.stderr, flush=True)
    print("Waiting for webhook events (Ctrl+C to stop)...", file=sys.stderr, flush=True)

    try:
        server.serve_forever()
    except SystemExit:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
