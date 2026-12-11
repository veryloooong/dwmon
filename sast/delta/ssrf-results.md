# Delta SSRF / Outbound-Request Control Review

- Baseline: `daf1257` (full SAST 2026-12-04, 35 findings, all fixed/accepted)
- Head: `7bef1b7` on `main` (64 commits, 137 files)
- Scope: outbound-request control only — `script_runtime/`, `collectors/scripted.py`, `services/script_cookies.py`, `services/telegram_sessions.py`, `collectors/telegram_channel.py`, `security/ssrf.py`, `publishers/sinks.py`, `services/hibp_service.py`, `services/retention_service.py`, `docker-compose.yml`, `frontend/nginx.conf`
- Method: static review only. No live testing, no `docker exec`, no network calls. `.env`, `tg.session`, and cookie jars were not read.
- Prior findings #6 (`web_bs4` URL), #8 (`secretline` `base_url`), #9 (webhook URL), #10 (`secretline` mirrors) are not restated unless the delta changed them.

**Summary: 0 Critical, 0 High, 0 Medium, 5 Low.** The new scripted-collector egress path is the strongest outbound control in the codebase and is not exploitable as written. The findings below are hardening gaps and one genuine (environment-dependent) guard incompleteness.

---

### D1 `security/ssrf.py` treats the CGNAT shared-address range `100.64.0.0/10` as public

- Severity: Low · Confidence: high (code), medium (exploitability) · Status: incomplete fix of #6 / #8 / #9
- Location: `backend/app/security/ssrf.py:13-22` (guard), exercised at `backend/app/security/ssrf.py:61-66`, `:84-97`, `:141-146`
- Evidence:

```python
def _is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw)
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )
```

`ipaddress` does **not** list `100.64.0.0/10` in `IPv4Address._private_networks`; the range is excluded only from `is_global`. Verified locally:

```
100.64.0.1   is_global=False  is_private=False  is_loopback=False
             is_link_local=False  is_multicast=False  is_reserved=False  is_unspecified=False
100.100.100.200  (same)
```

`_is_public_ip` therefore returns `True` for the whole CGNAT range. The script broker uses the correct predicate at `backend/app/script_runtime/broker.py:34` (`not ip.is_global or ...`), so the two guards disagree — the broker is right, `ssrf.py` is not.

- Attack path: an Admin (the only principal who can set these values) sets any of
  - `web_bs4` `config.base_url` → `backend/app/api/pipeline_routers.py:109-111`, fetched at `backend/app/collectors/web_bs4.py:23`
  - `rest_api` `config.url` → `backend/app/collectors/rest_api.py:30-33`, fetched at `:71`
  - `output_settings.webhook_url` → `backend/app/api/schemas.py:214-221`, posted at `backend/app/publishers/sinks.py:43`

  to `http://100.100.100.200/latest/meta-data/` (or any hostname resolving into `100.64.0.0/10`). `validate_outbound_url_syntax` passes, `resolve_pinned_host` pins the CGNAT address, and `PinnedAsyncNetworkBackend.connect_tcp` connects to it.

- Impact: reachability of CGNAT-routed internal services. Concretely, Alibaba Cloud serves instance metadata at `100.100.100.200`, so on that provider this is a full metadata/credential read-back into `findings` for `web_bs4`/`rest_api` (response body is stored and rendered). On AWS (this host, IMDS at `169.254.169.254`) the range is unroutable, so impact is limited to any internal service an operator happens to have placed in `100.64.0.0/10`. Docker bridge (`172.16.0.0/12`), loopback, link-local and RFC1918 remain blocked.

- Remediation: use `is_global` in `_is_public_ip`, matching the broker:

```python
def _is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw)
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_link_local)
```

  and add a parametrised case for `100.64.0.1` / `100.100.100.200` to `backend/tests/unit/test_ssrf.py:11-28`.

---

### D2 `rest_api` — the Secretline successor — accepts plain `http://` and passes no host allowlist

- Severity: Low · Confidence: high · Status: incomplete fix of #8
- Location: `backend/app/collectors/rest_api.py:30-33`, `:71`; `backend/app/api/pipeline_routers.py:373-379`
- Evidence:

```python
# rest_api.py:30-33
@field_validator("url")
def validate_url(cls, value: str) -> str:
    return validate_outbound_url_syntax(value)      # no require_https, no allowed_hosts
```

The #8 remediation recorded in `sast/TRACKER.md:46` is "`ssrf.py` HTTPS + host allowlist, explicit `HTTPSHandler`-only opener with validating redirect handler" — that was implemented in `backend/app/collectors/custom/secretline.py`, which commit `f028de0` deleted. The replacement collector carries over the IP-pinning (the property that actually prevents internal reachability) but not the HTTPS-only or host-allowlist hardening.

- Attack path: an Admin creates a `rest_api` source with `url: "http://..."`. `validate_outbound_url_syntax` permits `http`, `_BLOCKED_HOSTNAMES`/`_BLOCKED_SUFFIXES` still apply, and the connection is IP-pinned, so internal addresses remain unreachable. The residual exposure is that credential-bearing leak data is fetched over cleartext HTTP to a public host, and the `allowed_hosts` parameter of `validate_outbound_url_syntax` / `resolve_pinned_host` / `make_pinned_async_client` is dead code — no call site in the repo ever passes it.

- Impact: no internal-service reachability. Downgrade of a documented control; cleartext egress of source data.

- Remediation: `validate_outbound_url_syntax(value, require_https=True)` at `rest_api.py:33` and `:71` (or accept HTTP only behind an explicit per-source opt-in). Same for `web_bs4.py:23` if the operator has no HTTP-only sources.

---

### D3 `script-broker` joins the default bridge network: it can reach PostgreSQL, Redis and the API while holding the plaintext cookie jar

- Severity: Low · Confidence: high · Status: new
- Location: `docker-compose.yml:128-149` (service has no `networks:` key); `backend/app/script_runtime/runner.py:228-248`; `backend/app/script_runtime/broker.py:86-156`
- Evidence:

```yaml
# docker-compose.yml:128-149 — no `networks:` key anywhere in the service
  script-broker:
    ...
    volumes:
      - ./secrets:/run/dwmon-secrets:ro
```

- Attack path: the broker is the single process that (a) parses untrusted JSON frames from the sandbox, (b) parses untrusted redirect `Location` headers from third-party servers, and (c) reads the plaintext third-party session-cookie jar. It needs none of `postgres:5432`, `redis:6379`, or `api:8000`. Any broker-level defect (frame parsing, `http.client`/`ssl` handling, a pydantic/`ipaddress` edge case) converts directly into cookie-jar disclosure plus direct TCP access to the credential database, bypassing the SSRF guard entirely.

- Impact: not reachable from the sandbox (which is `network_mode: "none"`, `docker-compose.yml:116`) and not reachable from the broker's own fetch path (HTTPS + public-IP pin). This is a blast-radius / defence-in-depth gap, not a live exploit.

- Remediation: attach the broker to a dedicated network that no other service joins, e.g.

```yaml
  script-broker:
    networks: [script_egress]
networks:
  script_egress:
```

  Docker bridge networks still provide internet egress, so the fetch path is unaffected; `script_runner_sock` / `script_sandbox_sock` remain the control plane.

---

### D4 API is published on `0.0.0.0:8000` in addition to the nginx path, leaving `FORWARDED_ALLOW_IPS` as the sole control on the login-throttle key

- Severity: Low · Confidence: medium · Status: new (control added in the delta; bypass path pre-existing)
- Location: `docker-compose.yml:43`, `docker-compose.yml:54-55`; `frontend/nginx.conf:15-16`; `backend/app/api/routers.py:158`
- Evidence:

```yaml
# docker-compose.yml:43
      FORWARDED_ALLOW_IPS: ${DWMON_UI_PROXY_IP:-172.30.253.2}
# docker-compose.yml:54-55
    ports:
      - "8000:8000"          # no 127.0.0.1: prefix
```

```python
# backend/app/api/routers.py:158
client_ip = request.client.host if request.client is not None else "unknown"
```

- Attack path: any host that can reach TCP 8000 talks to uvicorn directly and skips nginx entirely (no XFF overwrite, no `proxy_buffering off`, no `proxy_read_timeout`). This is **not** currently a throttle bypass: a direct peer's address is not `172.30.253.2`, so uvicorn 0.55's `ProxyHeadersMiddleware` ignores any client-supplied `X-Forwarded-For`, and `request.client.host` is the real peer. The risk is that the whole control rests on one operator-tunable variable with no assertion or test: `uvicorn 0.55`'s `_TrustedHosts` treats `*` as "always trust" and accepts CIDRs (`backend/.venv/.../uvicorn/middleware/proxy_headers.py:105-145`), so setting `DWMON_UI_PROXY_IP` to `*` or to a range containing the Docker gateway would make `request.client.host` fully attacker-controlled — bypassing the 30/min-per-IP login throttle (`backend/app/services/login_rate_limiter.py:7-45`) and growing the Redis throttle keyspace without bound.

- Impact: currently none (default config is safe). Under a widened `DWMON_UI_PROXY_IP`, unauthenticated login brute-force with unlimited spoofed source IPs.

- Remediation: bind the published port to loopback (`ports: - "127.0.0.1:8000:8000"`) or drop it and rely on nginx. Add a startup assertion (or a compose-level test) that `FORWARDED_ALLOW_IPS` contains no `*` and no `/`.

---

### D5 Scripted-collector cookie jar is global and host-keyed; the `session_hosts` that decide which stored cookie is attached are authored by the script uploader, not the cookie owner

- Severity: Low · Confidence: medium · Status: new
- Location: `backend/app/script_runtime/broker.py:68`, `:115-116`; `backend/app/services/script_cookies.py:99-105`; `backend/app/api/script_routers.py:117-144`
- Evidence:

```python
# broker.py:68 — the ONLY filter between the jar and the wire
self.cookies = {host: value for host, value in (cookies or {}).items() if host in policy.session_hosts}
# broker.py:115-116
if html_only and host in self.cookies:
    headers["Cookie"] = self.cookies[host]
```

```python
# script_routers.py:141 — the approval audit diff records only the digest
_audit(session, user, "collector_script.approve", version_id, sha256=body.sha256)
```

- Attack path: Admin A stores a session cookie for `forum.example` via `PUT /api/v1/script-cookies/forum.example`. Admin B (or A later) uploads a draft whose `FetchPolicy` contains `pages: {"forum.example": ["/"]}` and `session_hosts: ["forum.example"]`; a second Admin approves it. There is no per-source or per-admin scoping of the jar, no check that the cookie host was ever bound to that source, and `session_hosts` is not in the approval audit diff. The broker then attaches the cookie to every `page` fetch for that host.

  **Answering the review question directly: cookies cannot be sent to an attacker-influenced host.** Attachment requires all three of: (1) exact host equality with a `policy.pages` key, (2) membership in `policy.session_hosts` (which `FetchPolicy.separate_routes` at `backend/app/script_runtime/protocol.py:81-82` constrains to a subset of `policy.pages`), and (3) `_public_addresses` pinning at `backend/app/script_runtime/broker.py:106`. Redirect hops recompute `host` after re-authorisation (`broker.py:97-98`), so a redirect cannot move a cookie to a different host.

- Impact: the cookie **value** is never returned to the script — only the response body is (`runner.py:89`). Direct cookie theft is therefore not possible. The residual exposure is that authenticated content from `forum.example` is fetched on behalf of a script the cookie-storing Admin never reviewed, and that a domain which lapses or is taken over turns the stored cookie into an attacker-controlled credential with no revocation path other than `DELETE /script-cookies/{host}`.

- Remediation: record `policy.session_hosts` in the `collector_script.approve` audit diff so the reviewer sees which stored cookies the script will use; optionally require the cookie host to be listed on the source's config before the broker will attach it.

---

## Checked and clean

- **`script_runtime/broker.py` egress policy** — `authorized_url` (`:13-23`) enforces HTTPS-only, no userinfo, no port, no fragment, `netloc == hostname` (rejects uppercase and IP-literal tricks), and exact-match host against the approved route map. `checked_path` (`protocol.py:19-27`) rejects `//`, `\`, residual `%`, whitespace, control chars, and any `.`/`..` segment, and `authorized_url:21` additionally requires the decoded path to equal the raw path (so no percent-encoding survives at all). `within` (`protocol.py:30-31`) is a segment-boundary prefix match. `urlsplit`'s ASCII-newline stripping bypass is closed by the `ord(ch) < 32` check on the raw URL at `:14` before `urlsplit` runs. No request-line/header injection is possible via `parsed.query` (`:110-111`) because the whole URL was already screened for whitespace and control characters.
- **DNS rebinding in the broker** — `_public_addresses` (`:26-36`) validates **every** address returned by `getaddrinfo` (not just the chosen one), unwraps IPv4-mapped IPv6 before classifying, and rejects non-global/multicast/reserved/link-local. `_PinnedHTTPS.connect` (`:44-46`) dials the pinned IP with SNI and `Host` on the original hostname, so there is no second lookup between validation and connect. TLS verification is `ssl.create_default_context()` (hostname + chain check enabled).
- **Broker redirects** — re-authorised and re-pinned on every hop (`:89-129`), capped at 4 requests, with the cookie re-derived from the *new* host each hop.
- **Broker budgets** — `max_requests` ≤ 10 000, `max_download_mb` ≤ 100 GiB, `timeout_seconds` ≤ 21 600, per-host 1 req/s, page body ≤ 4 MiB, `Content-Length` pre-check plus a hard `read1` size clamp on downloads (`:139-153`). Single-slot broker (`runner.py:165-167`) means only one script's budget is live at a time.
- **`script-sandbox` containment** — `network_mode: "none"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 32`, `mem_limit: 512m`, tmpfs `/tmp` `noexec,nosuid` (`docker-compose.yml:111-126`); runs as uid/gid 10001 with a non-root check at `sandbox.py:123-124`; script launched with `-I -S -B`, `env={}`, `cwd=<tmpdir>`, `stderr=DEVNULL` (`sandbox.py:72-84`). The sandbox mounts neither `./secrets` nor `script_runner_sock`.
- **Legacy `bwrap` path** (`runner.py:130-161`) — not wired in compose (`backend/script-broker.Dockerfile:17` uses `--sandbox-socket`); `--unshare-all` includes `--unshare-net`, so even if invoked it has no network.
- **`script_runtime` protocol parsing** — frame size cap 6 MiB, `ITEM_ID` regex, `MAX_ITEMS`, `seen_ids` ≤ 2000, `timeout_seconds` in `(0, 600]`, `done.skipped` integer range check, message-count cap, and script digest re-verification at `runner.py:171`. Every op other than `page`/`item`/`skip`/`done` raises (`runner.py:111-112`).
- **`security/ssrf.py` connection-layer pinning** — `PinnedAsyncNetworkBackend.connect_tcp` (`:138-153`) re-resolves and validates at connect time and passes the pinned IP to the inner backend, closing the TOCTOU window. `connect_unix_socket` raises (`:155-161`). `make_pinned_async_client` (`:171-180`) sets `follow_redirects=False`, so `web_bs4`, `rest_api`, and the webhook publisher never follow a redirect.
- **No proxy-environment bypass in the pinned client** — `make_pinned_async_client` passes an explicit `transport=`, and httpx 0.29 sets `allow_env_proxies = trust_env and transport is None` (`httpx/_client.py:1399`), so `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` are **not** honoured and `connect_tcp` always sees the origin host. The broker uses `http.client` + `socket.create_connection` directly (`broker.py:45`) and has no proxy support at all.
- **`allowed_hosts` is dead code** — no call site in the repo passes it, so no collector or webhook has a host allowlist. Acceptable because every destination is admin-configured and connection-layer IP pinning is the containment.
- **Write-time vs. read-time URL validation** — every URL is re-validated on the read path, not just at write time: `web_bs4` at `web_bs4.py:23` (per page URL, after `urlencode` composition), `rest_api` at `rest_api.py:71`, webhook at `sinks.py:43`, `FetchPolicy` at `scripted.py:77` and again at `runner.py:178`. A legacy or DB-tampered value cannot bypass the guard.
- **Cookie hot-reload path** — `load_broker_cookies` (`runner.py:228-248`) re-reads `DWMON_COOKIES_FILE` / `CREDENTIALS_DIRECTORY/readonly-cookies` per job, caps the file at 64 KiB, requires string keys and printable-ASCII values, and calls `SystemExit` on any malformation (surfaced as a clean failure at `runner.py:184-185`). It does **not** re-run `normalize_cookie_host` on keys, but the exact-match filter at `broker.py:68` makes a malformed key fail closed. Cookies are attached only to `page` ops, never to `download` ops (`broker.py:115`).
- **`script_cookies.py` write path** — host regex requires a dotted lowercase public domain (no IP literals, no ports, no wildcards) (`:11`, `:16-20`); value must be printable ASCII with no CR/LF, ≤ 16 KiB (`:23-35`); total file ≤ 64 KiB; atomic `mkstemp` + `fsync` + `os.replace` at `0600` (`:67-90`); the API returns only `host`, `cookie_length`, `updated_at` (`pipeline_routers.py:840-843`) and the 422 handler strips `input` (`main.py:57-64`), so there is no read-back path.
- **`hibp_service.py` / `enrichers/hibp.py`** — constant `BASE_URL` (`hibp.py:14`), only the first 5 uppercase SHA-1 hex characters of the plaintext leave the process (`:22-24`), `Add-Padding: true` (`:25`), `follow_redirects` defaults to False. No attacker-influenced component in the URL. `_retry_after` (`hibp_service.py:12-21`) bounds the `Retry-After` header parse.
- **`services/retention_service.py`** — no outbound requests. `purge_expired` (`:80-100`) unlinks `Artifact.storage_path` only when no un-purged row references it; the path is generated exclusively by `retain_if_small` under `settings.artifact_dir` (`:51-57`) and the filename is `<uuid12>_<sha16>_<sanitised>.enc`. No URL-derived component. (Path-containment risk from a tampered DB row is pre-existing and owner-accepted — `sast/TRACKER.md:25`.)
- **`services/telegram_sessions.py` and `collectors/telegram_channel.py`** — no new HTTP endpoints and no proxy support. `TelegramClient(session_path, api_id, api_hash)` is constructed without a `proxy` argument (`telegram_sessions.py:121-123`, `telegram_channel.py:222-225`), so `client._proxy` is `None`; `_open_parallel_sender` (`telegram_channel.py:539-553`) forwards `proxy=client._proxy` and dials `dc.ip_address`/`dc.port` from Telegram's own `GetConfig` response, which is the standard MTProto DC-migration path. `dc_id` in `_download_parallel` is an integer from the document and is resolved only against Telethon's known DC table. The `MIRROR_RETRY` / `SKIP_NO_MIRRORS` progress codes (`domain/run_logs.py:25`, `:28`) are now unreferenced enum entries — the Secretline mirror downloaders that #10 covered were deleted in `f028de0`, so that attack surface no longer exists.
- **`docker-compose.yml` port/network delta** — `script-sandbox` and `script-broker` publish no ports. `ui` is on `ui_proxy` only; `api` is on `default` + `ui_proxy` (`.3`); `ui` is `.2`; the `/29` reserves both addresses (`docker-compose.yml:164-168`). Workers, scheduler, postgres, redis and the broker are not attached to `ui_proxy`, so nothing outside nginx and the API can source traffic from the trusted XFF address.
- **`frontend/nginx.conf` delta** — `X-Forwarded-For` is **overwritten** with `$remote_addr` rather than appended (`:16`), which removes the classic XFF-append spoofing vector against the login throttle. `set $api_upstream http://api:8000; proxy_pass $api_upstream;` (`:11-12`) with `resolver 127.0.0.11` is not client-influenced and still passes the original request URI. nginx's URI normalisation happens before `location /api/` matching, so `/api/../` cannot escape the API prefix.
- **uvicorn proxy-header trust** — `backend/Dockerfile:24` passes no `--proxy-headers` / `--forwarded-allow-ips` flag, but uvicorn 0.55 reads `FORWARDED_ALLOW_IPS` from the environment (`uvicorn/config.py:361-362`) and `ProxyHeadersMiddleware` is installed unconditionally (`uvicorn/config.py:543`). With the compose default `172.30.253.2`, `get_trusted_client_address` returns the single nginx-supplied client IP. Verified by reading `uvicorn/middleware/proxy_headers.py:60-200` — `unverified` only as to the exact uvicorn version resolved by `uv sync` inside the image (the local venv has 0.55.0).
- **No new outbound call site bypasses the pinned client** — a repo-wide grep for `httpx.`, `AsyncClient`, `http.client`, `urlopen`, `requests.`, `aiohttp`, `socket.create_connection`, and `getaddrinfo` under `backend/app` returns only: `security/ssrf.py` (the guard), `script_runtime/broker.py` (its own pinned implementation), `collectors/web_bs4.py:23-31`, `collectors/rest_api.py:71-80`, `publishers/sinks.py:43-50` (all guarded), and `enrichers/hibp.py:30` (constant URL). The `httpx.AsyncClient` injected-client branches at `web_bs4.py:24-27`, `sinks.py:44-47`, and `hibp.py:27-28` are test seams; production constructs all three with no argument (`workers/tasks.py:147`, `api/pipeline_routers.py:269`, `api/pipeline_routers.py:289`).
- **No new SSRF-reachable sink for non-admin principals** — `manual_upload` performs no outbound request (`collectors/manual_upload.py` is BeautifulSoup-only); `PATCH /settings` (`api/routers.py:622-624`) and `POST/PATCH /sources` (`api/pipeline_routers.py:384-400`) are all Admin + `admin`-scope gated; `POST /collector-scripts` is Admin-session-only with API keys rejected (`api/script_routers.py:33-36`).

## Unverified

- Exact `ipaddress` behaviour of `python:3.12-slim` (the broker/sandbox/base image) for `100.64.0.0/10` and `2002::/16`. Verified on CPython 3.14 locally; the IPv4 `_private_networks` list has been stable across 3.9–3.14, so D1 is expected to reproduce, but it was not executed on 3.12.
- Whether the host has any service in `100.64.0.0/10` (D1 impact) — host firewall/ingress and the container's real routing table were not inspected.
- Host-side ownership/permissions of `./secrets`, `./sessions`, and `./data/script-broker-scratch` before container start (`architecture-delta.md` §9).
- Exact uvicorn version resolved by `uv sync` in the image (D4) — read from the local `.venv` (0.55.0), not from the built image.
