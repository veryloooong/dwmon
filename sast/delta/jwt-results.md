# Delta audit — JWT, session and authentication

Scope: `git diff daf1257..HEAD` (audit baseline 2026-12-04 → HEAD 2026-12-11). Static review only.
Known findings from the December audit are in `sast/TRACKER.md`; none are restated here except where the delta is a regression or an incomplete fix.

## D-JWT-01 Login throttle keying — **withdrawn as written; verified correct on the dev setup**

- Severity: Informational · Confidence: high · Status: withdrawn (original claim not reproducible)
- Location: `backend/app/api/routers.py:158-167`, `backend/app/services/login_rate_limiter.py:37-47`, `backend/Dockerfile:25`, `docker-compose.yml:43`, `frontend/nginx.conf:15-16`
- Original claim: uvicorn installs its proxy-header middleware only with `--proxy-headers`, so `FORWARDED_ALLOW_IPS` is inert and `request.client.host` is the nginx container address for every browser request, collapsing both buckets into one global limit.
- Why it is wrong: uvicorn **0.56.0** in the API image defaults `proxy_headers=True`, and `Config.__init__` resolves `forwarded_allow_ips` from `os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1,::1")`. The container has `FORWARDED_ALLOW_IPS=172.30.253.2` (the nginx address), so `load()` wraps the app in `ProxyHeadersMiddleware(trusted_hosts=["172.30.253.2"])`. Verified in the running container: PID 1 is `uvicorn app.main:app --host 0.0.0.0 --port 8000` with no proxy flags, `proxy_headers` default `True`, `forwarded_allow_ips` default `None` resolved from the environment.
- Live verification, 2026-12-11, three failed sign-ins with synthetic usernames, throttle keys read from Redis:
  | Request | ip key | pair key |
  |---|---|---|
  | `POST http://localhost:3000/api/v1/auth/login` (through nginx) | `sha256("172.30.253.1")` — the host's bridge address, i.e. nginx's `$remote_addr`, **not** the nginx container IP | `sha256("172.30.253.1\0sec-d09-a")` |
  | same, with `X-Forwarded-For: 203.0.113.9` | no new ip key (same bucket, count 1 → 2) | `sha256("172.30.253.1\0sec-d09-b")` |
  | `POST http://localhost:8000/api/v1/auth/login` (direct), with `X-Forwarded-For: 203.0.113.9` | `sha256("172.19.0.1")` — `dwmon_default` gateway; spoofed header ignored | `sha256("172.19.0.1\0sec-d09-c")` |
  So the limiter keys on the real client address through the proxy, nginx overwrites any client-supplied `X-Forwarded-For` with `$remote_addr`, and the direct port ignores forwarded headers because its peer is not in the trusted list.
- What remains valid, at informational weight:
  - The throttle is configuration-dependent. Dropping `FORWARDED_ALLOW_IPS` from `docker-compose.yml:43`, or disabling `proxy_headers`, reverts uvicorn to `127.0.0.1,::1` and the original global-bucket behaviour returns. Worth a comment on the compose key and a startup assertion that the trusted proxy is configured.
  - `POST /auth/login` counts every attempt including successful ones (`routers.py:160` runs before `authenticate`).
  - Host-originated traffic to the published `:8000` port shares the `172.19.0.1` bucket and bypasses nginx.
  - Failed and throttled attempts are still unaudited — see D-JWT-04.
- Remediation: none required for the keying. Optionally stop counting successful logins, add a startup check that `FORWARDED_ALLOW_IPS` is set, and unpublish `:8000` if the proxy path is the only intended entry point.

## D-JWT-02 Deactivating and reactivating a user resurrects every JWT previously issued to that account

- Severity: Medium · Confidence: high · Status: residual of #18
- Location: `backend/app/services/auth_service.py:49-56`, `backend/app/api/routers.py:313-360`, `backend/app/repositories/jwt.py:16-21`
- Evidence:
  ```python
  # auth_service.py:49-56
  if role is not None:
      user.role = role.value
  if active is not None:
      user.active = active
  if password:
      user.password_hash = self._hasher.hash(password)
      user.jwt_version = uuid4()
  ```
- Attack path: an administrator deactivates a compromised account (`PATCH /api/v1/users/{id}` with `active=false`). `get_active_user` rejects the account's tokens because of `User.active.is_(True)`, so the tokens appear dead. When the account is later reactivated — after the incident is considered closed, or by a different operator — `jwt_version` is unchanged, so every token issued before the deactivation is accepted again. A token captured during the compromise window regains full access without re-authentication.
- Impact: the revocation guarantee of #18 does not survive the deactivate/reactivate cycle; an attacker holding a stolen token regains access silently.
- Remediation: rotate `user.jwt_version = uuid4()` in `update_user` whenever `active` or `role` changes (at minimum on any transition to or from inactive), so reactivation forces re-authentication. One line in the shared service covers both the admin route and any other caller.

## D-JWT-03 The SSE run-log stream never revalidates API-key callers, so a revoked key keeps streaming

- Severity: Medium · Confidence: high · Status: new
- Location: `backend/app/api/pipeline_routers.py:673-686`, `backend/app/api/run_logs.py:39-54`
- Evidence:
  ```python
  # pipeline_routers.py:676,683
  _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST, scope=("findings:read", "admin"))),
  ...
  run_log_events(request.app.state.session_factory, run_id, jwt_claims=getattr(request.state, "jwt_claims", None)),
  ```
  ```python
  # run_logs.py:51-54
  if jwt_claims is not None:
      user = await get_active_jwt_user(session, UUID(jwt_claims.sub), jwt_claims)
      if user is None or user.role not in {Role.ADMIN.value, Role.ANALYST.value}:
          return
  ```
- Attack path: the endpoint accepts API keys carrying `findings:read` or `admin`. For those callers `request.state.jwt_claims` is `None`, so the mid-stream recheck block is skipped entirely. An API key that is revoked (`DELETE /api/v1/auth/api-keys/{key_id}`), expired, or belongs to a user who has been deactivated or demoted continues to receive collector log events until the run reaches a terminal state, which for a long Telegram sweep can be hours.
- Impact: revocation and deactivation do not terminate an in-flight log stream; collector log excerpts continue to flow to a principal that should no longer have them.
- Remediation: pass the API-key identity and scopes into `run_log_events` and recheck them on the same poll cadence as the JWT path — re-resolve the key hash, `expires_at`, `user.active` and the required scope; close the stream when any check fails.

## D-JWT-04 Failed and throttled sign-in attempts leave no audit record

- Severity: Low · Confidence: high · Status: new
- Location: `backend/app/api/routers.py:151-184`
- Evidence: the success path writes `auth.login` (`routers.py:174-182`); the `401` path (`routers.py:169-170`) and the `429` path (`routers.py:163-167`) write nothing.
- Attack path: password guessing and credential stuffing against a known username produce only Redis counters that expire after 60 seconds. An operator reviewing `audit_events` after a suspected compromise sees no evidence of the attempts, no source address, and no indication that the throttle fired.
- Impact: detection blindness for authentication attacks; incident response cannot reconstruct who was targeted or from where.
- Remediation: write an audit event (or a structured security log) for each failed attempt and each throttled attempt, including the resolved client address and username, with a rate limit of its own to avoid audit-table flooding.

## D-JWT-05 `require_roles` no longer honours the `*` API-key scope, so legacy wildcard keys lose access silently

- Severity: Low · Confidence: high · Status: new (intended hardening, operational side effect)
- Location: `backend/app/api/deps.py:109-118`
- Evidence:
  ```python
  allowed_scopes = (scope,) if isinstance(scope, str) else tuple(scope or ())
  ...
  if not allowed_scopes or not any(s in api_key_scopes for s in allowed_scopes):
      raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient API key scope")
  ```
- Attack path: none. This closes the wildcard acceptance noted in #5, but any API key issued before the change with `scopes=["*"]` now receives `403` on every scoped route, with no migration or warning, and `GET /api/v1/auth/api-keys` still lists it as valid.
- Impact: silent breakage of existing integrations; operators may mistake it for an outage.
- Remediation: either reject `*` at creation with a clear message (already enforced by `ALLOWED_API_KEY_SCOPES` in `backend/app/services/auth_service.py:11-13`) and add a one-line note to the release notes, or flag legacy wildcard keys in the API-key list response so they can be rotated.

## Checked and clean

- `validate_jwt_secret` (`backend/app/security/auth.py:45-61`): hex-only, at least 32 bytes, with empirical-entropy, repetition and sequential-run rejection. No weak-secret path.
- Token issuance (`backend/app/security/auth.py:72-85`): unique `jti` per token, `ver` bound to `users.jwt_version`, HS256 with the validated secret, no `alg` from the token header (`algorithms=[self._algorithm]`).
- `decode_token` (`backend/app/security/auth.py:87-99`): signature verified before any claim is read; `token_digest` is the SHA-256 of the signed header+payload, which is stable and collision-resistant for practical purposes because `jti` is unique per token.
- Revocation lookup (`backend/app/repositories/jwt.py:16-21`): `User.jwt_version == jwt_version` renders as `IS NULL` for legacy rows, so tokens issued before the migration are rejected after the first password reset rather than matching every user.
- Logout (`backend/app/api/routers.py:192-209`): revokes only the presented digest, returns `403` for API-key callers, writes `auth.logout` only when a new revocation row is created, and commits once.
- Password reset (`backend/app/services/auth_service.py:53-55`): rotates `jwt_version`, invalidating every issued token for the account.
- Role changes are enforced from the database on every request (`backend/app/api/deps.py:112-113` reads `Role(user.role)`), so a stale `role` claim in an existing token grants nothing.
- Admin update serialization (`backend/app/api/routers.py:313-360`, `backend/app/repositories/sqlalchemy.py:33-36`): transaction-scoped `pg_advisory_xact_lock` held across the re-read of the acting admin, the target, and the last-active-admin count.
- Login throttle failure mode (`backend/app/api/routers.py:161-162`): a Redis error or a 2-second timeout returns `503` rather than falling open.
- Login throttle script (`backend/app/services/login_rate_limiter.py:12-32`): single atomic `EVAL`, check-then-increment, `PEXPIRE` set on first increment, `Retry-After` derived from `PTTL`.
- Frontend token handling (`frontend/src/api/client.ts:5`, `frontend/src/auth/AuthContext.tsx`): token in `localStorage`, removed on sign-out after the server logout call; no token in URL query strings.
