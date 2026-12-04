# JWT Analysis Results: dwmon

## Executive Summary

- Verification sites analyzed: **1** (`JwtTokenProvider.decode_token`, reached exclusively through the `get_current_user` FastAPI dependency)
- Vulnerable: **2**
- Likely Vulnerable: **1**
- Not Vulnerable: **3** (checks that passed)
- Needs Manual Review: **0**

| # | Finding | Severity | Classification |
|---|---|---|---|
| 1 | Publicly known default HS256 signing secret with no startup guard | **Critical** | Vulnerable |
| 2 | No token revocation; 8-hour tokens survive logout and password reset | **Medium** | Vulnerable |
| 3 | Signing secret validated by length only (16 chars, no entropy/default check) | **Low** | Likely Vulnerable |

The core cryptographic posture is otherwise sound: the verification call pins `algorithms=["HS256"]`, signature verification is enabled, `exp` is enforced, no attacker-controlled key material (`jwk`/`jku`/`x5u`/`kid`) is trusted, and authorization reads the role from the database rather than the token claim.

---

## Findings

### [VULNERABLE] Publicly known default HS256 signing secret allows full token forgery

- **File**: `backend/app/config.py` (line 13); `docker-compose.yml` (lines 40, 67, 87, 112); `backend/app/security/auth.py` (lines 41-46, 59-60); `backend/app/main.py` (line 32)
- **Endpoint / function**: `JwtTokenProvider.decode_token` → `get_current_user` (`backend/app/api/deps.py:49-78`) — every authenticated endpoint in `backend/app/api/routers.py` and `backend/app/api/pipeline_routers.py`
- **Vulnerability class**: Weak / hardcoded HMAC secret (known default value)
- **Issue**:
  The HS256 signing secret falls back to a fixed string that is committed to the repository in two independent places, and nothing prevents the application from starting with it:

  ```python
  # backend/app/config.py:13
  dwmon_jwt_secret: str = "dev-insecure-jwt-secret-change-in-prod-32b"
  ```

  ```yaml
  # docker-compose.yml:40 (repeated at 67, 87, 112)
  DWMON_JWT_SECRET: ${DWMON_JWT_SECRET:-dev-insecure-jwt-secret-change-in-prod-32b}
  ```

  The compose services also declare `env_file: - path: .env / required: false`, so a deployment with no `.env` and no exported `DWMON_JWT_SECRET` boots successfully. `JwtTokenProvider.__init__` only rejects secrets shorter than 16 characters (`auth.py:42-43`); the 41-character default passes, and there is no check for the known default, no entropy requirement, and no production-mode guard. Because HS256 is symmetric, the same value both signs and verifies — anyone who knows it can mint arbitrary tokens.

- **Attack scenario**:
  1. Attacker reads `dev-insecure-jwt-secret-change-in-prod-32b` from the public repository or from the compose file on any exposed host.
  2. Attacker confirms the deployment uses the default (e.g. by attempting a forged token against `GET /api/v1/auth/me`).
  3. Attacker crafts a token with `alg: HS256`, an arbitrary `sub` (any existing user UUID, obtainable from a low-privilege session or guessed), `role: "admin"`, and a far-future `exp`, signing it with the known secret.
  4. The token passes `jwt.decode(..., algorithms=["HS256"])`; `get_current_user` loads the user row and returns it. Note that authorization uses the **database** role (`deps.py:83`), so the attacker must target an admin `sub` — but the `sub` of an admin is exposed to any read-only user via `GET /api/v1/users` only for admins, and is otherwise discoverable from audit records, run logs, or by brute-forcing the UUID space is impractical; in practice the attacker targets a known analyst/admin UUID obtained from any prior low-privilege access or from a leaked export/artifact.
  5. With an admin identity the attacker reaches `POST /api/v1/findings/{id}/reveal`, `GET /api/v1/exports/csv`, `GET /api/v1/exports/xlsx` (plaintext leaked credentials), `PATCH /api/v1/users/{id}` (password reset / role escalation / account creation), and `POST /api/v1/sources/{id}/run` (arbitrary outbound collection).

- **Impact**: Complete authentication bypass and privilege escalation on any deployment that has not overridden `DWMON_JWT_SECRET`. Because this platform stores leaked credential plaintexts, the direct consequence is bulk exfiltration of plaintext credentials via the reveal and export endpoints, plus full administrative control (user creation, password resets, source/webhook reconfiguration). Audit events would attribute the actions to the impersonated user.

- **Remediation**:
  1. Remove the in-code default: make `dwmon_jwt_secret` a required setting with **no default** (`dwmon_jwt_secret: str` with a pydantic validator, or `Field(min_length=32)`), so the API/CLI fail closed at startup instead of silently using a known value.
  2. Remove the `${DWMON_JWT_SECRET:-...}` fallback from `docker-compose.yml` (use `${DWMON_JWT_SECRET:?DWMON_JWT_SECRET must be set}`) for all four backend services, and drop `required: false` on the `env_file` entry or add an explicit startup assertion.
  3. Add a startup guard that rejects the known default string and any secret under 32 bytes of entropy (e.g. `secrets.token_hex(32)` guidance already present in `.env.example`).
  4. Rotate the secret on any deployment that has ever run with the default; existing tokens become invalid once rotated.
  5. Consider migrating to an asymmetric algorithm (RS256/EdDSA) so the verification key is not the signing key.

- **Dynamic Test** (not executed — static assessment only):
  ```
  # Forge an admin token with the known default secret
  python - <<'PY'
  import jwt, time
  print(jwt.encode({"sub": "<admin-user-uuid>", "username": "admin", "role": "admin",
                    "iat": int(time.time()), "exp": int(time.time()) + 86400},
                   "dev-insecure-jwt-secret-change-in-prod-32b", algorithm="HS256"))
  PY

  curl -H "Authorization: Bearer <forged>" https://<host>/api/v1/auth/me
  curl -H "Authorization: Bearer <forged>" https://<host>/api/v1/exports/csv

  # Or confirm the secret against a captured token
  hashcat -a 0 -m 16500 captured.jwt wordlist.txt
  jwt_tool <token> -C -d wordlist.txt
  ```

---

### [VULNERABLE] No token revocation — 8-hour JWTs survive logout and password reset

- **File**: `backend/app/security/auth.py` (lines 48-66); `backend/app/config.py` (line 14); `backend/app/api/deps.py` (lines 69-78); `backend/app/api/routers.py` (lines 228-269); `frontend/src/auth/AuthContext.tsx` (lines 57-60)
- **Endpoint / function**: `JwtTokenProvider.create_access_token` / `decode_token`; `PATCH /api/v1/users/{user_id}` (admin password reset)
- **Vulnerability class**: Missing token revocation / no invalidation on credential change
- **Issue**:
  Tokens are issued with `exp = now + jwt_expire_minutes` (default **480 minutes / 8 hours**, `config.py:14`). There is no `jti` claim, no server-side denylist, no logout endpoint, and no per-user token-version or `password_changed_at` check. `decode_token` validates only signature and `exp`. Client logout merely deletes the token from `localStorage`. `PATCH /api/v1/users/{user_id}` resets `password_hash` and records `diff["password_reset"] = True` in the audit trail, but nothing invalidates tokens already issued to that user.

  Partial mitigations that **do** exist: `get_current_user` re-reads the user row on every request and rejects `user is None or not user.active` (`deps.py:75-77`), so account deactivation takes effect immediately, and `require_roles` reads `Role(user.role)` from the database (`deps.py:83`), so a role change takes effect immediately. Neither covers the stolen-token-after-password-reset case.

- **Attack scenario**:
  1. An attacker obtains a valid token — via a shared/observed workstation, a browser extension, an XSS payload reading `localStorage` (`frontend/src/api/client.ts:5-15` stores the token under `dwmon_access_token`), a proxy log, or a backup of the browser profile.
  2. The legitimate user notices suspicious activity and an admin resets the password via `PATCH /api/v1/users/{user_id}`.
  3. The attacker's previously issued token continues to authenticate for up to 8 hours, including plaintext reveal and export calls, because nothing ties the token to the password state.
  4. The user "logs out"; the token remains valid server-side because logout is client-only.

- **Impact**: Stolen credentials remain usable for the full token lifetime with no operator-side remediation short of deactivating the account (which also disables the legitimate user). For a platform whose highest-value operations return plaintext leaked credentials, an 8-hour unrevocable window materially extends the impact of any token theft.

- **Remediation**:
  1. Add a `jti` claim and a Redis-backed denylist keyed by `jti` with TTL = remaining token lifetime; check it in `get_current_user`.
  2. Add a `POST /api/v1/auth/logout` endpoint that denylists the presented token's `jti`.
  3. Add a per-user token epoch (e.g. `users.token_version` or `users.password_changed_at`) included in the JWT and compared in `get_current_user`, so password resets and explicit "revoke all sessions" invalidate outstanding tokens.
  4. Shorten `jwt_expire_minutes` (e.g. 30-60 minutes) and introduce a refresh-token flow, or move the token to an `HttpOnly; Secure; SameSite=Strict` cookie to remove the `localStorage` theft surface.

- **Dynamic Test** (not executed — static assessment only):
  ```
  TOKEN=$(curl -s -X POST https://<host>/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"analyst","password":"<pw>"}' | jq -r .access_token)

  # Admin resets the password
  curl -X PATCH https://<host>/api/v1/users/<user-id> \
    -H "Authorization: Bearer <admin-token>" -H 'Content-Type: application/json' \
    -d '{"password":"NewStrongPassw0rd!"}'

  # Old token still authenticates -> confirms no revocation
  curl -H "Authorization: Bearer $TOKEN" https://<host>/api/v1/auth/me
  ```

---

### [LIKELY VULNERABLE] Signing secret validated by length only — weak operator-chosen secrets accepted

- **File**: `backend/app/security/auth.py` (lines 41-46)
- **Endpoint / function**: `JwtTokenProvider.__init__` (applies to both issuance and verification)
- **Vulnerability class**: Weak HMAC secret (insufficient strength enforcement)
- **Issue**:
  ```python
  def __init__(self, secret: str, expire_minutes: int = 480, algorithm: str = "HS256") -> None:
      if len(secret) < 16:
          raise ValueError("JWT secret must be at least 16 characters")
  ```
  The only strength control is a 16-character length floor. A 16-character dictionary phrase (`correcthorsebatt`, `dwmonprodsecret1`) passes silently. HS256 secrets are brute-forceable offline at high rates once any single token is captured, and tokens are trivially obtainable by any authenticated user (or from the browser `localStorage` / proxy logs). Note that the check does correctly prevent the empty/`""` case that `DWMON_ENCRYPTION_KEY` suffers from, but it provides no meaningful entropy guarantee.

- **Uncertainty**: Exploitability depends on the secret an operator actually sets in `DWMON_JWT_SECRET`; this cannot be determined from source, and per assessment scope `.env` contents were not inspected. The defect is the absence of enforcement, not a confirmed weak value.

- **Remediation**: Raise the floor to at least 32 bytes and add an entropy/character-class check, or better, generate the secret with `secrets.token_hex(32)` in the bootstrap path and refuse to start if the configured secret matches a low-entropy pattern or a known placeholder (including the compose/config default and the `.env.example` value `change_me_random_hex_secret_at_least_32_bytes`). Document the `hashcat -m 16500` brute-force risk in the deployment guide.

- **Dynamic Test** (not executed — static assessment only):
  ```
  hashcat -a 0 -m 16500 captured.jwt rockyou.txt
  jwt_tool <token> -C -d rockyou.txt
  ```

---

## Checks That Passed (Not Vulnerable)

### [NOT VULNERABLE] Algorithm confusion — `alg: none` and RS256→HS256
- **File**: `backend/app/security/auth.py` (line 60)
- **Reason**: The verification call pins a single-element allowlist: `jwt.decode(token, self._secret, algorithms=[self._algorithm])` with `self._algorithm == "HS256"`. PyJWT 2.x (locked at 2.15.1, `backend/uv.lock:1317-1322`; declared `pyjwt>=2.10.0`, `backend/pyproject.toml:26`) rejects any token whose header `alg` is not in `algorithms`, so `alg: none` is refused and unsigned tokens are rejected. RS256→HS256 confusion does not apply: the deployment is symmetric-only, there is no public key to abuse, and no asymmetric verification path exists.

### [NOT VULNERABLE] Signature verification is enabled everywhere
- **File**: `backend/app/security/auth.py` (lines 59-66); `backend/app/api/deps.py` (lines 69-73)
- **Reason**: There is exactly one decode site in the codebase and it is a full verifying `jwt.decode`. Repository-wide search found no `options={"verify_signature": False}`, no `verify=False`, no `jwt.get_unverified_header`, and no manual base64 payload decoding on an auth path. `decode_token` additionally requires `sub`, `username`, `role`, and `exp` to be present (a `KeyError` is caught by `deps.py:72` and converted to HTTP 401), and `UUID(claims.sub)` rejects non-UUID subjects.

### [NOT VULNERABLE] No attacker-controlled key material (`jwk` / `jku` / `x5u` / `kid`)
- **File**: `backend/app/security/auth.py` (lines 38-66)
- **Reason**: No header parameter is read before verification. The key is always the configured `self._secret`; there is no JWKS fetch, no URL-based key retrieval, no database or filesystem key lookup keyed by `kid`, and therefore no `kid` SQL-injection or path-traversal surface. Token extraction is header-only (`HTTPBearer`, `deps.py:16,51`) — never a cookie or query parameter, including the SSE log stream (`frontend/src/api/client.ts:117-121`) — so no `alg`/`kid` value reaches a URL or log.

---

## Additional Observations (not JWT-integrity vulnerabilities)

- **Authorization does not trust the `role` claim.** `require_roles` evaluates `Role(user.role)` from the database row (`backend/app/api/deps.py:83`), and `get_current_user` re-validates `user.active` on every request. A forged-but-correctly-signed token therefore cannot escalate via a tampered `role` claim alone; it must carry a real user's `sub`. This limits the blast radius of finding 1 to impersonation of existing accounts (which is still critical given admin endpoints return plaintext credentials).
- **No `iss` / `aud` claims are issued or validated** (`backend/app/security/auth.py:50-56`). In a single-service deployment this is low impact, but it means any token signed with the same secret by another service — or a future service — is accepted. Adding `iss`/`aud` with `options={"require": ["exp", "iss", "aud"]}` is cheap defence-in-depth and should be paired with the finding 1 remediation.
- **No rate limiting or lockout on `POST /api/v1/auth/login`** (`backend/app/api/routers.py:157-162`). Out of scope for JWT integrity, but it is the token-issuance path and is relevant to the overall authentication posture (see the `sast-missingauth` / business-logic results).
- **Token stored in `localStorage`** (`frontend/src/api/client.ts:5-15`, `frontend/src/auth/AuthContext.tsx:50`). This is an XSS-exfiltration concern rather than a JWT-forgery defect, but it is the primary token-theft vector that makes the missing revocation in finding 2 material.
- **The `algorithm` constructor parameter is caller-supplied** (`backend/app/security/auth.py:41`). No current caller passes anything other than the default `HS256` (`main.py:32`, `cli.py:44`, tests). Pinning it to a literal `"HS256"` — or asserting it is in an allowlist — would remove the risk of a future caller introducing an unsafe value.
