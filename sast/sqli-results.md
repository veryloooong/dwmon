# SQLi Analysis Results: dwmon

Revision assessed: `6584f13` · Scope: backend, frontend, database schema, migrations, collectors,
workers, CLI, deployment configuration, and tests.

## Executive Summary

- Construction sites analyzed: 5
- Vulnerable: 0
- Likely Vulnerable: 0
- Not Vulnerable: 5
- Needs Manual Review: 0

**No SQL injection vulnerabilities were found.** `dwmon` performs every database operation through
SQLAlchemy 2 async Core/ORM expressions with bound parameters. There is no raw SQL anywhere in
application code: no `sqlalchemy.text()`, no `exec_driver_sql()`, no DBAPI `cursor.execute()` with
a formatted string, no `literal_column`/`RawSQL`, and no f-string or `.format()` SQL fragments.
The only five places where a non-literal value or identifier participates in query construction are
all in `backend/app/repositories/sqlalchemy.py`, and each was verified as safe.

## Method

1. **Recon (structural)** — swept `backend/app/**`, `backend/alembic/**`, `backend/tests/**`,
   `frontend/src/**`, `docker-compose.yml`, `frontend/nginx.conf`, and both Dockerfiles for
   concatenation, f-strings, `%`-formatting, `.format()`, and ORM raw/unsafe methods reaching a
   query-execution call. Vendored `backend/.venv/**` and runtime `data/**` were excluded.
2. **Verify (taint)** — traced every interpolated variable back to its origin, checked API-layer
   validation, and empirically compiled the affected statements against the PostgreSQL dialect
   (in-process, no database connection) to confirm the emitted SQL and bind parameters.
3. **Merge** — consolidated both verification batches below.

## Findings

### NOT VULNERABLE

#### [NOT VULNERABLE] Accounts search term embedded in LIKE pattern
- **File**: `backend/app/repositories/sqlalchemy.py` (lines 106-109)
- **Endpoint / function**: `GET /api/v1/accounts?search=` -> `SqlAlchemyAccountRepository.list_accounts`
- **Reason**: Taint is confirmed (`search` is an unvalidated `str | None` query parameter passed
  straight through `app/api/routers.py:422,433`), but the f-string builds a *Python value*, not a
  SQL fragment. SQLAlchemy compiles `Account.username_lower.like(like)` to
  `WHERE accounts.username_lower LIKE %(username_lower_1)s::VARCHAR` with
  `params={'username_lower_1': "%<input>%"}`. The payload never reaches the SQL text, so it is
  parameterized and cannot alter query logic.
- **Evidence (compiled with the PostgreSQL dialect, no DB connection)**:
  ```
  input: "x' UNION SELECT password_hash FROM users --"
  SQL:    ... WHERE accounts.username_lower LIKE %(username_lower_1)s::VARCHAR
  params: {'username_lower_1': "%x' union select password_hash from users --%"}
  ```
- **Non-SQLi note (informational)**: `%` and `_` wildcards supplied by the caller are not escaped,
  so a caller can widen the match (e.g. `search=%`). This is LIKE-pattern semantics, not injection;
  it is already bounded by the `limit <= 500` cap and the caller's own authorization.

#### [NOT VULNERABLE] Findings domain filter embedded in ILIKE pattern
- **File**: `backend/app/repositories/sqlalchemy.py` (line 153)
- **Endpoint / function**: `GET /api/v1/findings?domain=` -> `SqlAlchemyFindingRepository.list_findings`
- **Reason**: `domain` is an unvalidated `str | None` query parameter (`app/api/routers.py:274`)
  forwarded into `FindingFilter.domain` (`routers.py:292`) and reaches the f-string, but the
  resulting string is the bound argument of `Finding.domain.ilike(...)`. Compiled output:
  `WHERE findings.domain ILIKE %(domain_1)s::VARCHAR` with
  `params={'domain_1': "%example.com' OR 1=1 --%"}`. The quote/`OR` payload stays inside a bind
  parameter, so no clause injection is possible.
- **Non-SQLi note (informational)**: same unescaped-wildcard behaviour as above.

#### [NOT VULNERABLE] Findings username filter embedded in LIKE pattern
- **File**: `backend/app/repositories/sqlalchemy.py` (line 155)
- **Endpoint / function**: `GET /api/v1/findings?username=` -> `SqlAlchemyFindingRepository.list_findings`
- **Reason**: `username` is an unvalidated `str | None` query parameter (`app/api/routers.py:275`)
  forwarded into `FindingFilter.username` and `.lower()`-ed into an f-string, but the value is
  passed to `Finding.username_lower.like(...)` as a bind parameter. Compiled output:
  `WHERE findings.username_lower LIKE %(username_lower_1)s::VARCHAR` with
  `params={'username_lower_1': "%a%' or '1'='1%"}`. Fully parameterized.
- **Non-SQLi note (informational)**: same unescaped-wildcard behaviour as above.

#### [NOT VULNERABLE] Dynamic ORDER BY column for accounts
- **File**: `backend/app/repositories/sqlalchemy.py` (lines 110-121)
- **Endpoint / function**: `GET /api/v1/accounts?sort_by=&sort_dir=` -> `SqlAlchemyAccountRepository.list_accounts`
- **Reason**: Two independent controls prevent identifier injection.
  1. API-layer allowlist: `sort_by` is declared
     `Literal["finding_count","username","email_domain","highest_severity","last_seen_at"]` and
     `sort_dir` is `Literal["asc","desc"]` (`app/api/routers.py:423-426`), so FastAPI/Pydantic
     rejects anything else with HTTP 422 before the repository runs.
  2. Repository allowlist: even if an arbitrary string reached the method, `col` is resolved by
     `sort_columns.get(sort_by, Account.finding_count)`. The dictionary values are SQLAlchemy
     `Column` objects, never strings, and an unknown key falls back to the default column — the
     attacker string is discarded, not interpolated. `sort_dir` is only ever compared against the
     literal `"asc"` to pick `.asc()`/`.desc()`, never emitted as SQL.
- **Evidence (compiled with the PostgreSQL dialect, no DB connection)**:
  ```
  sort_by='password_encrypted; DROP TABLE findings--'
    -> ... ORDER BY accounts.finding_count DESC, accounts.username_lower ASC
  ```
  No attacker text appears in the emitted SQL for any key.

#### [NOT VULNERABLE] Dynamic ORDER BY column for findings
- **File**: `backend/app/repositories/sqlalchemy.py` (lines 172-188)
- **Endpoint / function**: `GET /api/v1/findings?sort_by=&sort_dir=` -> `SqlAlchemyFindingRepository.list_findings`
- **Reason**: Same two-layer control as the accounts sort. `sort_by` is
  `Literal["retrieved_at","severity","username","domain","verification_status","source_label"]` and
  `sort_dir` is `Literal["asc","desc"]` (`app/api/routers.py:282-285`); the repository then resolves
  the column through `sort_columns.get(sort_key, Finding.retrieved_at)`, so an unmapped value falls
  back to `Finding.retrieved_at` instead of being interpolated. `FindingFilter` is a
  `@dataclass(slots=True)`, so `getattr(flt, "sort_by", ...)` cannot be redirected to an
  attacker-chosen attribute.
- **Evidence (compiled with the PostgreSQL dialect, no DB connection)**:
  ```
  sort_by='password_encrypted; DROP TABLE findings--'
    -> ... ORDER BY findings.retrieved_at DESC, findings.username_lower ASC
        LIMIT %(param_1)s::INTEGER OFFSET %(param_2)s::INTEGER
  ```
- **Other callers checked**: the only other `list_findings` caller is
  `app/services/export_service.py:33`, which constructs `FindingFilter(limit=100_000, offset=0)`
  and therefore uses the safe defaults. No second-order path writes a sort key into the database.

## Additional Coverage Notes

These areas were explicitly checked and contain no SQL construction at all:

- **Migrations** — `backend/alembic/versions/0001_initial_schema.py` uses only
  `op.create_table` / `op.create_index` with literal identifiers; `backend/alembic/env.py` builds
  the engine from `get_settings().database_url` and never interpolates into SQL.
- **Aggregation endpoints** — `GET /api/v1/overview/stats` (`app/api/routers.py:67-154`) uses
  `select(func.count(...))`, `func.date(...)`, and `.group_by(...)` on Column objects only.
- **Services** — `auth_service`, `triage_service`, `reclassify_service`, `export_service`,
  `retention_service`, `notification_service`, and `migration_service` use only
  `session.add` / `flush` / `commit`; none calls `session.execute` with a string.
- **Pipeline, workers, CLI** — `app/pipeline/runner.py`, `app/workers/*`, and `app/cli.py` perform
  no direct SQL construction.
- **Legacy CSV import** — `domain/legacy_parser.py` and `migration_service.py` insert through ORM
  models; operator-supplied CSV values become bound column values, so there is no second-order
  injection sink downstream.
- **Frontend** — no client-side SQL or query-string assembly against a database.
- **Second-order review** — no value read back from PostgreSQL (`sources.config`,
  `scope_rules.output_settings`, `findings.legacy_metadata`, etc.) is ever used to build a SQL
  identifier or fragment.
- **Out of scope for this skill** — shell/process invocation (`rg`, `curl`, `7z`, `megadl` in the
  Telegram and Secretline collectors) is command-injection surface, covered by the RCE check, not
  SQLi.
