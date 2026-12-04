# GraphQL Injection Analysis Results

No GraphQL technology detected in this codebase.

## Assessment Scope

- Repository: `/home/ubuntu/Downloads/dwmon`
- Revision assessed: `6584f13`
- Skill: `sast-graphql` (Phases 2 and 3 skipped per Gate 1 — no GraphQL technology)
- Context: `sast/architecture.md`

## Recon Evidence (Phase 1)

GraphQL was checked across the full tracked source tree (150 tracked files) and the deployment configuration:

| Check | Result |
|---|---|
| Python GraphQL libraries in `backend/pyproject.toml` / `backend/uv.lock` (strawberry-graphql, graphene, ariadne, sangria, gql) | None |
| JS/TS GraphQL packages in `frontend/package.json` / `frontend/package-lock.json` (`graphql`, `@apollo/*`, `graphql-yoga`, `mercurius`, `graphql-tag`) | None |
| Schema artifacts (`*.graphql`, `*.graphqls`, `*.gql`, GraphQL codegen config) | None in application code |
| Routes or plugins mounting `/graphql` (backend routers, nginx, `docker-compose.yml`) | None |
| GraphQL document assembly (template literals / f-strings / `.format()` / `+` concatenation into an operation string; `execute()`, `graphql()`, `graphql_sync()`, `gql` tag; `JSON.stringify({ query: ... })` / `httpx` bodies carrying a `query` field; `operationName`, `persistedQuery`, introspection usage) | No matches |
| Dynamic "persisted query" ID → document lookup without allowlist | Not present |
| Phase 4 BYOK AI assistant and Phase 5 MCP server contracts (possible query-building tools) | No GraphQL references; REST/OpenAPI only |

Only non-application matches were found:

- `SAST.md`, `skills-lock.json`, and `.agents/skills/sast-graphql/SKILL.md` — assessment tooling metadata, not application code.
- `frontend/package-lock.json` — a single base64 `integrity` hash containing the substring `gql` (false positive, no dependency).
- Vendored third-party trees (`backend/.venv/`, `frontend/node_modules/`) — FastAPI distribution metadata mentioning Strawberry integration and a `pygments` GraphQL lexer; neither is imported or used by `dwmon`.

## Conclusion

`dwmon` exposes a FastAPI REST/OpenAPI 3.1 API (`/api/v1/*`) consumed by an `openapi-fetch` React client. There is no GraphQL server, client, schema, gateway, or downstream GraphQL request construction anywhere in the codebase, so no GraphQL operation-document injection surface exists.

- Candidate sites analyzed: 0
- Vulnerable: 0
- Likely Vulnerable: 0
- Not Vulnerable: 0
- Needs Manual Review: 0
