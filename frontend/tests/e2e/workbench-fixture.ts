import type { Locator, Page } from "@playwright/test"

import { expect, test as base } from "@playwright/test"

import type { FindingOut } from "../../src/api/types"

const timestamp = "2030-01-01T10:00:00Z"
const accountId = "20000000-0000-4000-8000-000000000001"

export const findings: FindingOut[] = ["alice", "bob", "carol"].map((name, index) => ({
  id: `10000000-0000-4000-8000-00000000000${index + 1}`,
  account_id: accountId,
  domain: "identity.monitored.example",
  login_host: "identity.monitored.example",
  source_url: null,
  username: `${name}@monitored.example`,
  email_domain: "monitored.example",
  identity_class: "company_email",
  password_status: "leaked",
  password_length: 8,
  password_masked: "Syn*****",
  hibp_pwned_count: null,
  occurred_date: null,
  discovered_at: null,
  retrieved_at: timestamp,
  source_label: "Synthetic source",
  raw_source_file: null,
  breach_name: null,
  victim_hash: null,
  external_record_id: null,
  legacy_metadata: {},
  verification_status: "unverified",
  severity: index === 2 ? "p3" : "p2",
  admin_notes: null,
  deleted_at: null,
  delete_reason: null,
}))

export const account = {
  id: accountId, username_lower: findings[0].username, display_username: findings[0].username,
  email_domain: "monitored.example", identity_class: "company_email", finding_count: 1,
  highest_severity: "p2", first_seen_at: timestamp, last_seen_at: timestamp,
}

export const source = {
  id: "30000000-0000-4000-8000-000000000001", name: "Synthetic source", kind: "web_bs4",
  enabled: true, cron_expr: "0 5 * * *", catch_up: true,
  config: { url: "https://synthetic.example.invalid" }, checkpoint: {}, quota_state: {}, updated_at: timestamp,
}

export const run = {
  id: "40000000-0000-4000-8000-000000000001", source_id: source.id,
  trigger: "manual", status: "succeeded", started_at: timestamp, finished_at: timestamp,
  metrics: { fetched: 3, new_rows: 3, dupes: 0, rejected: 0, p1_candidates: 0 }, error_summary: null,
}

export const stages = ["fetch", "process", "ingest", "output"].map((stage, index) => ({
  id: `50000000-0000-4000-8000-00000000000${index + 1}`, run_id: run.id,
  stage, status: "succeeded", started_at: timestamp, finished_at: timestamp,
  metrics: {}, log_excerpt: `Synthetic ${stage} stage`,
}))

export const notification = {
  id: "60000000-0000-4000-8000-000000000001", level: "info", title: "Synthetic ingestion completed",
  body: "Three synthetic findings", run_id: run.id, finding_id: null, read: false, created_at: timestamp,
}

export const draft = {
  name: "synthetic-preview",
  kind: "web_bs4",
  config: { base_url: "https://synthetic.example.invalid", item_selector: ".record", fields: { lines: ".line" } },
}

export function paginated<T>(items: T[], params: URLSearchParams, defaultLimit = 50) {
  const limit = Number(params.get("limit") ?? defaultLimit)
  const offset = Number(params.get("offset") ?? 0)
  return { items: items.slice(offset, offset + limit), total: items.length, limit, offset }
}

type Role = "admin" | "analyst" | "read_only"
type RecordedRequest = { method: string; path: string; params: URLSearchParams; body: unknown }
type StubResponse =
  | { status: 204; body: "" }
  | { json: unknown; status?: number }
  | { body: string; contentType: string; status?: number }
type Stub = (request: RecordedRequest) => StubResponse

export const test = base.extend<{
  role: Role
  api: { requests: RecordedRequest[]; stub: (method: string, path: string, handle: Stub) => void }
}>({
  role: ["admin", { option: true }],
  api: async ({ page, baseURL, role }, use) => {
    const requests: RecordedRequest[] = []
    const stubs = new Map<string, Stub>()
    const unhandled: string[] = []
    const loginToken = "synthetic-ui-session"
    const currentFindings = findings.map((finding) => ({ ...finding }))
    let currentSource = { ...source }
    let notice = { ...notification }
    let settings = {
      company_domains: ["monitored.example"], exclusion_patterns: [] as string[],
      artifact_retention_max_mb: 1, artifact_retention_ttl_days: 7,
      output_settings: { redis_streams_enabled: false }, updated_at: timestamp,
    }
    const audit: object[] = []

    await page.route("**/*", async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== new URL(baseURL!).origin) {
        return route.abort("blockedbyclient")
      }
      if (!url.pathname.startsWith("/api/v1/")) return route.continue()

      const path = url.pathname.slice("/api/v1".length)
      const method = request.method()
      const params = url.searchParams
      const body = request.postDataJSON()
      const recorded = { method, path, params, body }
      requests.push(recorded)

      const respond = (json: unknown, status = 200) => route.fulfill({ status, json })
      const stream = (body: string) => route.fulfill({ status: 200, contentType: "text/event-stream", body })
      if (method === "POST" && path === "/auth/login") {
        if (body?.username !== "fixture-user" || body?.password !== "synthetic-ui-password") {
          return respond({ detail: "Invalid credentials" }, 401)
        }
        return respond({ access_token: loginToken, token_type: "bearer" })
      }
      if (path === "/health") return respond({ status: "ok" })
      if (request.headers()["authorization"] !== `Bearer ${loginToken}`) {
        return respond({ detail: "Missing credentials" }, 401)
      }
      if (method === "GET" && path === "/auth/me") {
        return respond({ id: accountId, username: "fixture-user", role, active: true })
      }
      const stub = stubs.get(`${method} ${path}`)
      if (stub) return route.fulfill({ status: 200, ...stub(recorded) })
      if (method === "GET" && path === "/overview/stats") {
        const active = currentFindings.filter((f) => f.deleted_at === null)
        return respond({
          findings_total: active.length,
          new_findings_24h: 0,
          new_findings_7d: 0,
          quota_alerts: 0,
          running_jobs: 0,
          findings_by_source: [{ source_label: "Synthetic source", count: active.length }],
          findings_by_day: [],
        })
      }
      if (method === "GET" && path === "/findings") {
        return respond(paginated(currentFindings.filter((finding) =>
          (params.get("include_deleted") === "true" || finding.deleted_at === null)
          && (!params.get("severity") || finding.severity === params.get("severity"))
          && (!params.get("username") || finding.username.includes(params.get("username")!))), params))
      }
      const finding = currentFindings.find((item) => `/findings/${item.id}` === path)
      if (finding) {
        if (method === "GET") return respond(finding)
        if (role === "read_only") return respond({ detail: "Insufficient permissions" }, 403)
        if (method === "PATCH") {
          Object.assign(finding, body)
          return respond(finding)
        }
        if (method === "DELETE") {
          if (!body?.reason?.trim()) return respond({ detail: "Soft delete requires a non-empty reason" }, 422)
          Object.assign(finding, { deleted_at: timestamp, delete_reason: body.reason.trim() })
          return respond(finding)
        }
      }
      if (method === "POST" && path === `/findings/${findings[0].id}/reveal`) {
        if (role === "read_only") return respond({ detail: "Insufficient permissions" }, 403)
        return respond({ id: findings[0].id, password: "SyntheticRevealMarker" })
      }
      if (method === "GET" && path === "/accounts") return respond(paginated([account], params))
      if (method === "GET" && path === `/accounts/${account.id}`) {
        return respond({ account, findings: [findings[0]] })
      }
      if (method === "GET" && path === "/runs") return respond(paginated([run], params))
      if (method === "GET" && path === `/runs/${run.id}`) return respond(run)
      if (method === "POST" && path === `/runs/${run.id}/cancel`) {
        if (role !== "admin") return respond({ detail: "Insufficient permissions" }, 403)
        return respond({ ...run, status: "cancelled", finished_at: timestamp, error_summary: "Cancelled by fixture-user" })
      }
      if (method === "GET" && path === `/runs/${run.id}/stages`) return respond(stages)
      if (method === "GET" && path === `/runs/${run.id}/logs`) {
        return stream(stages.map((stage) => `data: [${stage.stage}] ${stage.log_excerpt}\n\n`).join(""))
      }
      if (method === "GET" && path === "/notifications") {
        return respond(paginated(params.get("unread_only") === "true" && notice.read ? [] : [notice], params))
      }
      if (method === "PATCH" && path === `/notifications/${notice.id}/read`) {
        notice = { ...notice, read: true }
        return respond(notice)
      }
      if (method === "GET" && path === "/sources") return respond([currentSource])
      if (method === "PATCH" && path === `/sources/${source.id}`) {
        currentSource = { ...currentSource, ...body }
        return respond(currentSource)
      }
      if (method === "POST" && path === `/sources/${source.id}/test`) {
        return respond({ ...run, trigger: "dry_run" })
      }
      if (method === "GET" && path === "/settings") return respond(settings)
      if (method === "PATCH" && path === "/settings") {
        const previous = settings
        settings = { ...settings, ...body }
        audit.push({
          id: "70000000-0000-4000-8000-000000000001", action: "settings.edit", actor: "fixture-user",
          target_id: null, target_type: "settings", created_at: timestamp,
          diff: { artifact_retention_ttl_days: { from: previous.artifact_retention_ttl_days, to: settings.artifact_retention_ttl_days } },
        })
        return respond(settings)
      }
      if (method === "GET" && path === "/audit") return respond(paginated(audit, params, 100))
      if (method === "GET" && path === "/auth/api-keys") return respond([])
      if (method === "GET" && path === "/script-cookies") return respond([])
      if (method === "GET" && path === "/telegram-sessions") return respond([])
      if (method === "GET" && path === "/assistant/history") return respond([])
      if (method === "GET" && path === "/assistant/settings") {
        return respond({ endpoint_url: "https://provider.example.invalid/v1/chat/completions", model: "fixture-model", key_configured: true })
      }
      if (method === "POST" && path === "/assistant/chat") {
        return stream(
          `event: delta\ndata: {"text":"Draft ready."}\n\nevent: source_draft\ndata: ${JSON.stringify(draft)}\n\nevent: done\ndata: {}\n\n`,
        )
      }
      if (method === "POST" && path === "/assistant/drafts/dry-run") {
        return respond({ status: "succeeded", metrics: { fetched: 3, new_rows: 0 } })
      }

      unhandled.push(`${method} ${path}`)
      return respond({ detail: "Unhandled synthetic test endpoint" }, 501)
    })

    await use({ requests, stub: (method, path, handle) => stubs.set(`${method} ${path}`, handle) })
    expect(unhandled).toEqual([])
  },
})

export { expect }

export async function signIn(page: Page) {
  await page.goto("/")
  await page.getByLabel("Username", { exact: true }).fill("fixture-user")
  await page.getByLabel("Password", { exact: true }).fill("synthetic-ui-password")
  await page.getByRole("button", { name: "Sign in" }).click()
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible()
}

export async function visit(page: Page, name: string) {
  await signIn(page)
  await page.getByRole("link", { name, exact: true }).click()
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible()
}

export async function choose(page: Page, control: Locator, label: string) {
  await expect(control).toBeVisible()
  if (await control.evaluate((element) => element.tagName === "SELECT")) {
    await control.selectOption({ label })
  } else {
    await control.click()
    await page.getByRole("option", { name: label, exact: true }).click()
  }
}
