import { choose, expect, findings, run, source, stages, test, visit } from "./workbench-fixture"

const restSchema = {
  records_path: "data.entries",
  fields: { domain: "site.host", username: "account.name", breach_name: "event.name" },
}

const newSourceCases = [
  { kind: "telegram_channel", option: "Telegram channel", field: "Channel", value: "@synthetic_channel",
    config: { channel: "@synthetic_channel" } },
  { kind: "web_bs4", option: "Web HTML", field: "Target URL", value: "https://synthetic.example.invalid/source",
    config: { base_url: "https://synthetic.example.invalid/source", item_selector: ".record", fields: { lines: "pre" } } },
  { kind: "rest_api", option: "REST API", field: "Target URL", value: "https://synthetic.example.invalid/api",
    config: { url: "https://synthetic.example.invalid/api", ...restSchema } },
]

const sourceList = [
  { ...source, id: "source-zulu", name: "Zulu Telegram", kind: "telegram_channel", cron_expr: "5 18 * * *" },
  { ...source, id: "source-alpha", name: "Alpha Web", enabled: false },
  { ...source, id: "source-beta", name: "Beta Telegram", kind: "telegram_channel", enabled: false, cron_expr: "20 3 * * *" },
  { ...source, id: "source-archive", name: "Beta Archive", kind: "rest_api", cron_expr: "0 6 * * *" },
]

test("Sources combines name, kind, and status filters and restores them on reload", async ({ page, api }) => {
  api.stub("GET", "/sources", () => ({ json: sourceList }))
  await visit(page, "Sources")
  const table = page.getByRole("table")
  const sourceNames = table.locator("tbody tr > td:first-child")
  await expect(sourceNames).toHaveCount(4)

  const nameFilter = page.getByLabel("Source name", { exact: true })
  await expect(nameFilter).toBeVisible()
  await nameFilter.fill("BETA")
  await expect(sourceNames).toHaveText(["Beta Archive", "Beta Telegram"])
  await page.getByLabel("Kind", { exact: true }).selectOption({ label: "Telegram channel" })
  await expect(sourceNames).toHaveText(["Beta Telegram"])
  await page.getByLabel("Status", { exact: true }).selectOption({ label: "Enabled" })
  await expect(table.getByText("No sources match your filters.")).toBeVisible()
  await page.getByLabel("Status", { exact: true }).selectOption({ label: "Disabled" })
  await expect(sourceNames).toHaveText(["Beta Telegram"])

  await page.reload()
  await expect(page.getByLabel("Source name", { exact: true })).toHaveValue("BETA")
  await expect(page.getByLabel("Kind", { exact: true })).toHaveValue("telegram_channel")
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue("disabled")
  await expect(sourceNames).toHaveText(["Beta Telegram"])

  await page.getByRole("button", { name: "Clear filters" }).click()
  await expect(sourceNames).toHaveText(["Alpha Web", "Beta Archive", "Beta Telegram", "Zulu Telegram"])
})

test("Sources sorts columns in either direction and restores the sort on reload", async ({ page, api }) => {
  api.stub("GET", "/sources", () => ({ json: sourceList }))
  await visit(page, "Sources")
  const table = page.getByRole("table")
  const sourceNames = table.locator("tbody tr > td:first-child")
  const nameHeader = table.getByRole("button", { name: "Name", exact: true })

  await nameHeader.click()
  await expect(sourceNames).toHaveText(["Zulu Telegram", "Beta Telegram", "Beta Archive", "Alpha Web"])
  await page.reload()
  await expect(table.getByRole("columnheader", { name: "Name" })).toHaveAttribute("aria-sort", "descending")
  await expect(sourceNames).toHaveText(["Zulu Telegram", "Beta Telegram", "Beta Archive", "Alpha Web"])
  await nameHeader.click()
  await expect(sourceNames).toHaveText(["Alpha Web", "Beta Archive", "Beta Telegram", "Zulu Telegram"])

  await table.getByRole("button", { name: "Kind", exact: true }).click()
  await expect(table.locator("tbody tr > td:nth-child(2)")).toHaveText([
    "rest_api", "telegram_channel", "telegram_channel", "web_bs4",
  ])
  await table.getByRole("button", { name: "Schedule", exact: true }).click()
  await expect(sourceNames).toHaveText(["Alpha Web", "Beta Archive", "Zulu Telegram", "Beta Telegram"])
  await table.getByRole("button", { name: "Enabled", exact: true }).click()
  await expect(table.locator("tbody tr > td:nth-child(4)")).toHaveText(["disabled", "disabled", "enabled", "enabled"])
})

test("source editors save a HIBP daily lookup limit", async ({ page, api }) => {
  await visit(page, "Sources")
  await page.getByRole("button", { name: "Edit Synthetic source" }).click()
  const dialog = page.getByRole("dialog")
  const limit = dialog.getByLabel("HIBP daily lookup limit")
  await expect(limit).toBeVisible()
  await limit.fill("100")
  await dialog.getByRole("tab", { name: "JSON" }).click()
  await expect(dialog.getByRole("textbox", { name: "Source JSON" })).toHaveValue(/"hibp_daily_limit": 100/)
  await dialog.getByRole("button", { name: "Save", exact: true }).click()
  await expect.poll(() => api.requests.find(({ method, path }) => method === "PATCH" && path === `/sources/${source.id}`)?.body)
    .toMatchObject({ hibp_daily_limit: 100 })
})

for (const { kind, option, field, value, config } of newSourceCases) {
  test(`New source sends the ${kind} configuration and refreshes the list`, async ({ page, api }) => {
    const name = `Synthetic ${kind} source`
    const created = { ...source, id: "30000000-0000-4000-8000-000000000002", kind, name, config }
    api.stub("POST", "/sources", () => {
      api.stub("GET", "/sources", () => ({ json: [source, created] }))
      return { status: 201, json: created }
    })

    await visit(page, "Sources")
    const open = page.getByRole("button", { name: "New source", exact: true })
    await expect(open, "Sources should offer source creation").toBeVisible()
    await open.click()
    const dialog = page.getByRole("dialog", { name: "New source" })
    await dialog.getByLabel("Name", { exact: true }).fill(name)
    const kinds = dialog.getByLabel("Source kind")
    if (kind === "rest_api") {
      const offeredKinds = await kinds.locator("option").evaluateAll((options) =>
        options.map((entry) => (entry as HTMLOptionElement).value).filter(Boolean).sort(),
      )
      expect(offeredKinds).toEqual(["rest_api", "scripted", "telegram_channel", "web_bs4"])
    }
    await choose(page, kinds, option)
    await dialog.getByLabel(field, { exact: true }).fill(value)
    await expect(dialog.getByLabel(field === "Channel" ? "Target URL" : "Channel", { exact: true })).toHaveCount(0)
    if (kind === "web_bs4") {
      await dialog.getByLabel("Item selector").fill(".record")
      await dialog.getByLabel("Lines selector").fill("pre")
    }
    if (kind === "rest_api") {
      await dialog.getByLabel("Collection schema").fill(JSON.stringify(restSchema))
    }
    await dialog.getByLabel("Schedule (cron)").fill("15 6 * * *")
    await dialog.getByRole("button", { name: "Create source" }).click()
    await expect(dialog).toHaveCount(0)
    await expect(page.getByRole("row", { name: new RegExp(name) })).toBeVisible()
    expect(api.requests.filter(({ method, path }) => method === "POST" && path === "/sources").map(({ body }) => body))
      .toEqual([expect.objectContaining({ kind, name, cron_expr: "15 6 * * *", config: expect.objectContaining(config) })])

    if (kind === "rest_api") {
      await page.getByRole("button", { name: `Edit ${name}` }).click()
      const editor = page.getByRole("dialog", { name: `Edit ${name}` })
      await expect(editor.getByLabel("Target URL", { exact: true })).toHaveValue(value)
      expect(JSON.parse(await editor.getByLabel("Collection schema").inputValue())).toEqual(restSchema)
    }
  })
}

test("Web HTML imports a declarative scraper config for review before saving", async ({ page, api }) => {
  const config = {
    base_url: "https://synthetic.example.invalid/imported",
    item_selector: "article.record",
    fields: { lines: "pre.data", title: "h2" },
  }
  api.stub("PATCH", `/sources/${source.id}`, ({ body }) => ({ json: { ...source, ...(body as object) } }))

  await visit(page, "Sources")
  await page.getByRole("button", { name: `Edit ${source.name}` }).click()
  const dialog = page.getByRole("dialog", { name: `Edit ${source.name}` })
  await dialog.getByLabel("Import scraper config").setInputFiles({
    name: "synthetic-scraper.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(config)),
  })

  await expect(dialog.getByLabel("Target URL", { exact: true })).toHaveValue(config.base_url)
  await expect(dialog.getByLabel("Item selector", { exact: true })).toHaveValue(config.item_selector)
  await expect(dialog.getByLabel("Lines selector", { exact: true })).toHaveValue(config.fields.lines)
  expect(api.requests.some(({ method, path }) => method === "PATCH" && path.startsWith("/sources/"))).toBe(false)

  const save = page.waitForRequest((request) =>
    request.method() === "PATCH" && new URL(request.url()).pathname === `/api/v1/sources/${source.id}`,
  )
  await dialog.getByRole("button", { name: "Save", exact: true }).click()
  expect((await save).postDataJSON()).toMatchObject({ config })
})

test("Scripted sources pin an approved version and start paused", async ({ page, api }) => {
  const id = "41000000-0000-4000-8000-000000000001"
  const version = { id, name: "Reviewed fixture", sha256: "a".repeat(64), status: "approved" }
  api.stub("GET", "/collector-scripts", () => ({ json: [version, { ...version, id: "draft", name: "Draft fixture", status: "draft" }] }))
  api.stub("POST", "/sources", () => ({ status: 201, json: { ...source, kind: "scripted", enabled: false } }))

  await visit(page, "Sources")
  await page.getByRole("button", { name: "New source", exact: true }).click()
  const dialog = page.getByRole("dialog", { name: "New source" })
  await dialog.getByLabel("Name", { exact: true }).fill("Synthetic scripted source")
  await choose(page, dialog.getByLabel("Source kind"), "Scripted")
  const create = dialog.getByRole("button", { name: "Create source" })
  await expect(create).toBeDisabled()
  await dialog.getByLabel("Approved script version").click()
  await expect(page.getByRole("option", { name: "Draft fixture", exact: false })).toHaveCount(0)
  await page.getByRole("option", { name: /Reviewed fixture/ }).click()
  await create.click()
  await expect(dialog).toHaveCount(0)
  expect(api.requests.find(({ method, path }) => method === "POST" && path === "/sources")?.body)
    .toMatchObject({ kind: "scripted", enabled: false, config: { version_id: id } })
})

test("Web HTML editing preserves the collector's nested configuration", async ({ page, api }) => {
  const config = {
    base_url: "https://synthetic.example.invalid/source",
    item_selector: ".record",
    fields: { lines: "pre", title: ".name" },
  }
  api.stub("GET", "/sources", () => ({ json: [{ ...source, config }] }))
  api.stub("PATCH", `/sources/${source.id}`, ({ body }) => ({ json: { ...source, ...(body as object) } }))

  await visit(page, "Sources")
  await page.getByRole("button", { name: `Edit ${source.name}` }).click()
  const dialog = page.getByRole("dialog", { name: `Edit ${source.name}` })
  const baseUrl = dialog.getByLabel("Target URL", { exact: true })
  const lines = dialog.getByLabel("Lines selector", { exact: true })
  await expect(baseUrl).toHaveValue(config.base_url)
  await expect(lines).toHaveValue("pre")
  await expect(dialog.getByLabel("Item selector", { exact: true })).toHaveValue(".record")

  await dialog.getByRole("button", { name: "Schema reference" }).click()
  const schema = dialog.getByRole("region", { name: "Config schema reference" })
  await expect(schema.getByRole("cell", { name: "base_url", exact: true })).toBeVisible()
  await expect(schema.getByRole("cell", { name: "fields.lines", exact: true })).toBeVisible()

  const nextUrl = "https://synthetic.example.invalid/updated"
  await baseUrl.fill(nextUrl)
  await lines.fill("pre.updated")
  await dialog.getByRole("button", { name: "Save", exact: true }).click()

  // Editing the line selector must preserve other selectors stored under fields.
  await expect.poll(() => api.requests.some(({ method, path }) => method === "PATCH" && path === `/sources/${source.id}`)).toBe(true)
  const patch = api.requests.find(({ method, path }) => method === "PATCH" && path === `/sources/${source.id}`)
  expect(patch?.body).toMatchObject({
    config: { base_url: nextUrl, item_selector: ".record", fields: { lines: "pre.updated", title: ".name" } },
  })
  expect(patch?.body).not.toHaveProperty(["config", "url"])
})

test("source editor previews the next five cron runs in UTC", async ({ page, api }) => {
  // Start between scheduled runs so the first expected occurrence is unambiguous.
  await page.clock.setFixedTime(new Date("2030-01-01T12:00:00Z"))
  await visit(page, "Sources")
  await page.getByRole("button", { name: "Edit Synthetic source" }).click()
  await page.getByLabel("Schedule (cron)").fill("30 6 * * *")
  const preview = page.getByRole("region", { name: "Next 5 runs" })
  await expect(preview, "Source editor should preview the schedule before saving").toBeVisible()
  await expect(preview.locator("time")).toHaveCount(5)
  const dates = await preview.locator("time").evaluateAll((nodes) =>
    nodes.map((node) => new Date((node as HTMLTimeElement).dateTime).toISOString()),
  )
  expect(dates).toEqual([2, 3, 4, 5, 6].map((day) => `2030-01-0${day}T06:30:00.000Z`))
  expect(api.requests.some(({ method, path }) => method === "PATCH" && path.startsWith("/sources/"))).toBe(false)
})

test("source dry-run displays structured stages and redacted samples without saving", async ({ page, api }) => {
  api.stub("POST", `/sources/${source.id}/test`, () => ({
    json: {
      ...run, trigger: "dry_run",
      metrics: { fetched: 1, new_rows: 0, sample: [{
        domain: findings[0].domain, username: findings[0].username, password_masked: findings[0].password_masked,
      }] },
    },
  }))
  api.stub("GET", `/runs/${run.id}/stages`, () => ({ json: stages }))

  await visit(page, "Sources")
  await page.getByRole("button", { name: "Edit Synthetic source" }).click()
  await page.getByRole("button", { name: "Dry run" }).click()
  const preview = page.getByRole("region", { name: "Dry-run preview" })
  await expect(preview, "Dry run should render stage and sample results").toBeVisible()
  const stageTable = preview.getByRole("table", { name: "Dry-run stages" })
  await expect(stageTable.getByRole("row").filter({ hasText: /succeeded/i }))
    .toHaveText([/fetch/i, /process/i, /ingest/i, /output/i])
  const sample = preview.getByRole("table", { name: "Redacted samples" })
  await expect(sample).toContainText(findings[0].username)
  await expect(sample).toContainText(findings[0].password_masked)
  expect(api.requests.filter(({ method, path }) =>
    (method === "PATCH" && path.startsWith("/sources/")) || path.endsWith("/reveal"),
  )).toHaveLength(0)
})

test("new API key is displayed once, can be copied, and stays out of the key listing", async ({ page, api, context }) => {
  const keyName = "Synthetic export reader"
  const issued = "dwmon_synthetic_copy_only"
  const key = { id: "80000000-0000-4000-8000-000000000001", name: keyName, scopes: ["exports:read"] }
  await context.grantPermissions(["clipboard-read", "clipboard-write"])
  api.stub("POST", "/auth/api-keys", () => {
    api.stub("GET", "/auth/api-keys", () => ({ json: [{ ...key, created_at: "2030-01-01T10:00:00Z" }] }))
    return { status: 201, json: { ...key, api_key: issued } }
  })

  await visit(page, "Settings")
  const open = page.getByRole("button", { name: "New API key", exact: true })
  await expect(open, "Settings should offer API key creation").toBeVisible()
  await open.click()
  const dialog = page.getByRole("dialog", { name: "New API key" })
  await dialog.getByLabel("Name", { exact: true }).fill(keyName)
  await dialog.getByRole("checkbox", { name: "exports:read", exact: true }).check()
  const scopeDefault = dialog.getByRole("checkbox", { name: "findings:read", exact: true })
  if (await scopeDefault.isChecked()) await scopeDefault.uncheck()
  await dialog.getByRole("button", { name: "Create key" }).click()
  await expect(dialog).toContainText(issued)
  await dialog.getByRole("button", { name: "Copy key" }).click()
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(issued)
  await dialog.getByRole("button", { name: "Done" }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByRole("row", { name: new RegExp(keyName) })).toBeVisible()
  await page.reload()
  await expect(page.getByRole("row", { name: new RegExp(keyName) })).toBeVisible()
  await expect(page.getByText(issued, { exact: true })).toHaveCount(0)
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === "/auth/api-keys").map(({ body }) => body))
    .toEqual([{ name: keyName, scopes: ["exports:read"] }])
})

test("admin can delete an API key from Settings", async ({ page, api }) => {
  const keyId = "80000000-0000-4000-8000-000000000009"
  const keyName = "Revocable MCP key"
  let keys = [{ id: keyId, name: keyName, scopes: ["findings:read"], created_at: "2030-01-01T10:00:00Z" }]
  api.stub("GET", "/auth/api-keys", () => ({ json: keys }))
  api.stub("DELETE", `/auth/api-keys/${keyId}`, () => {
    keys = []
    return { status: 204, body: "" }
  })

  await visit(page, "Settings")
  const row = page.getByRole("row", { name: new RegExp(keyName) })
  await expect(row).toBeVisible()
  await row.getByRole("button", { name: new RegExp(`Delete API key ${keyName}`, "i") }).click()

  await expect(page.getByRole("row", { name: new RegExp(keyName) })).toHaveCount(0)
  await expect(page.getByText(/Deleted API key/i)).toBeVisible()
  expect(api.requests.filter(({ method, path }) => method === "DELETE" && path === `/auth/api-keys/${keyId}`)).toHaveLength(1)
})

test("settings saves webhook configuration and keeps the selected SIEM schema on reload", async ({ page, api }) => {
  const webhookUrl = "https://siem.example.invalid/events"
  let settings = {
    company_domains: ["monitored.example"], exclusion_patterns: [],
    artifact_retention_max_mb: 1, artifact_retention_ttl_days: 7, updated_at: "2030-01-01T10:00:00Z",
    output_settings: { redis_streams_enabled: false, webhook_enabled: false, webhook_url: "", event_schema: "dwmon" },
  }
  api.stub("GET", "/settings", () => ({ json: settings }))
  api.stub("PATCH", "/settings", ({ body }) => {
    settings = { ...settings, ...(body as Partial<typeof settings>) }
    return { json: settings }
  })

  await visit(page, "Settings")
  const enable = page.getByLabel("Enable SIEM webhook")
  await expect(enable, "Settings should expose the webhook toggle").toBeVisible()
  await enable.check()
  await page.getByLabel("Webhook URL").fill(webhookUrl)
  const schema = page.getByLabel("Event schema")
  for (const label of ["dwmon", "ECS", "OCSF"]) await choose(page, schema, label)
  await page.getByRole("button", { name: "Save settings" }).click()
  await expect(page.getByRole("main").getByRole("status")).toContainText(/saved/i)
  expect(api.requests.find(({ method, path }) => method === "PATCH" && path === "/settings")?.body)
    .toMatchObject({ output_settings: {
      redis_streams_enabled: false, webhook_enabled: true, webhook_url: webhookUrl, event_schema: "ocsf",
    } })
  await page.reload()
  await expect(enable).toBeChecked()
  await expect(page.getByLabel("Webhook URL")).toHaveValue(webhookUrl)
  if (await schema.evaluate((element) => element.tagName === "SELECT")) {
    await expect(schema).toHaveValue("ocsf")
  } else {
    await expect(schema).toHaveValue("OCSF")
  }
})

test("settings saves retention when a legacy exclusion list exceeds the current limit", async ({ page, api }) => {
  const legacyPatterns = Array.from({ length: 65 }, (_, index) => `team-${index}`)
  const settings = {
    company_domains: ["monitored.example"], exclusion_patterns: legacyPatterns,
    artifact_retention_max_mb: 1, artifact_retention_ttl_days: 7, updated_at: "2030-01-01T10:00:00Z",
    output_settings: {},
  }
  api.stub("GET", "/settings", () => ({ json: settings }))
  api.stub("PATCH", "/settings", ({ body }) => {
    const patch = body as Partial<typeof settings>
    if (patch.exclusion_patterns && patch.exclusion_patterns.length > 64) {
      return { status: 422, json: { detail: "Exclusion pattern limit exceeded" } }
    }
    Object.assign(settings, patch)
    return { json: settings }
  })

  await visit(page, "Settings")
  const retention = page.getByLabel("Artifact retention days")
  await expect(retention).toHaveValue("7")
  await retention.fill("14")
  await page.getByRole("button", { name: "Save settings" }).click()
  await expect(page.getByRole("main").getByRole("status")).toHaveText("Settings saved")
  await expect(page.getByLabel("Exclusion patterns (one regex per line)")).toHaveValue(legacyPatterns.join("\n"))
  expect(settings.artifact_retention_ttl_days).toBe(14)
})
