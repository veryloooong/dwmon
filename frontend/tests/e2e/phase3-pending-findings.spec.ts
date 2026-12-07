import { account, choose, expect, findings, paginated, run, source, test, visit } from "./workbench-fixture"

const pageCases = [
  { view: "Findings", endpoint: "/findings", row: (value: string) => ({ ...findings[0], username: value }) },
  { view: "Accounts", endpoint: "/accounts", row: (value: string) => ({ ...account, display_username: value }) },
  { view: "Runs", endpoint: "/runs", row: (value: string) => ({ ...run, error_summary: value }) },
  { view: "Audit log", endpoint: "/audit", row: (value: string) => ({
    actor: value, action: "settings.edit", target_type: "settings", target_id: null,
    diff: {}, created_at: "2030-01-01T10:00:00Z",
  }) },
]

for (const { view, endpoint, row } of pageCases) {
  test(`${view} requests the next server page and stops at the result boundary`, async ({ page, api }) => {
    api.stub("GET", endpoint, ({ params }) => {
      const limit = Number(params.get("limit") ?? 50)
      // One row beyond the requested page distinguishes server pagination from client slicing.
      const items = Array.from({ length: limit + 1 }, (_, index) => ({
        ...row(index === 0 ? "First result marker" : index === limit ? "Last result marker" : `Row ${index}`),
        id: `90000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
      }))
      return { json: paginated(items, params) }
    })

    await visit(page, view)
    const table = page.getByRole("table")
    await expect(table).toContainText("First result marker")
    await expect(table).not.toContainText("Last result marker")
    const previous = page.getByRole("button", { name: "Previous page" })
    const next = page.getByRole("button", { name: "Next page" })
    await expect(next, `${view} should have a server pagination control`).toBeEnabled()
    await expect(previous).toBeDisabled()

    await next.click()
    await expect(table).toContainText("Last result marker")
    await expect(table).not.toContainText("First result marker")
    const last = api.requests.filter(({ path }) => path === endpoint).at(-1)?.params
    expect(Number(last?.get("limit"))).toBeGreaterThan(0)
    expect(last?.get("offset")).toBe(last?.get("limit"))
    await expect(next).toBeDisabled()

    await previous.click()
    await expect(table).toContainText("First result marker")
    await expect(previous).toBeDisabled()
  })
}

const filterCases = [
  { label: "Identity class", query: "identity_class", value: "company_local", option: "Company local" },
  { label: "Password status", query: "password_status", value: "partial", option: "Partial" },
  { label: "Verification status", query: "verification_status", value: "remediated", option: "Remediated" },
  { label: "Source", query: "source_label", value: "Second synthetic source", option: "Second synthetic source" },
] as const

for (const { label, query, value, option } of filterCases) {
  test(`Findings sends the ${query} filter to the server and restores it from the URL`, async ({ page, api }) => {
    const rows = findings.map((finding, index) => index === 1 ? { ...finding, [query]: value } : finding)
    if (query === "source_label") {
      api.stub("GET", "/sources", () => ({
        json: [{ ...source, name: value }],
      }))
    }
    api.stub("GET", "/findings", ({ params }) => ({
      json: paginated(rows.filter((row) => !params.has(query) || row[query] === params.get(query)), params),
    }))

    await visit(page, "Findings")
    await choose(page, page.getByLabel(label, { exact: true }), option)
    await expect.poll(() => new URL(page.url()).searchParams.get(query)).toBe(value)
    await expect(page.getByRole("row", { name: /alice@monitored.example/ })).toHaveCount(0)
    await expect(page.getByRole("row", { name: /bob@monitored.example/ })).toBeVisible()

    const beforeReload = api.requests.length
    await page.reload()
    await expect(page.getByRole("row", { name: /bob@monitored.example/ })).toBeVisible()
    expect(api.requests.slice(beforeReload).some(({ path, params }) =>
      path === "/findings" && params.get(query) === value,
    )).toBe(true)
  })
}

test("a deleted finding can be restored through the include-deleted view", async ({ page, api }) => {
  const deleted = { ...findings[0], deleted_at: "2030-01-01T10:00:00Z", delete_reason: "Synthetic duplicate" }
  const restorePath = `/findings/${deleted.id}/restore`
  api.stub("GET", "/findings", ({ params }) => ({
    json: paginated(params.get("include_deleted") === "true" ? [deleted, findings[1]] : [findings[1]], params),
  }))

  await visit(page, "Findings")
  await expect(page.getByRole("row", { name: /bob@monitored.example/ })).toBeVisible()
  await expect(page.getByRole("row", { name: /alice@monitored.example/ })).toHaveCount(0)
  const includeDeleted = page.getByRole("checkbox", { name: "Include deleted" })
  await expect(includeDeleted, "Findings should offer access to soft-deleted rows").toBeVisible()
  await includeDeleted.check()
  await expect.poll(() => new URL(page.url()).searchParams.get("include_deleted")).toBe("true")
  await page.getByRole("button", { name: /open finding alice@monitored.example/i }).click()
  const drawer = page.getByRole("dialog", { name: "Finding details" })
  await expect(drawer).toContainText("Synthetic duplicate")
  // The active collection now contains the restored record even when the filter is cleared.
  api.stub("POST", restorePath, () => {
    const restored = { ...deleted, deleted_at: null, delete_reason: null }
    api.stub("GET", "/findings", ({ params }) => ({ json: paginated([restored, findings[1]], params) }))
    return { json: restored }
  })
  await drawer.getByRole("button", { name: "Restore finding" }).click()
  await expect.poll(() => api.requests.filter(({ method, path }) => method === "POST" && path === restorePath)).toHaveLength(1)
  await includeDeleted.uncheck()
  await expect(page.getByRole("row", { name: /alice@monitored.example/ })).toBeVisible()
})

for (const action of ["status", "delete"] as const) {
  test(`bulk ${action} applies only to the selected findings`, async ({ page, api }) => {
    const method = action === "status" ? "PATCH" : "DELETE"
    const selected = [findings[0], findings[2]]
    const records = new Map(findings.map((finding) => [finding.id, { ...finding }]))
    api.stub("GET", "/findings", ({ params }) => ({
      json: paginated([...records.values()].filter(({ deleted_at }) => !deleted_at), params),
    }))
    for (const finding of selected) {
      api.stub(method, `/findings/${finding.id}`, ({ body }) => {
        const updated = action === "status"
          ? { ...finding, ...(body as { verification_status: string }) }
          : { ...finding, deleted_at: "2030-01-01T10:00:00Z", delete_reason: (body as { reason: string }).reason }
        records.set(finding.id, updated)
        return { json: updated }
      })
    }
    await visit(page, "Findings")
    for (const finding of selected) {
      const select = page.getByRole("checkbox", { name: `Select ${finding.username}` })
      await expect(select, "Findings should support selecting rows for bulk triage").toBeEnabled()
      await select.check()
    }

    if (action === "status") {
      await page.getByRole("button", { name: "Bulk update status" }).click()
      const dialog = page.getByRole("dialog", { name: "Bulk update status" })
      await choose(page, dialog.getByLabel("Verification status"), "Remediated")
      await dialog.getByRole("button", { name: "Apply" }).click()
    } else {
      await page.getByRole("button", { name: "Bulk soft-delete" }).click()
      const dialog = page.getByRole("dialog", { name: "Bulk soft-delete" })
      await dialog.getByLabel("Reason").fill("   ")
      await expect(dialog.getByRole("button", { name: "Delete selected" })).toBeDisabled()
      await dialog.getByLabel("Reason").fill("  Synthetic duplicates  ")
      await dialog.getByRole("button", { name: "Delete selected" }).click()
    }
    const expectedBody = action === "status" ? { verification_status: "remediated" } : { reason: "Synthetic duplicates" }
    await expect.poll(() => api.requests
      .filter((entry) => entry.method === method && entry.path.startsWith("/findings/"))
      .map(({ path, body }) => ({ path, body }))
      .sort((left, right) => left.path.localeCompare(right.path)),
    ).toEqual(selected.map(({ id }) => ({ path: `/findings/${id}`, body: expectedBody })))
    for (const finding of selected) {
      const row = page.getByRole("row").filter({ hasText: finding.username })
      if (action === "status") await expect(row).toContainText("remediated")
      else await expect(row).toHaveCount(0)
    }
    await expect(page.getByRole("row").filter({ hasText: findings[1].username })).toContainText("unverified")
  })
}

test("bulk status reports a rejected row and refreshes the successful update", async ({ page, api }) => {
  const [first, second] = findings
  let updated = first
  api.stub("GET", "/findings", ({ params }) => ({ json: paginated([updated, second], params) }))
  api.stub("PATCH", `/findings/${first.id}`, () => {
    updated = { ...first, verification_status: "remediated" }
    return { json: updated }
  })
  // The other request has already persisted independently when one update fails.
  api.stub("PATCH", `/findings/${second.id}`, () => ({
    status: 409, json: { detail: "Synthetic update rejected" },
  }))

  await visit(page, "Findings")
  for (const finding of [first, second]) {
    await page.getByRole("checkbox", { name: `Select ${finding.username}` }).check()
  }
  await page.getByRole("button", { name: "Bulk update status" }).click()
  const dialog = page.getByRole("dialog", { name: "Bulk update status" })
  await choose(page, dialog.getByLabel("Verification status"), "Remediated")
  await dialog.getByRole("button", { name: "Apply" }).click()

  await expect.poll(() => api.requests.filter(({ method }) => method === "PATCH").map(({ path }) => path).sort())
    .toEqual([first, second].map(({ id }) => `/findings/${id}`))
  // Check the feedback and refreshed rows independently when only part of a batch succeeds.
  await expect.soft(page.getByRole("alert")).toContainText("Synthetic update rejected")
  await page.keyboard.press("Escape")
  await expect.soft(page.getByRole("row").filter({ hasText: first.username })).toContainText("remediated")
  await expect(page.getByRole("row").filter({ hasText: second.username })).toContainText("unverified")
})

test("drawer shows finding provenance and links to the account without revealing the password", async ({ page, api }) => {
  const withProvenance = {
    ...findings[0], victim_hash: "synthetic-victim-hash", external_record_id: "synthetic-record-17",
    legacy_metadata: { collector_batch: "synthetic-batch-9" },
  }
  api.stub("GET", "/findings", ({ params }) => ({ json: paginated([withProvenance], params) }))
  await visit(page, "Findings")
  await page.getByRole("button", { name: /open finding alice@monitored.example/i }).click()
  const drawer = page.getByRole("dialog", { name: "Finding details" })
  await expect(drawer).toContainText("synthetic-victim-hash")
  await expect(drawer).toContainText("synthetic-record-17")
  await expect(drawer).toContainText("synthetic-batch-9")
  await expect(drawer).toContainText(withProvenance.password_masked)
  await drawer.getByRole("link", { name: "View account" }).click()
  await expect(page).toHaveURL(new RegExp(`/accounts/${account.id}$`))
  await expect(page.getByRole("heading", { name: withProvenance.username })).toBeVisible()
  expect(api.requests.some(({ path }) => path.endsWith("/reveal"))).toBe(false)
})
