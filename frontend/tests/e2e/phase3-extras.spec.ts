import { account, expect, findings, signIn, test, visit } from "./workbench-fixture"

test("admin user management tab creates and disables users", async ({ page, api }) => {
  const users = [
    { id: account.id, username: "fixture-user", role: "admin", active: true },
    { id: "00000000-0000-0000-0000-000000000999", username: "analyst-1", role: "analyst", active: true },
  ]
  api.stub("GET", "/users", () => ({ json: users }))
  api.stub("POST", "/users", ({ body }) => {
    const payload = body as { username: string; role: string }
    const created = {
      id: "00000000-0000-0000-0000-000000000998",
      username: payload.username,
      role: payload.role,
      active: true,
    }
    users.push(created)
    return { status: 201, json: created }
  })
  api.stub("PATCH", "/users/00000000-0000-0000-0000-000000000999", ({ body }) => {
    Object.assign(users[1], body as Record<string, unknown>)
    return { json: users[1] }
  })

  await signIn(page)
  await page.getByRole("link", { name: "Users" }).click()
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible()
  await page.getByRole("button", { name: "New user" }).click()
  const dialog = page.getByRole("dialog", { name: "New user" })
  await dialog.getByLabel("Username").fill("new-viewer")
  await dialog.getByLabel("Password").fill("StrongPass99!")
  await dialog.getByRole("button", { name: "Create user" }).click()
  await expect(page.getByRole("cell", { name: "new-viewer" })).toBeVisible()

  await page.getByRole("row", { name: /analyst-1/ }).getByRole("button", { name: "Disable" }).click()
  await expect(page.getByRole("row", { name: /analyst-1/ })).toContainText("disabled")
})

test("account detail opens finding drawer on click", async ({ page, api }) => {
  await visit(page, "Accounts")
  await page.getByRole("link", { name: account.display_username }).click()
  await expect(page.getByRole("heading", { name: account.display_username })).toBeVisible()
  await page.getByRole("button", { name: `Open finding ${findings[0].domain}` }).click()
  const drawer = page.getByRole("dialog", { name: "Finding details" })
  await expect(drawer).toContainText(findings[0].domain)
  await expect(drawer).toContainText(findings[0].password_masked)
  expect(api.requests.some(({ path }) => path === `/accounts/${account.id}`)).toBe(true)
})

test("findings supports select-all and server sort parameters", async ({ page, api }) => {
  await visit(page, "Findings")
  const selectAll = page.getByRole("checkbox", { name: "Select all findings" })
  await selectAll.check()
  await expect(page.getByText(`${findings.length} selected`)).toBeVisible()
  await selectAll.uncheck()
  await expect(page.getByText(/selected/)).toHaveCount(0)

  await page.getByRole("button", { name: "Username" }).click()
  await expect.poll(() => api.requests.at(-1)?.params.get("sort_by")).toBe("username")
  await expect.poll(() => api.requests.at(-1)?.params.get("sort_dir")).toBe("asc")
})

test("accounts supports server sort parameters", async ({ page, api }) => {
  await visit(page, "Accounts")
  await page.getByLabel("Sort accounts by").selectOption("username")
  await page.getByLabel("Account sort order").selectOption("asc")
  await expect.poll(() => api.requests.at(-1)?.params.get("sort_by")).toBe("username")
  await expect.poll(() => api.requests.at(-1)?.params.get("sort_dir")).toBe("asc")
})

test("notifications are paginated and highlight error/critical tags in danger color", async ({ page, api }) => {
  const base = {
    body: "Synthetic alert body",
    run_id: null,
    finding_id: null,
    read: false,
    created_at: "2030-01-01T00:00:00Z",
  }
  const errNotice = { ...base, id: "00000000-0000-0000-0000-000000000801", level: "error", title: "Source failed" }
  const critNotice = { ...base, id: "00000000-0000-0000-0000-000000000802", level: "critical", title: "Critical leak" }
  api.stub("GET", "/notifications", () => ({
    json: { items: [errNotice, critNotice], total: 60, limit: 50, offset: 0 },
  }))

  await visit(page, "Notifications")
  const errPill = page.locator(".dw-pill", { hasText: "error" }).first()
  await expect(errPill).toBeVisible()
  await expect(errPill).toHaveCSS("color", "rgb(250, 82, 82)")
  const critPill = page.locator(".dw-pill", { hasText: "critical" }).first()
  await expect(critPill).toHaveCSS("color", "rgb(250, 82, 82)")
  await expect(page.getByRole("button", { name: "Next page" })).toBeEnabled()
  await page.getByRole("button", { name: "Next page" }).click()
  await expect.poll(() => api.requests.at(-1)?.params.get("offset")).toBe("50")
})
