import { account, expect, findings, notification, paginated, signIn, test, visit } from "./workbench-fixture"

test("admin can quick-jump to a System view from the grouped sidebar", async ({ page, api }) => {
  await signIn(page)
  const nav = page.getByRole("navigation")
  await expect(nav.getByText("Features", { exact: true })).toBeVisible()
  await expect(nav.getByText("System", { exact: true })).toBeVisible()

  // Quick jump must include routes from the second group after the sidebar is split.
  await page.getByRole("button", { name: /Quick jump/ }).click()
  await page.getByPlaceholder("Jump to view or filter...").fill("Audit log")
  await page.getByRole("button", { name: /^Audit log/ }).click()
  await expect(page.getByRole("heading", { name: "Audit log", exact: true })).toBeVisible()
  await expect.poll(() => api.requests.some(({ path }) => path === "/audit")).toBe(true)
})

test("admin user management tab creates and disables users", async ({ page, api }) => {
  const users = [
    { id: account.id, username: "fixture-user", role: "admin", active: true },
    { id: "00000000-0000-4000-8000-000000000002", username: "second-admin", role: "admin", active: true },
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
    Object.assign(users[2], body as Record<string, unknown>)
    return { json: users[2] }
  })

  await signIn(page)
  await page.getByRole("link", { name: "Users" }).click()
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible()
  // Other admin password reset is disabled in UI (host CLI only).
  await expect(
    page.getByRole("row", { name: /second-admin/ }).getByRole("button", { name: "Reset password" }),
  ).toBeDisabled()

  await page.getByRole("button", { name: "New user" }).click()
  const dialog = page.getByRole("dialog", { name: "New user" })
  const roleOptions = await dialog.getByLabel("Role").locator("option").allTextContents()
  expect(roleOptions).not.toContain("Admin")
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

test.describe("read-only workbench", () => {
  test.use({ role: "read_only" })

  test("read-only Quick jump hides admin views and still opens Sources", async ({ page, api }) => {
    await signIn(page)
    await page.getByRole("button", { name: /Quick jump/ }).click()
    const search = page.getByPlaceholder("Jump to view or filter...")

    // Search each admin route so result limits cannot hide an unauthorized action.
    for (const label of ["Users", "Audit log", "Settings"]) {
      await search.fill(label)
      await expect(page.getByText("No matching views...")).toBeVisible()
    }

    await search.fill("Sources")
    await page.getByRole("button", { name: /^Sources/ }).click()
    await expect(page.getByRole("heading", { name: "Sources", exact: true })).toBeVisible()
    expect(api.requests.some(({ path }) => path === "/users" || path === "/audit")).toBe(false)
  })

  for (const [label, path] of [["Users", "/users"], ["Audit log", "/audit"], ["Settings", "/settings"]]) {
    test(`direct ${label} URL does not load admin data`, async ({ page, api }) => {
      await signIn(page)
      await expect(page.getByRole("link", { name: label, exact: true })).toHaveCount(0)

      // A bookmark must enforce the same role restriction as the sidebar.
      await page.goto(path)
      await expect(page.getByText("Admin access required.")).toBeVisible()
      expect(api.requests.some((request) => request.path === path)).toBe(false)
    })
  }

  test("a read-only Findings bookmark ignores the include-deleted filter", async ({ page, api }) => {
    await signIn(page)
    await page.goto("/findings?include_deleted=true")

    // Wait for results before checking what the bookmarked URL sent to the API.
    await expect(page.getByRole("table")).toContainText(findings[0].username)
    await expect(page.getByRole("checkbox", { name: "Include deleted" })).toHaveCount(0)
    const requests = api.requests.filter(({ path }) => path === "/findings")
    expect(requests.length).toBeGreaterThan(0)
    expect(requests.some(({ params }) => params.has("include_deleted"))).toBe(false)
  })

  test("account finding deep link supports keyboard navigation without exposing analyst controls", async ({ page, api }) => {
    const [first, second] = findings
    api.stub("GET", `/accounts/${account.id}`, () => ({ json: { account, findings: [first, second] } }))
    await signIn(page)
    await page.goto(`/accounts/${account.id}?finding=${second.id}`)

    const drawer = page.getByRole("dialog", { name: "Finding details" })
    await expect(drawer).toContainText(second.username)
    await expect(drawer).toContainText(second.password_masked)
    await expect(drawer.getByRole("button", { name: "Reveal password" })).toHaveCount(0)
    await expect(drawer.getByText("Analyst Triage")).toHaveCount(0)

    // Keyboard navigation changes the linked finding and stays inside the account.
    await page.keyboard.press("k")
    await expect(drawer).toContainText(first.username)
    await expect(page).toHaveURL(new RegExp(`finding=${first.id}$`))
    await page.keyboard.press("j")
    await expect(drawer).toContainText(second.username)
    await page.keyboard.press("Escape")
    await expect(drawer).toHaveCount(0)
    await expect(page).toHaveURL(new RegExp(`/accounts/${account.id}$`))
  })
})

test("findings select-all shows mixed state and only clears the current page", async ({ page, api }) => {
  const [first, second, third] = findings
  // Two rows per page lets the test distinguish mixed selection from off-page selection.
  api.stub("GET", "/findings", ({ params }) => ({
    json: paginated([first, second, third], new URLSearchParams({
      offset: params.get("offset") ?? "0",
      limit: "2",
    })),
  }))
  await visit(page, "Findings")
  const selectAll = page.getByRole("checkbox", { name: "Select all findings" })
  const firstRow = page.getByRole("checkbox", { name: `Select ${first.username}` })
  await firstRow.check()
  await expect(selectAll).toHaveJSProperty("indeterminate", true)
  await selectAll.check()
  await expect(page.getByRole("checkbox", { name: `Select ${second.username}` })).toBeChecked()

  await page.getByRole("button", { name: "Next page" }).click()
  const thirdRow = page.getByRole("checkbox", { name: `Select ${third.username}` })
  await expect(thirdRow).not.toBeChecked()
  await selectAll.check()
  await expect(page.getByText("3 selected", { exact: true })).toBeVisible()
  await selectAll.uncheck()
  await expect(thirdRow).not.toBeChecked()

  await page.getByRole("button", { name: "Previous page" }).click()
  await expect(firstRow).toBeChecked()
  await expect(selectAll).toBeChecked()
})

test("findings header sorting resets the page and preserves the URL filter", async ({ page, api }) => {
  const [first, second, third] = findings
  api.stub("GET", "/findings", ({ params }) => {
    const rows = params.get("sort_dir") === "asc" ? [first, second, third] : [third, second, first]
    const offset = Number(params.get("offset") ?? "0")
    return { json: { items: rows.slice(offset, offset + 1), total: rows.length, limit: 1, offset } }
  })
  await signIn(page)
  await page.goto("/findings?domain=monitored.example&offset=1")
  await expect(page.getByRole("cell", { name: second.username, exact: true })).toBeVisible()

  // The browser URL and displayed server page should agree after both clicks.
  const usernameHeader = page.getByRole("button", { name: /^Username/ })
  await usernameHeader.click()
  await expect(page.getByRole("cell", { name: first.username, exact: true })).toBeVisible()
  await expect(page).toHaveURL(({ searchParams }) =>
    searchParams.get("domain") === "monitored.example" && searchParams.get("sort_by") === "username"
    && searchParams.get("sort_dir") === "asc" && !searchParams.has("offset"),
  )
  await usernameHeader.click()
  await expect(page.getByRole("cell", { name: third.username, exact: true })).toBeVisible()
  await expect(page).toHaveURL(({ searchParams }) =>
    searchParams.get("domain") === "monitored.example" && searchParams.get("sort_by") === "username"
    && (searchParams.get("sort_dir") ?? "desc") === "desc" && !searchParams.has("offset"),
  )
})

test("failed password reset keeps the dialog open for retry", async ({ page, api }) => {
  const user = {
    id: "00000000-0000-0000-0000-000000000997", username: "synthetic-reset-target", role: "analyst", active: true,
  }
  api.stub("GET", "/users", () => ({ json: [user] }))
  api.stub("PATCH", `/users/${user.id}`, () => ({ status: 409, json: { detail: "Synthetic reset rejected" } }))

  await visit(page, "Users")
  await page.getByRole("button", { name: "Reset password" }).click()
  const dialog = page.getByRole("dialog", { name: `Reset password: ${user.username}` })
  await dialog.getByLabel("New password").fill("SyntheticReplacement123!")
  await dialog.getByRole("button", { name: "Save password" }).click()

  // A rejected mutation must give the admin feedback and a route to retry in place.
  await expect(page.getByText("Synthetic reset rejected", { exact: false })).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Save password" })).toBeVisible({ timeout: 2000 })
})

test("marking the last unread notification on a later page returns to a valid page", async ({ page, api }) => {
  const notices = Array.from({ length: 51 }, (_, index) => ({
    ...notification, id: `${notification.id.slice(0, -3)}${String(index).padStart(3, "0")}`,
    title: `Synthetic notice ${index + 1}`,
  }))
  const last = notices[50]
  api.stub("GET", "/notifications", ({ params }) => ({
    json: paginated(params.get("unread_only") === "true" ? notices.filter(({ read }) => !read) : notices, params),
  }))
  api.stub("PATCH", `/notifications/${last.id}/read`, () => {
    last.read = true
    return { json: last }
  })

  await visit(page, "Notifications")
  await page.getByRole("checkbox", { name: "Unread only" }).check()
  await page.getByRole("button", { name: "Next page" }).click()
  await expect(page.getByText(last.title, { exact: true })).toBeVisible()
  await page.getByRole("button", { name: "Mark as read" }).click()

  // The unread count drops to exactly one page, so the old offset is out of range.
  await expect(page.getByText(last.title, { exact: true })).toHaveCount(0)
  await expect(page.getByText("Showing 1–50 of 50", { exact: true })).toBeVisible({ timeout: 2000 })
})

test("sources table shows Edit action and telegram form exposes max_gb, keyword filters, and schema reference", async ({ page, api }) => {
  const tgSource = {
    id: "00000000-0000-0000-0000-000000000777",
    name: "telegram-example-archive-channel",
    kind: "telegram_channel",
    enabled: true,
    cron_expr: "5 9 * * *",
    catch_up: true,
    config: { channel: "1000000003", max_gb: 4 },
  }
  api.stub("GET", "/sources", () => ({ json: [tgSource] }))
  api.stub("PATCH", `/sources/${tgSource.id}`, ({ body }) => {
    Object.assign(tgSource, body as Record<string, unknown>)
    return { json: tgSource }
  })

  await visit(page, "Sources")
  const editBtn = page.getByRole("button", { name: "Edit telegram-example-archive-channel" })
  await expect(editBtn).toHaveText("Edit")
  await editBtn.click()

  const dialog = page.getByRole("dialog", { name: "Edit telegram-example-archive-channel" })
  await dialog.getByRole("button", { name: "Schema reference" }).click()
  await expect(dialog.getByRole("region", { name: "Config schema reference" })).toContainText("exclude_filename_keywords")

  await dialog.getByLabel("Max file size (GB)").fill("2")
  await dialog.getByLabel("Exclude filename keywords").fill("cookies, token, cards")
  await dialog.getByRole("button", { name: "Save" }).click()

  await expect.poll(() =>
    api.requests.find(({ method, path }) => method === "PATCH" && path === `/sources/${tgSource.id}`)?.body,
  ).toMatchObject({
    config: { channel: "1000000003", max_gb: 2, exclude_filename_keywords: ["cookies", "token", "cards"] },
  })
})

test("source modal rejects invalid config and omits retired kinds", async ({
  page,
  api,
}) => {
  const tgSource = {
    id: "00000000-0000-0000-0000-000000000778",
    name: "telegram-example-archive-channel",
    kind: "telegram_channel",
    enabled: true,
    cron_expr: "5 9 * * *",
    catch_up: true,
    config: { channel: "1000000003", max_gb: 2, exclude_filename_keywords: ["cookies"] },
    checkpoint: {},
    quota_state: {},
  }
  const retiredSource = {
    ...tgSource,
    id: "00000000-0000-0000-0000-000000000779",
    name: "retired-fixture",
    kind: "secretline",
    enabled: false,
    config: {},
  }
  api.stub("GET", "/sources", () => ({ json: [tgSource, retiredSource] }))

  await visit(page, "Sources")
  const retiredRow = page.getByRole("row", { name: /retired-fixture/ })
  await expect(retiredRow.getByText("secretline (retired)")).toBeVisible()
  await expect(retiredRow.getByRole("button", { name: "Edit retired-fixture" })).toBeDisabled()
  await expect(retiredRow.getByRole("button", { name: "Run" })).toBeDisabled()
  await page.getByRole("button", { name: "Edit telegram-example-archive-channel" }).click()

  const dialog = page.getByRole("dialog", { name: "Edit telegram-example-archive-channel" })
  await dialog.getByRole("tab", { name: "JSON" }).click()
  await dialog.getByLabel("Source JSON").fill(JSON.stringify({ config: tgSource.config, typo: true }))
  await expect(dialog.getByText("Unknown source setting: typo")).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled()
  await dialog.getByLabel("Source JSON").fill(
    JSON.stringify({
      enabled: tgSource.enabled,
      cron_expr: tgSource.cron_expr,
      catch_up: tgSource.catch_up,
      config: { channel: "1000000003", exclude_filename_keywords: "token" },
    }),
  )
  await expect(dialog.getByText("config.exclude_filename_keywords must be an array of strings")).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled()
  await dialog.getByRole("button", { name: "Close" }).click()

  await page.getByRole("button", { name: "New source" }).click()
  const createDialog = page.getByRole("dialog", { name: "New source" })
  const kindOptions = await createDialog.getByLabel("Source kind").locator("option").allTextContents()
  expect(kindOptions).toContain("Telegram channel")
  expect(kindOptions).toContain("Scripted")
  expect(kindOptions).not.toContain("Secretline")
  expect(kindOptions).not.toContain("Telegram bot")
})

test("settings script cookies handles 204 delete and refreshes list cleanly", async ({ page, api }) => {
  let cookies = [
    { host: "secretline.top", cookie_length: 97, updated_at: "2026-12-10T09:00:00Z" },
  ]
  api.stub("GET", "/script-cookies", () => ({ json: cookies }))
  api.stub("DELETE", "/script-cookies/secretline.top", () => {
    cookies = []
    return { status: 204, body: "" }
  })

  await visit(page, "Settings")
  await expect(page.getByText("secretline.top")).toBeVisible()
  await page.getByRole("button", { name: "Remove" }).click()

  await expect(page.getByText("Removed session cookie for secretline.top.")).toBeVisible()
  await expect(page.getByText("Remove failed")).toHaveCount(0)
  await expect(page.getByText("No scripted collector cookies configured.")).toBeVisible()
})

test("settings interactive Telegram login adds session via OTP + 2FA and removes cleanly", async ({ page, api }) => {
  let sessions = [
    { name: "tg", is_default: true, in_use: true, updated_at: "2026-12-10T09:00:00Z" },
  ]
  api.stub("GET", "/telegram-sessions", () => ({ json: sessions }))
  api.stub("POST", "/telegram-sessions/login/start", ({ body }) => {
    const req = body as { name: string; phone: string }
    expect(req).toEqual({ name: "tg-sim2", phone: "+15550001111" })
    return { json: { login_id: "login-xyz", status: "code_required", session: null } }
  })
  api.stub("POST", "/telegram-sessions/login/login-xyz/verify", ({ body }) => {
    const req = body as { code?: string; password?: string }
    if (req.code === "54321") {
      return { json: { login_id: "login-xyz", status: "password_required", session: null } }
    }
    if (req.password === "Synthetic2faPass!") {
      const added = { name: "tg-sim2", is_default: false, in_use: false, updated_at: "2026-12-11T03:00:00Z" }
      sessions = [...sessions, added]
      return { json: { login_id: "login-xyz", status: "completed", session: added } }
    }
    return { status: 422, json: { detail: "Unexpected payload" } }
  })
  api.stub("DELETE", "/telegram-sessions/tg-sim2", () => {
    sessions = sessions.filter((s) => s.name !== "tg-sim2")
    return { status: 204, body: "" }
  })

  await visit(page, "Settings")
  await expect(page.getByText("Telegram Sessions (1)")).toBeVisible()
  await expect(page.getByRole("button", { name: "Remove Telegram session tg" })).toBeDisabled()

  await page.getByRole("button", { name: "Add session" }).click()
  const dialog = page.getByRole("dialog", { name: "Add Telegram session" })
  await dialog.getByLabel("Session name").fill("tg-sim2")
  await dialog.getByLabel("Phone number").fill("+15550001111")
  await dialog.getByRole("button", { name: "Send code" }).click()

  await dialog.getByLabel("Verification code").fill("54321")
  await dialog.getByRole("button", { name: "Verify code" }).click()

  await dialog.getByLabel("2FA password").fill("Synthetic2faPass!")
  await dialog.getByRole("button", { name: "Complete login" }).click()

  await expect(page.getByText('Added Telegram session "tg-sim2" — available to workers immediately.')).toBeVisible()
  await expect(page.getByText("Telegram Sessions (2)")).toBeVisible()

  await page.getByRole("button", { name: "Remove Telegram session tg-sim2" }).click()
  await expect(page.getByText('Removed Telegram session "tg-sim2".')).toBeVisible()
  await expect(page.getByText("Telegram Sessions (1)")).toBeVisible()
})

test("source edit modal resets seen items and optional last_run checkpoint", async ({ page, api }) => {
  let tgSource = {
    id: "00000000-0000-0000-0000-000000000780",
    name: "telegram-checkpoint-reset-fixture",
    kind: "telegram_channel",
    enabled: true,
    cron_expr: "5 9 * * *",
    catch_up: true,
    config: { channel: "1000000004", max_gb: 4 },
    checkpoint: { seen: [101, 102, 103], last_run: "2026-12-14 02:00:00" } as Record<string, unknown>,
    quota_state: {},
    updated_at: "2026-12-14T02:00:00Z",
  }
  api.stub("GET", "/sources", () => ({ json: [tgSource] }))
  api.stub("GET", "/telegram-sessions", () => ({ json: [] }))
  api.stub("POST", `/sources/${tgSource.id}/reset-checkpoint`, ({ body }) => {
    const req = body as { clear_last_run?: boolean }
    tgSource = {
      ...tgSource,
      checkpoint: req.clear_last_run ? {} : { last_run: tgSource.checkpoint.last_run },
    }
    return { json: tgSource }
  })

  await visit(page, "Sources")
  await page.getByRole("button", { name: "Edit telegram-checkpoint-reset-fixture" }).click()

  const dialog = page.getByRole("dialog", { name: "Edit telegram-checkpoint-reset-fixture" })
  await expect(dialog.getByText("Seen items: 3 · Last run: 2026-12-14 02:00:00")).toBeVisible()

  await dialog.getByRole("button", { name: "Reset seen" }).click()
  await expect(dialog.getByText("Seen items: 0 · Last run: 2026-12-14 02:00:00")).toBeVisible()
  await expect(dialog.getByText("Seen items cleared")).toBeVisible()

  await dialog.getByLabel("Also reset last_run").check()
  await dialog.getByRole("button", { name: "Reset seen" }).click()
  await expect(dialog.getByText("Seen items: 0 · Last run: —")).toBeVisible()
  await expect(dialog.getByText("Checkpoint reset (seen items and last_run cleared)")).toBeVisible()

  const calls = api.requests
    .filter(({ method, path }) => method === "POST" && path === `/sources/${tgSource.id}/reset-checkpoint`)
    .map(({ body }) => body)
  expect(calls).toEqual([{ clear_last_run: false }, { clear_last_run: true }])
})
