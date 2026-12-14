import { draft, expect, signIn, test } from "./workbench-fixture"

test("assistant streams a preview and only dry-runs after explicit confirmation", async ({ page, api }) => {
  await signIn(page)
  await page.getByRole("button", { name: "Open assistant" }).click()
  const chat = page.getByRole("dialog", { name: "Assistant" })

  await chat.getByRole("textbox", { name: "Message" }).fill("Draft a synthetic source.")
  await chat.getByRole("button", { name: "Send" }).click()
  await expect(chat.getByRole("log")).toContainText("Draft ready.")
  await expect(chat.getByRole("region", { name: "Source draft" })).toContainText(draft.name)
  expect(api.requests.filter(({ path }) => path === "/assistant/drafts/dry-run")).toHaveLength(0)

  await chat.getByRole("button", { name: "Dry run" }).click()
  await expect(chat.getByRole("status")).toContainText(/succeeded/i)
  const dryRuns = api.requests.filter(({ path }) => path === "/assistant/drafts/dry-run")
  expect(dryRuns.map(({ body }) => body)).toEqual([draft])
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === "/sources")).toHaveLength(0)
})

test("assistant opens a populated editor without creating a source", async ({ page, api }) => {
  await signIn(page)
  await page.getByRole("button", { name: "Open assistant" }).click()
  await page.getByLabel("Message", { exact: true }).fill("Draft a web source")
  await page.getByRole("button", { name: "Send" }).click()
  await page.getByRole("button", { name: "Open in source editor" }).click()
  const modal = page.getByRole("dialog", { name: "New source" })
  await expect(modal.getByLabel("Name", { exact: true })).toHaveValue(draft.name)
  await expect(modal.getByLabel("Target URL")).toHaveValue(draft.config.base_url)
  await expect(modal.getByLabel("Item selector")).toHaveValue(".record")
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === "/sources")).toHaveLength(0)
})

test("history loads and clears without contacting the provider", async ({ page, api }) => {
  api.stub("GET", "/assistant/history", () => ({ json: [{ message: "Question", reply: "Earlier reply" }] }))
  api.stub("DELETE", "/assistant/history", () => ({ status: 204, body: "" }))
  await signIn(page)
  await page.getByRole("button", { name: "Open assistant" }).click()
  await expect(page.getByRole("log")).toContainText("Earlier reply")
  await page.getByRole("button", { name: "Clear chat" }).click()
  await expect(page.getByRole("log")).not.toContainText("Earlier reply")
  expect(api.requests.some(({ path }) => path === "/assistant/chat")).toBe(false)
})

test("admin configures provider without retaining the typed key", async ({ page, api }) => {
  api.stub("PUT", "/assistant/settings", () => ({ json: { endpoint_url: "https://provider.example.invalid/v1/chat/completions", model: "fixture-model", key_configured: true } }))
  await signIn(page)
  await page.getByRole("link", { name: "Settings" }).click()
  await expect(page.getByLabel("Provider model")).toHaveValue("fixture-model")
  const endpoint = page.getByRole("textbox", { name: /Chat Completions.*endpoint URL/ })
  await expect(endpoint).toHaveValue("https://provider.example.invalid/v1/chat/completions")
  const key = page.getByLabel("Provider API key", { exact: true })
  await key.fill("synthetic")
  const save = page.getByRole("button", { name: "Save provider" })
  await endpoint.fill("https://provider.example.invalid/gateway/conversation")
  await save.click()
  await expect(key).toHaveValue("")
  const saves = api.requests.filter(r => r.path === "/assistant/settings" && r.method === "PUT")
  expect(saves).toHaveLength(1)
  expect(saves[0].body).toMatchObject({ endpoint_url: "https://provider.example.invalid/gateway/conversation" })
})


test("tests the entered provider endpoint without saving settings", async ({ page, api }) => {
  api.stub("POST", "/assistant/settings/test", () => ({ json: { status: "ok" } }))
  await signIn(page)
  await page.getByRole("link", { name: "Settings" }).click()
  await page.getByRole("textbox", { name: /Chat Completions.*endpoint URL/ }).fill("https://provider.example.invalid/custom")
  const key = page.getByLabel("Provider API key", { exact: true })
  await key.fill("synthetic")
  await page.getByRole("button", { name: "Test connection" }).click()
  await expect(page.getByText("Test request succeeded")).toBeVisible()
  await expect(key).toHaveValue("synthetic")
  expect(api.requests.filter(r => r.path === "/assistant/settings/test").map(r => r.body)).toEqual([
    { endpoint_url: "https://provider.example.invalid/custom", model: "fixture-model", api_key: "synthetic" },
  ])
  expect(api.requests.filter(r => r.path === "/assistant/settings" && r.method === "PUT")).toHaveLength(0)
})

test("admin can remove configured assistant provider", async ({ page, api }) => {
  let removed = false
  api.stub("GET", "/assistant/settings", () => ({
    json: removed
      ? { endpoint_url: "", model: "", key_configured: false }
      : { endpoint_url: "https://provider.example.invalid/v1/chat/completions", model: "fixture-model", key_configured: true },
  }))
  api.stub("DELETE", "/assistant/settings", () => {
    removed = true
    return { status: 204, body: "" }
  })

  await signIn(page)
  await page.getByRole("link", { name: "Settings" }).click()
  const removeBtn = page.getByRole("button", { name: "Remove provider" })
  await expect(removeBtn).toBeVisible()
  await removeBtn.click()

  await expect(page.getByText("Provider removed")).toBeVisible()
  await expect(removeBtn).toHaveCount(0)
  await expect(page.getByLabel("Provider model")).toHaveValue("")
  expect(api.requests.filter(r => r.path === "/assistant/settings" && r.method === "DELETE")).toHaveLength(1)
})

test("assistant renders markdown tables and blocks raw HTML in replies", async ({ page, api }) => {
  const markdownReply = [
    "### Top findings",
    "",
    "| Source | Severity | Count |",
    "| --- | :---: | ---: |",
    "| **Telegram** | `p1_candidate` | 5 |",
    "",
    "<img src=x onerror=alert(1)> [bad](javascript:alert(1))",
  ].join("\n")

  api.stub("GET", "/assistant/history", () => ({
    json: [{ message: "Show summary table", reply: markdownReply }],
  }))
  await signIn(page)
  await page.getByRole("button", { name: "Open assistant" }).click()

  const log = page.getByRole("log")
  await expect(log.getByRole("heading", { level: 3, name: "Top findings" })).toBeVisible()
  await expect(log.getByRole("table")).toBeVisible()
  await expect(log.getByRole("columnheader", { name: "Source" })).toBeVisible()
  await expect(log.getByRole("cell", { name: "Telegram" })).toBeVisible()
  await expect(log.getByRole("cell", { name: "p1_candidate" })).toBeVisible()
  await expect(log.locator("img")).toHaveCount(0)
  await expect(log.locator("a")).toHaveCount(0)
})
