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
  api.stub("PUT", "/assistant/settings", () => ({ json: { base_url: "https://provider.example.invalid/v1", model: "fixture-model", key_configured: true } }))
  await signIn(page)
  await page.getByRole("link", { name: "Settings" }).click()
  await expect(page.getByLabel("Provider model")).toHaveValue("fixture-model")
  const key = page.getByLabel("Provider API key", { exact: true })
  await key.fill("synthetic")
  await page.getByRole("button", { name: "Save provider" }).click()
  await expect(key).toHaveValue("")
  expect(api.requests.filter(r => r.path === "/assistant/settings" && r.method === "PUT")).toHaveLength(1)
})
