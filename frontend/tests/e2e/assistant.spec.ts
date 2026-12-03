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
