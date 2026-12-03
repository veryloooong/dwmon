import type { Page } from "@playwright/test"

import { expect, findings, signIn, test } from "./workbench-fixture"

test.use({ role: "analyst" })

async function openFinding(page: Page) {
  await signIn(page)
  await page.getByRole("link", { name: "Findings" }).click()
  await page.getByRole("button", { name: `Open finding ${findings[0].username}` }).click()
  return page.getByRole("dialog", { name: "Finding details" })
}

test("triage offers the verification statuses accepted by the backend", async ({ page, api }) => {
  const drawer = await openFinding(page)
  const status = drawer.getByLabel("Verification Status")
  await expect(status).toBeVisible()
  const values = await status.locator("option").evaluateAll((elements) =>
    elements.map((option) => (option as HTMLOptionElement).value).sort(),
  )
  // These values are the FastAPI FindingUpdateRequest's VerificationStatus enum.
  expect(values).toEqual(["false_positive", "remediated", "unverified", "verified_invalid", "verified_valid"])
  expect(api.requests.some(({ path }) => path === "/findings")).toBe(true)
})

test("saving a triage update refreshes the finding and survives reload", async ({ page, api }) => {
  const drawer = await openFinding(page)
  const notes = drawer.getByLabel(/admin notes/i)
  await drawer.getByLabel("Verification Status").selectOption("remediated")
  await notes.fill("  Synthetic IAM review complete  ")

  await drawer.getByRole("button", { name: "Save changes" }).click()
  // The changed status in the table confirms the findings query refreshed after saving.
  const row = page.getByRole("row", { name: /alice@monitored.example/ })
  await expect(row.getByRole("cell", { name: "remediated", exact: true })).toBeVisible()
  const updates = api.requests.filter(({ method, path }) => method === "PATCH" && path === `/findings/${findings[0].id}`)
  expect(updates.map(({ body }) => body)).toEqual([{
    verification_status: "remediated",
    severity: "p2",
    admin_notes: "Synthetic IAM review complete",
  }])
  await page.reload()
  await expect(drawer.getByLabel("Verification Status")).toHaveValue("remediated")
  await expect(notes).toHaveValue("Synthetic IAM review complete")
})

test("soft delete requires a reason and removes the finding from active results", async ({ page, api }) => {
  const drawer = await openFinding(page)
  const reason = drawer.getByPlaceholder("Soft-delete reason")
  const remove = drawer.getByRole("button", { name: "Delete finding" })
  await reason.fill("   ")
  await expect(remove).toBeDisabled()
  expect(api.requests.filter(({ method }) => method === "DELETE")).toHaveLength(0)

  await reason.fill("  Synthetic duplicate  ")
  await remove.click()
  await expect(drawer).toHaveCount(0)
  await expect(page.getByRole("row", { name: /alice@monitored.example/ })).toHaveCount(0)
  await expect(page.getByRole("row", { name: /bob@monitored.example/ })).toBeVisible()
  const removals = api.requests.filter(({ method }) => method === "DELETE")
  expect(removals.map(({ path, body }) => ({ path, body }))).toEqual([
    { path: `/findings/${findings[0].id}`, body: { reason: "Synthetic duplicate" } },
  ])
})
