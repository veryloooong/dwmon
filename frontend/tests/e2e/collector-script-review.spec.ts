import { account, expect, test, visit } from "./workbench-fixture"

const id = "41000000-0000-4000-8000-000000000411"
const otherAdmin = "20000000-0000-4000-8000-000000000409"
const path = `/collector-scripts/${id}`
const code = "# synthetic script for review only"
const sha256 = "a4".repeat(32)

for (const ownsDraft of [true, false]) {
  test(ownsDraft ? "Uploader can review their draft but cannot approve it" : "Reviewer approves the displayed script digest", async ({ page, api }) => {
    let version = {
      id, name: "Synthetic review fixture", sha256, status: "draft",
      uploader_id: ownsDraft ? account.id : otherAdmin, reviewer_id: null,
      policy: { pages: { "fixture.example.invalid": ["/public"] }, downloads: {} },
    }
    api.stub("GET", "/collector-scripts", () => ({ json: [version] }))
    api.stub("GET", path, () => ({ json: { ...version, code } }))
    api.stub("POST", `${path}/approve`, () => {
      version = { ...version, status: "approved" }
      return { json: version }
    })

    await visit(page, "Sources")
    await page.getByRole("button", { name: "Collector scripts", exact: true }).click()
    const dialog = page.getByRole("dialog", { name: "Collector scripts" })
    await dialog.getByLabel("Review version").click()
    await page.getByRole("option", { name: /^Synthetic review fixture/ }).click()
    await expect(dialog.getByText(code, { exact: true })).toBeVisible()
    await expect(dialog.getByText(sha256, { exact: true })).toBeVisible()
    await expect(dialog.getByText(/fixture\.example\.invalid/)).toBeVisible()

    // Wait for the review detail before checking uploader eligibility.
    const approve = dialog.getByRole("button", { name: "Approve reviewed version" })
    if (ownsDraft) {
      await expect(approve).toHaveCount(0)
      expect(api.requests.some(({ path: endpoint }) => endpoint.endsWith("/approve"))).toBe(false)
    } else {
      await approve.click()
      await expect(approve).toHaveCount(0)
      const approval = api.requests.find(({ method, path: endpoint }) => method === "POST" && endpoint === `${path}/approve`)
      expect(approval?.body).toEqual({ sha256 })
    }
  })
}
