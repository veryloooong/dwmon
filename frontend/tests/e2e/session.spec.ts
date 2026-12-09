import { expect, signIn, test } from "./workbench-fixture"

test("the login heading displays the radar icon", async ({ page, api }) => {
  await page.goto("/login")

  const icon = page.getByRole("heading", { name: "DWMON", exact: true }).locator("img")
  await expect(icon).toBeVisible()
  await expect(icon).toHaveAttribute("src", "/favicon.svg")
  await icon.evaluate((image: HTMLImageElement) => image.decode())
  expect(api.requests).toEqual([])
})

test("the top-bar home link displays the radar icon", async ({ page, api }) => {
  await signIn(page)

  const brand = page.getByRole("banner").getByRole("link", { name: "DWMON", exact: true })
  await expect(brand).toHaveAttribute("href", "/")
  const icon = brand.locator("img")
  await expect(icon).toBeVisible()
  await expect(icon).toHaveAttribute("src", "/favicon.svg")
  await icon.evaluate((image: HTMLImageElement) => image.decode())
  expect(api.requests.some(({ path }) => path === "/auth/login")).toBe(true)
})

test("a rejected login reports the error without loading protected data", async ({ page, api }) => {
  await page.goto("/findings")
  await expect(page).toHaveURL(/\/login$/)
  await page.getByLabel("Username", { exact: true }).fill("fixture-user")
  await page.getByLabel("Password", { exact: true }).fill("synthetic-wrong-password")
  await page.getByRole("button", { name: "Sign in" }).click()

  await expect(page.getByRole("alert")).toContainText("Invalid credentials")
  expect(api.requests.map(({ path }) => path)).toEqual(["/auth/login"])
})

test("signing out blocks a later visit to a protected URL", async ({ page, api }) => {
  api.stub("POST", "/auth/logout", () => ({ status: 204, body: "", contentType: "text/plain" }))
  await signIn(page)
  await page.getByRole("button", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login$/)
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === "/auth/logout")).toHaveLength(1)

  const requestCount = api.requests.length
  await page.goto("/findings")
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
  expect(api.requests.slice(requestCount)).toEqual([])
})

test("a failed server sign-out can be retried", async ({ page, api }) => {
  api.stub("POST", "/auth/logout", () => ({ status: 503, json: { detail: "Temporarily unavailable" } }))
  await signIn(page)
  const signOut = page.getByRole("button", { name: "Sign out" })
  await signOut.click()
  await expect(page.getByRole("alert")).toContainText("Sign-out failed")
  await expect(signOut).toBeEnabled()

  api.stub("POST", "/auth/logout", () => ({ status: 204, body: "", contentType: "text/plain" }))
  await signOut.click()
  await expect(page).toHaveURL(/\/login$/)
})

test.describe("read-only notifications", () => {
  test.use({ role: "read_only" })

  test("viewers can see alerts without mark-as-read controls", async ({ page, api }) => {
    await signIn(page)
    await page.getByRole("button", { name: "Notification bell" }).click()
    const popover = page.getByRole("dialog", { name: "Unread notifications" })
    await expect(popover.getByText("Synthetic ingestion completed")).toBeVisible()
    await expect(popover.getByRole("button", { name: "Mark as read" })).toHaveCount(0)
    await expect(popover.getByRole("button", { name: "Mark all as read" })).toHaveCount(0)

    await popover.getByRole("button", { name: "View all" }).click()
    const main = page.getByRole("main")
    await expect(main.getByRole("heading", { name: "Notifications" })).toBeVisible()
    await expect(main.getByText("Synthetic ingestion completed")).toBeVisible()
    await expect(main.getByRole("button", { name: "Mark as read" })).toHaveCount(0)
    await expect(main.getByRole("button", { name: "Mark all as read" })).toHaveCount(0)
    expect(api.requests.some(({ method, path }) => method === "PATCH" && path.endsWith("/read"))).toBe(false)
  })
})
