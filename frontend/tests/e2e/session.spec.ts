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
  await signIn(page)
  await page.getByRole("button", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login$/)

  const requestCount = api.requests.length
  await page.goto("/findings")
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
  expect(api.requests.slice(requestCount)).toEqual([])
})
