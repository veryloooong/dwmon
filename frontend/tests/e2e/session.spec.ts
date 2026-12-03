import { expect, signIn, test } from "./workbench-fixture"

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
  await page.getByRole("button", { name: "fixture-user (admin)", exact: true }).click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login$/)

  const requestCount = api.requests.length
  await page.goto("/findings")
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
  expect(api.requests.slice(requestCount)).toEqual([])
})
