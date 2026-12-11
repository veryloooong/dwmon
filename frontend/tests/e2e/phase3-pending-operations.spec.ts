import type { Page } from "@playwright/test"
import { readFile } from "node:fs/promises"

import { choose, expect, findings, notification, paginated, run, signIn, source, stages, test, visit } from "./workbench-fixture"

const secondSource = { ...source, id: "30000000-0000-4000-8000-000000000002", name: "Second synthetic source" }
const secondRun = { ...run, id: "40000000-0000-4000-8000-000000000002", source_id: secondSource.id }

test("Overview uses full-dataset statistics even when the findings page is smaller", async ({ page, api }) => {
  api.stub("GET", "/findings", ({ params }) => ({ json: { ...paginated(findings, params), total: 12_345 } }))
  api.stub("GET", "/overview/stats", () => ({
    json: {
      findings_total: 12_345, new_findings_24h: 19, new_findings_7d: 74, quota_alerts: 2, running_jobs: 0,
      findings_by_source: [{ source_label: "Synthetic source", count: 12_345 }],
      findings_by_day: [{ date: "2030-01-01", count: 11 }, { date: "2030-01-02", count: 19 }],
    },
  }))

  await signIn(page)
  const expected = [
    ["Total findings", "12,345"], ["New findings in 24 hours", "19"],
    ["New findings in 7 days", "74"], ["Quota alerts", "2"],
  ]
  for (const [name, value] of expected) {
    const metric = page.getByRole("region", { name, exact: true })
    await expect(metric, `Overview should render the ${name} metric`).toContainText(value)
  }
  // A data table accompanying the chart exposes date/count pairs to the same users as the chart.
  const series = page.getByRole("region", { name: "Findings by day" })
  await expect(series.getByRole("row", { name: /2030-01-01.*11/ })).toBeVisible()
  await expect(series.getByRole("row", { name: /2030-01-02.*19/ })).toBeVisible()
  const bySource = page.getByRole("region", { name: "Findings by source" })
  await expect(bySource.getByRole("row", { name: /Synthetic source.*12,345/ })).toBeVisible()
  expect(api.requests.some(({ path }) => path === "/overview/stats")).toBe(true)
})

test("Runs applies the selected source ID on the server", async ({ page, api }) => {
  api.stub("GET", "/sources", () => ({ json: [source, secondSource] }))
  api.stub("GET", "/runs", ({ params }) => ({
    json: paginated(params.get("source_id") === secondSource.id ? [secondRun] : [run, secondRun], params),
  }))

  await visit(page, "Runs")
  await choose(page, page.getByLabel("Source", { exact: true }), secondSource.name)
  const table = page.getByRole("table")
  await expect(table.getByRole("link", { name: secondSource.name, exact: true })).toBeVisible()
  await expect(table.getByRole("link", { name: source.name, exact: true })).toHaveCount(0)
  expect(api.requests.some(({ path, params }) => path === "/runs" && params.get("source_id") === secondSource.id)).toBe(true)
})

test("Runs and the top bar update as scheduled and manual runs start and finish", async ({ page, api }) => {
  const scheduled = { ...run, trigger: "scheduled", status: "running", finished_at: null }
  const manual = { ...secondRun, trigger: "manual", status: "running", finished_at: null }
  let runs: (typeof run | typeof scheduled)[] = []
  api.stub("GET", "/sources", () => ({ json: [source, secondSource] }))
  api.stub("GET", "/runs", ({ params }) => ({ json: paginated(runs, params) }))
  api.stub("GET", "/overview/stats", () => ({
    json: {
      findings_total: 3, new_findings_24h: 0, new_findings_7d: 0, quota_alerts: 0,
      findings_by_source: [], findings_by_day: [], running_jobs: runs.filter(({ status }) => status === "running").length,
    },
  }))

  await page.clock.install()
  await visit(page, "Runs")
  const table = page.getByRole("table")
  const count = page.getByRole("status", { name: "Running jobs" })
  await expect(table).toContainText("No pipeline runs recorded yet.")
  await expect(count).toHaveText("0 running")

  // Start both runs after the Runs page is already open.
  runs = [scheduled, manual]
  await page.clock.fastForward(60_000)
  const scheduledRow = table.getByRole("row", { name: /scheduled/ })
  const manualRow = table.getByRole("row", { name: /manual/ })
  await expect(count).toHaveText("2 running")
  await expect(scheduledRow).toContainText("running")
  await expect(manualRow).toContainText("running")

  runs = [
    { ...scheduled, status: "succeeded", finished_at: run.finished_at },
    { ...manual, status: "failed", finished_at: run.finished_at },
  ]
  await page.clock.fastForward(60_000)
  await expect(count).toHaveText("0 running")
  await expect(scheduledRow).toContainText("succeeded")
  await expect(manualRow).toContainText("failed")
})

test("Re-run invokes the original source and navigates to the new run", async ({ page, api }) => {
  const restarted = { ...run, id: secondRun.id, trigger: "manual" }
  const triggerPath = `/sources/${source.id}/run`
  api.stub("POST", triggerPath, () => ({ json: restarted }))
  api.stub("GET", `/runs/${restarted.id}`, () => ({ json: restarted }))
  api.stub("GET", `/runs/${restarted.id}/stages`, () => ({
    json: stages.map((stage) => ({ ...stage, run_id: restarted.id })),
  }))

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  const rerun = page.getByRole("button", { name: "Re-run" })
  await expect(rerun, "Run detail should offer a manual rerun").toBeEnabled()
  await rerun.click()
  await expect(page).toHaveURL(new RegExp(`/runs/${restarted.id}$`))
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === triggerPath)).toHaveLength(1)
})

const logLines = [
  "[fetch] status=succeeded INFO Synthetic archive ready",
  "[ingest] status=succeeded INFO Synthetic row processed",
  "[output] status=failed ERROR Synthetic archive rejected",
]

async function openLogs(page: Page) {
  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  await page.getByRole("tab", { name: "Logs" }).click()
  const log = page.getByRole("log")
  await expect(log).toContainText(logLines.at(-1)!)
  return log
}

test("run log search and level filter compose", async ({ page, api }) => {
  api.stub("GET", `/runs/${run.id}/logs`, () => ({
    contentType: "text/event-stream", body: logLines.map((line) => `data: ${line}\n\n`).join(""),
  }))
  const log = await openLogs(page)
  const search = page.getByRole("searchbox", { name: "Search logs" })
  await expect(search, "Run detail should offer log search").toBeVisible()
  await search.fill("archive")
  await expect(log).toContainText(logLines[0])
  await expect(log).toContainText(logLines[2])
  await expect(log).not.toContainText(logLines[1])
  await choose(page, page.getByLabel("Log level"), "Error")
  await expect(log).toContainText(logLines[2])
  await expect(log).not.toContainText(logLines[0])
})

test("timestamped run logs preserve multiline excerpts and filter on event severity", async ({ page, api }) => {
  const timestamp = "2026-12-08T18:23:35+00:00"
  const excerpt = "Skipped archive\n  filename filter matched"
  const frames = [
    { timestamp, stage: "fetch", level: "INFO", message: "ERROR text in an informational event" },
    { timestamp, stage: "fetch", level: "ERROR", message: excerpt },
  ]
  api.stub("GET", `/runs/${run.id}/logs`, () => ({
    contentType: "text/event-stream",
    body: frames.map((event) => `data: ${JSON.stringify(event)}\n\n`).join(""),
  }))

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  await page.getByRole("tab", { name: "Logs" }).click()
  const log = page.getByRole("log")
  await expect(log).toContainText("ERROR text in an informational event")
  await expect.poll(() => log.textContent()).toContain(`${timestamp} [ERROR] [fetch] ${excerpt}`)
  await choose(page, page.getByLabel("Log level"), "Error")
  await expect(log).not.toContainText("ERROR text in an informational event")
  await expect(log).toContainText("filename filter matched")
})

for (const action of ["Copy", "Download"] as const) {
  test(`Run detail can ${action.toLowerCase()} the streamed logs`, async ({ page, api, context }) => {
    api.stub("GET", `/runs/${run.id}/logs`, () => ({
      contentType: "text/event-stream", body: logLines.map((line) => `data: ${line}\n\n`).join(""),
    }))
    await openLogs(page)
    const button = page.getByRole("button", { name: `${action} logs` })
    await expect(button, `Run detail should offer ${action.toLowerCase()} for completed logs`).toBeEnabled()
    const expected = logLines.join("\n")
    if (action === "Copy") {
      await context.grantPermissions(["clipboard-read", "clipboard-write"])
      await button.click()
      await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(expected)
    } else {
      const downloadEvent = page.waitForEvent("download")
      await button.click()
      const download = await downloadEvent
      expect(download.suggestedFilename()).toMatch(/\.txt$/)
      expect((await readFile(await download.path(), "utf8")).trimEnd()).toBe(expected)
    }
  })
}

test("the top bar reports running jobs and refreshes when they finish", async ({ page, api }) => {
  let active = 1
  api.stub("GET", "/overview/stats", () => ({
    json: { findings_total: 3, new_findings_24h: 0, new_findings_7d: 0, quota_alerts: 0,
      findings_by_source: [], findings_by_day: [], running_jobs: active },
  }))
  api.stub("GET", "/runs", ({ params }) => ({
    json: paginated([{ ...run, status: active ? "running" : "succeeded", finished_at: active ? null : run.finished_at }], params),
  }))
  await page.clock.install()
  await signIn(page)
  const jobs = page.getByRole("banner").getByRole("status", { name: "Running jobs" })
  await expect(jobs, "Top bar should report the active job").toContainText("1")
  active = 0
  // Advance the polling clock without a wall-clock delay or a page reload.
  await page.clock.fastForward(60_000)
  await expect(jobs).toContainText("0")
})

test("the notification bell opens an unread popover and marks a notice read in place", async ({ page, api }) => {
  let current = { ...notification }
  api.stub("GET", "/notifications", ({ params }) => ({
    json: paginated(params.get("unread_only") === "true" && current.read ? [] : [current], params),
  }))
  const markPath = `/notifications/${notification.id}/read`
  api.stub("PATCH", markPath, () => {
    current = { ...current, read: true }
    return { json: current }
  })
  await signIn(page)
  await page.getByRole("button", { name: "Notification bell" }).click()
  const popover = page.getByRole("dialog", { name: "Unread notifications" })
  await expect(popover, "The notification bell should open a popover").toContainText(notification.title)
  await popover.getByRole("button", { name: "Mark as read" }).click()
  await expect(popover).not.toContainText(notification.title)
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible()
  expect(api.requests.filter(({ method, path }) => method === "PATCH" && path === markPath)).toHaveLength(1)
})

for (const surface of ["bell popup", "Notifications page"]) {
  test(`Mark all as read clears multiple batches of alerts from the ${surface}`, async ({ page, api }) => {
    let alerts = Array.from({ length: 510 }, (_, index) => ({ ...notification, id: String(index), title: `Alert ${index}` }))
    api.stub("GET", "/notifications", ({ params }) => ({
      json: paginated(params.get("unread_only") === "true" ? alerts.filter((alert) => !alert.read) : alerts, params),
    }))
    api.stub("PATCH", "/notifications/read-all", () => {
      const batch = new Set(alerts.filter((alert) => !alert.read).slice(0, 500).map((alert) => alert.id))
      alerts = alerts.map((alert) => batch.has(alert.id) ? { ...alert, read: true } : alert)
      return { json: { marked: batch.size, has_more: alerts.some((alert) => !alert.read) } }
    })

    await visit(page, "Notifications")
    await page.getByRole("checkbox", { name: "Unread only" }).check()
    const main = page.getByRole("main")
    await expect(main.getByText("510 total")).toBeVisible()
    const bell = page.getByRole("button", { name: "Notification bell" })
    const popover = page.getByRole("dialog", { name: "Unread notifications" })
    if (surface === "bell popup") await bell.click()
    const controls = surface === "bell popup" ? popover : main
    await controls.getByRole("button", { name: "Mark all as read", exact: true }).click()

    await expect(main.getByText("0 total", { exact: true })).toBeVisible()
    if (surface === "Notifications page") await bell.click()
    await expect(popover.getByText("Unread notifications (0)")).toBeVisible()
    expect(api.requests.filter(({ method, path }) => method === "PATCH" && path.startsWith("/notifications"))
      .map(({ path }) => path)).toEqual(["/notifications/read-all", "/notifications/read-all"])
  })
}

test("Run detail shows metadata, findings tab, and cancels an active run", async ({ page, api }) => {
  let activeRun = { ...run, status: "running", finished_at: null as string | null, error_summary: null as string | null }
  api.stub("GET", "/runs", ({ params }) => ({ json: paginated([activeRun], params) }))
  api.stub("GET", `/runs/${run.id}`, () => ({ json: activeRun }))
  api.stub("POST", `/runs/${run.id}/cancel`, () => {
    activeRun = { ...activeRun, status: "cancelled", finished_at: run.finished_at, error_summary: "Cancelled by fixture-user" }
    return { json: activeRun }
  })
  api.stub("GET", "/findings", ({ params }) => ({
    json: paginated(params.get("run_id") === run.id ? [findings[0]] : findings, params),
  }))

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()

  await expect(page.getByRole("link", { name: `Source: ${source.name}` })).toBeVisible()
  await expect(page.getByText(activeRun.trigger)).toBeVisible()

  await page.getByRole("tab", { name: /Findings \(1\)/ }).click()
  const runFindingsTable = page.getByRole("region", { name: "Run findings" })
  await expect(runFindingsTable).toContainText(findings[0].username)

  await page.getByRole("button", { name: "Cancel run" }).click()
  await expect(page.getByText("Cancelled by fixture-user")).toBeVisible()
  await expect(page.getByRole("button", { name: "Cancel run" })).toHaveCount(0)
  expect(api.requests.filter(({ method, path }) => method === "POST" && path === `/runs/${run.id}/cancel`)).toHaveLength(1)
})

test("interrupted log stream reconnects and captures final events when the run finishes", async ({ page, api }) => {
  let activeRun = { ...run, status: "running", finished_at: null as string | null, error_summary: null as string | null }
  let logAttempts = 0
  api.stub("GET", "/runs", ({ params }) => ({ json: paginated([activeRun], params) }))
  api.stub("GET", `/runs/${run.id}`, () => ({ json: activeRun }))
  api.stub("GET", `/runs/${run.id}/logs`, () => {
    logAttempts += 1
    if (logAttempts === 1) {
      activeRun = { ...run, status: "succeeded" }
      return {
        contentType: "text/event-stream",
        body: `data: ${JSON.stringify({ timestamp: run.started_at, stage: "fetch", level: "INFO", message: "Collector started" })}\n\n`,
      }
    }
    return {
      contentType: "text/event-stream",
      body: [
        `data: ${JSON.stringify({ timestamp: run.started_at, stage: "fetch", level: "INFO", message: "Collector started" })}\n\n`,
        `data: ${JSON.stringify({ timestamp: run.finished_at, stage: "output", level: "INFO", message: "status=succeeded\npublished=3" })}\n\n`,
        "event: done\n\n",
      ].join(""),
    }
  })

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  await page.getByRole("tab", { name: "Logs" }).click()

  await expect(page.getByText(/\[output\] status=succeeded/)).toBeVisible({ timeout: 5000 })
  expect(logAttempts).toBe(2)
})

test("log stream capacity error retries while the run is active", async ({ page, api }) => {
  let activeRun = { ...run, status: "running", finished_at: null as string | null, error_summary: null as string | null }
  let logAttempts = 0
  api.stub("GET", "/runs", ({ params }) => ({ json: paginated([activeRun], params) }))
  api.stub("GET", `/runs/${run.id}`, () => ({ json: activeRun }))
  api.stub("GET", `/runs/${run.id}/logs`, () => {
    logAttempts += 1
    if (logAttempts === 1) {
      return { status: 429, json: { detail: "Too many concurrent log streams" } }
    }
    activeRun = { ...run, status: "succeeded" }
    return {
      contentType: "text/event-stream",
      body: [
        `data: ${JSON.stringify({ timestamp: run.started_at, stage: "fetch", level: "INFO", message: "Collector started" })}\n\n`,
        `data: ${JSON.stringify({ timestamp: run.finished_at, stage: "output", level: "INFO", message: "status=succeeded\npublished=3" })}\n\n`,
        "event: done\n\n",
      ].join(""),
    }
  })

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  await page.getByRole("tab", { name: "Logs" }).click()

  await expect(page.getByText(/\[output\] status=succeeded/)).toBeVisible({ timeout: 6000 })
  expect(logAttempts).toBe(2)
})

test("transient stream and status check failure still reconnects and captures final logs", async ({ page, api }) => {
  let activeRun = { ...run, status: "running", finished_at: null as string | null, error_summary: null as string | null }
  let logAttempts = 0
  let failNextStatus = false
  api.stub("GET", "/runs", ({ params }) => ({ json: paginated([activeRun], params) }))
  api.stub("GET", `/runs/${run.id}`, () => {
    if (failNextStatus) {
      failNextStatus = false
      return { status: 502, json: { detail: "Bad gateway" } }
    }
    return { json: activeRun }
  })
  api.stub("GET", `/runs/${run.id}/logs`, () => {
    logAttempts += 1
    if (logAttempts === 1) {
      failNextStatus = true
      return { status: 502, json: { detail: "Bad gateway" } }
    }
    activeRun = { ...run, status: "succeeded" }
    return {
      contentType: "text/event-stream",
      body: [
        `data: ${JSON.stringify({ timestamp: run.started_at, stage: "fetch", level: "INFO", message: "Collector started" })}\n\n`,
        `data: ${JSON.stringify({ timestamp: run.finished_at, stage: "output", level: "INFO", message: "status=succeeded\npublished=3" })}\n\n`,
        "event: done\n\n",
      ].join(""),
    }
  })

  await visit(page, "Runs")
  await page.getByRole("link", { name: source.name, exact: true }).click()
  await page.getByRole("tab", { name: "Logs" }).click()

  await expect(page.getByText(/\[output\] status=succeeded/)).toBeVisible({ timeout: 6000 })
  expect(logAttempts).toBe(2)
})
