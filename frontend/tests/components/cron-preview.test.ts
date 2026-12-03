import { describe, expect, it } from "vitest"

import { getNextCronRuns } from "../../src/utils/cron"

describe("UTC cron preview", () => {
  it("applies steps and ranges and starts after the current occurrence", () => {
    const from = new Date("2030-01-02T05:15:00Z")
    const dates = getNextCronRuns("*/15 5-6 * * *", 4, from)
    expect(dates.map((date) => date.toISOString())).toEqual([
      "2030-01-02T05:30:00.000Z",
      "2030-01-02T05:45:00.000Z",
      "2030-01-02T06:00:00.000Z",
      "2030-01-02T06:15:00.000Z",
    ])
  })

  it("matches either restricted day field and accepts Sunday as 7", () => {
    const from = new Date("2026-01-11T05:00:00Z")
    const dates = getNextCronRuns("0 5 13 * 7", 3, from)
    expect(dates.map((date) => date.toISOString())).toEqual([
      "2026-01-13T05:00:00.000Z",
      "2026-01-18T05:00:00.000Z",
      "2026-01-25T05:00:00.000Z",
    ])
  })

  it("returns five dates for an annual schedule", () => {
    const from = new Date("2030-01-02T12:00:00Z")
    expect(getNextCronRuns("0 5 1 1 *", 5, from).map((date) => date.toISOString())).toEqual([
      "2031-01-01T05:00:00.000Z",
      "2032-01-01T05:00:00.000Z",
      "2033-01-01T05:00:00.000Z",
      "2034-01-01T05:00:00.000Z",
      "2035-01-01T05:00:00.000Z",
    ])
  })

  it("rejects a malformed numeric token instead of scheduling its numeric prefix", () => {
    const from = new Date("2030-01-02T12:00:00Z")
    expect(getNextCronRuns("15junk 6 * * *", 5, from)).toEqual([])
  })
})
