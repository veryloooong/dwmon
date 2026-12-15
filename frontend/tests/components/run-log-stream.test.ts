import { afterEach, expect, it, vi } from "vitest"

import { streamRunLogs } from "../../src/api/client"

afterEach(() => vi.unstubAllGlobals())

it("delivers each log event as it arrives and preserves multiline text", async () => {
  const encoder = new TextEncoder()
  let source!: ReadableStreamDefaultController<Uint8Array>
  const stream = new ReadableStream<Uint8Array>({ start: (controller) => { source = controller } })
  vi.stubGlobal("fetch", async () => new Response(stream))
  const onLog = vi.fn()
  const consuming = streamRunLogs("test-run", onLog)
  const event = {
    timestamp: "2026-12-08T18:23:35+00:00",
    stage: "fetch",
    level: "WARN",
    message: "Skipped archive\n  filename filter matched",
  }

  source.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\r\n`))
  source.enqueue(encoder.encode("\r\n: heartbeat\n\n"))
  try {
    await vi.waitFor(() => expect(onLog).toHaveBeenCalledWith({
      level: "WARN",
      text: "2026-12-08T18:23:35+00:00 [WARN] [fetch] Skipped archive\n  filename filter matched",
    }))
    source.enqueue(encoder.encode("data: [fetch] INFO Legacy excerpt\ndata:   second line\n\n"))
  } finally {
    source.close()
    await consuming
  }

  expect(onLog).toHaveBeenLastCalledWith({ level: "INFO", text: "[fetch] INFO Legacy excerpt\n  second line" })
  expect(onLog).toHaveBeenCalledTimes(2)
})

it("parses SSE event id and sends after_id on resumed connections", async () => {
  const encoder = new TextEncoder()
  const urls: string[] = []
  vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    urls.push(url)
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('id: 42\ndata: {"timestamp":"2026-12-08T18:23:35+00:00","stage":"fetch","level":"INFO","message":"msg 42"}\n\n'))
        controller.enqueue(encoder.encode("event: done\n\n"))
        controller.close()
      },
    })
    return new Response(stream)
  })

  const received: unknown[] = []
  const completed = await streamRunLogs("test-run", (line) => received.push(line), undefined, 10)
  expect(completed).toBe(true)
  expect(urls).toEqual(["/api/v1/runs/test-run/logs?after_id=10"])
  expect(received).toEqual([
    { id: 42, level: "INFO", text: "2026-12-08T18:23:35+00:00 [INFO] [fetch] msg 42" },
  ])
})
