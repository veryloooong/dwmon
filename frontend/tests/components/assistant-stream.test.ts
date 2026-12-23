import { afterEach, describe, expect, it, vi } from "vitest"

import { streamChat } from "../../src/api/assistant"

afterEach(() => vi.unstubAllGlobals())

function sseResponse(chunks: string[]) {
  const encoder = new TextEncoder()
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk))
      }
      controller.close()
    },
  })
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  })
}

describe("streamChat", () => {
  it("drops malformed JSON SSE frames instead of aborting the stream", async () => {
    vi.stubGlobal(
      "fetch",
      async () =>
        sseResponse([
          'event: delta\ndata: {"text":"Hello "}\n\n',
          "event: delta\ndata: {not-valid-json\n\n",
          'event: delta\ndata: "bare-string"\n\n',
          'event: delta\ndata: {"text":"world"}\n\n',
          "event: done\ndata: {}\n\n",
        ]),
    )

    const append = vi.fn()
    const preview = vi.fn()
    const controller = new AbortController()

    await streamChat("Hi", controller.signal, append, preview)

    expect(append.mock.calls).toEqual([["Hello "], ["world"]])
    expect(preview).not.toHaveBeenCalled()
  })

  it("ignores malformed source_draft payloads missing required fields", async () => {
    vi.stubGlobal(
      "fetch",
      async () =>
        sseResponse([
          "event: source_draft\ndata: {broken\n\n",
          'event: source_draft\ndata: {"unexpected":true}\n\n',
          "event: done\ndata: {}\n\n",
        ]),
    )

    const append = vi.fn()
    const preview = vi.fn()
    await streamChat("Draft", new AbortController().signal, append, preview)

    expect(preview).not.toHaveBeenCalled()
  })

  it("invokes onToolCall for valid tool_call events and ignores malformed ones", async () => {
    vi.stubGlobal(
      "fetch",
      async () =>
        sseResponse([
          'event: tool_call\ndata: {"name":"get_system_summary","label":"Get system summary"}\n\n',
          'event: tool_call\ndata: {"name":"","label":"Empty name"}\n\n',
          'event: tool_call\ndata: {"name":"query_findings"}\n\n',
          "event: done\ndata: {}\n\n",
        ]),
    )

    const append = vi.fn()
    const preview = vi.fn()
    const onToolCall = vi.fn()
    await streamChat("Summary", new AbortController().signal, append, preview, onToolCall)

    expect(onToolCall.mock.calls).toEqual([
      [{ name: "get_system_summary", label: "Get system summary" }],
    ])
  })
})
