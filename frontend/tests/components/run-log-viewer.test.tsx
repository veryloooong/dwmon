import { MantineProvider } from "@mantine/core"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"

import { setStoredToken } from "../../src/api/client"
import { AuthProvider } from "../../src/auth/AuthContext"
import { RunDetailPage } from "../../src/pages/RunDetailPage"

afterEach(() => {
  cleanup()
  setStoredToken(null)
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("RunDetailPage log streaming cursor and batching", () => {
  it("resumes from after_id without duplicating previously streamed lines", async () => {
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: vi.fn().mockImplementation((query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    })
    setStoredToken("valid-jwt-token")

    const encoder = new TextEncoder()
    const logUrls: string[] = []
    let runCalls = 0
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/auth/me")) {
        return new Response(
          JSON.stringify({ id: "u-1", username: "analyst", role: "analyst", active: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.includes("/api/v1/sources")) {
        return new Response(JSON.stringify([{ id: "s-1", name: "tg-src", kind: "telegram_channel" }]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      if (url.endsWith("/stages")) {
        return new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } })
      }
      if (url.includes("/api/v1/findings")) {
        return new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      if (url.includes("/logs")) {
        logUrls.push(url)
        if (logUrls.length === 1) {
          // Simulate 15-min EOF without event: done after emitting id 1 and id 2
          const s = new ReadableStream<Uint8Array>({
            start(c) {
              c.enqueue(encoder.encode('id: 1\ndata: {"timestamp":"2026-12-15T01:00:00Z","stage":"fetch","level":"INFO","message":"First chunk"}\n\n'))
              c.enqueue(encoder.encode('id: 2\ndata: {"timestamp":"2026-12-15T01:00:01Z","stage":"fetch","level":"INFO","message":"Second chunk"}\n\n'))
              c.close()
            },
          })
          return new Response(s)
        }
        const s = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(encoder.encode('id: 3\ndata: {"timestamp":"2026-12-15T01:00:02Z","stage":"fetch","level":"INFO","message":"Third chunk"}\n\n'))
            c.enqueue(encoder.encode("event: done\n\n"))
            c.close()
          },
        })
        return new Response(s)
      }
      if (url.endsWith("/runs/r-1")) {
        runCalls += 1
        return new Response(
          JSON.stringify({
            id: "r-1",
            source_id: "s-1",
            trigger: "scheduled",
            status: runCalls >= 2 ? "succeeded" : "running",
            metrics: {},
            started_at: "2026-12-15T01:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      return new Response(null, { status: 404 })
    })

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <MantineProvider>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <MemoryRouter initialEntries={["/runs/r-1"]}>
              <Routes>
                <Route path="/runs/:runId" element={<RunDetailPage />} />
              </Routes>
            </MemoryRouter>
          </AuthProvider>
        </QueryClientProvider>
      </MantineProvider>,
    )

    const logsTab = await screen.findByRole("tab", { name: "Logs" })
    fireEvent.click(logsTab)

    await waitFor(
      () => {
        expect(screen.getByText(/Third chunk/)).toBeTruthy()
      },
      { timeout: 5000 },
    )
    expect(screen.getByText(/First chunk/)).toBeTruthy()
    expect(screen.getByText(/Second chunk/)).toBeTruthy()
    expect(logUrls[0]).toBe("/api/v1/runs/r-1/logs")
    expect(logUrls.some((u) => u.includes("after_id=2"))).toBe(true)
  })
})
