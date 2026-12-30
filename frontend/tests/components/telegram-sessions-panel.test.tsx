import { MantineProvider } from "@mantine/core"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { TelegramSessionsPanel } from "../../src/components/settings/TelegramSessionsPanel"

beforeEach(() => {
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
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("TelegramSessionsPanel", () => {
  it("opens a locked refresh modal from Update and sends replace=true", async () => {
    const startBodies: unknown[] = []
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/api/v1/telegram-sessions")) {
        return new Response(
          JSON.stringify([
            { name: "tg", is_default: true, in_use: false, updated_at: "2026-12-29T00:00:00Z" },
            { name: "tg-busy", is_default: false, in_use: true, updated_at: "2026-12-29T00:00:00Z" },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.endsWith("/api/v1/telegram-sessions/login/start")) {
        startBodies.push(JSON.parse(String(init?.body ?? "{}")))
        return new Response(JSON.stringify({ login_id: "login-1", status: "code_required" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      if (url.endsWith("/api/v1/telegram-sessions/login/login-1/verify")) {
        return new Response(
          JSON.stringify({
            login_id: "login-1",
            status: "completed",
            session: { name: "tg", is_default: true, in_use: false, updated_at: "2026-12-30T00:00:00Z" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      return new Response("Not found", { status: 404 })
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MantineProvider>
          <TelegramSessionsPanel />
        </MantineProvider>
      </QueryClientProvider>,
    )

    const updateIdle = await screen.findByRole("button", { name: "Update Telegram session tg" })
    const updateBusy = screen.getByRole("button", { name: "Update Telegram session tg-busy" })
    expect((updateIdle as HTMLButtonElement).disabled).toBe(false)
    expect((updateBusy as HTMLButtonElement).disabled).toBe(true)

    fireEvent.click(updateIdle)
    expect(await screen.findByText("Refresh Telegram session tg")).toBeTruthy()
    const nameInput = screen.getByLabelText(/Session name/i) as HTMLInputElement
    expect(nameInput.value).toBe("tg")
    expect(nameInput.disabled).toBe(true)

    fireEvent.change(screen.getByLabelText(/Phone number/i), { target: { value: "+15551234567" } })
    fireEvent.click(screen.getByRole("button", { name: /Send code/i }))

    await waitFor(() => expect(startBodies).toHaveLength(1))
    expect(startBodies[0]).toEqual({ name: "tg", phone: "+15551234567", replace: true })

    fireEvent.change(await screen.findByLabelText(/Verification code/i), { target: { value: "12345" } })
    fireEvent.click(screen.getByRole("button", { name: /Verify/i }))

    expect(await screen.findByText(/Refreshed Telegram session "tg"/i)).toBeTruthy()
  })
})
