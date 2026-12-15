import { MantineProvider } from "@mantine/core"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, cleanup, render, screen, waitFor } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"

import { apiFetch, getStoredToken, setStoredToken } from "../../src/api/client"
import { AuthProvider, useAuth } from "../../src/auth/AuthContext"
import { FindingsPage } from "../../src/pages/FindingsPage"

function SessionHarness() {
  const { user } = useAuth()
  return <span data-testid="user">{user ? user.username : "signed-out"}</span>
}

afterEach(() => {
  cleanup()
  setStoredToken(null)
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("401 session expiration and query errors", () => {
  it("clears token, query cache, and user state on 401 from apiFetch", async () => {
    setStoredToken("expired-jwt-token")
    let failFindings = false
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/auth/me")) {
        return new Response(
          JSON.stringify({ id: "u-1", username: "analyst", role: "analyst", active: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (failFindings) {
        return new Response(JSON.stringify({ detail: "Token expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      }
      return new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 0 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    })

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    queryClient.setQueryData(["findings", "cached"], { items: ["stale"] })

    render(
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <SessionHarness />
        </AuthProvider>
      </QueryClientProvider>,
    )

    await waitFor(() => expect(screen.getByTestId("user").textContent).toBe("analyst"))
    expect(queryClient.getQueryData(["findings", "cached"])).toBeDefined()

    failFindings = true
    await act(async () => {
      await expect(apiFetch("/findings")).rejects.toThrow(/Token expired/)
    })

    await waitFor(() => expect(screen.getByTestId("user").textContent).toBe("signed-out"))
    expect(getStoredToken()).toBeNull()
    expect(queryClient.getQueryData(["findings", "cached"])).toBeUndefined()
  })

  it("shows an error alert instead of empty state when FindingsPage query fails", async () => {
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
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/auth/me")) {
        return new Response(
          JSON.stringify({ id: "u-1", username: "analyst", role: "analyst", active: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.includes("/api/v1/sources")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      return new Response(JSON.stringify({ detail: "Database unavailable" }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      })
    })

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <MantineProvider>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <MemoryRouter initialEntries={["/findings"]}>
              <FindingsPage />
            </MemoryRouter>
          </AuthProvider>
        </QueryClientProvider>
      </MantineProvider>,
    )

    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Database unavailable"))
    expect(screen.queryByText("No findings match the current filters.")).toBeNull()
  })
})
