import { MantineProvider } from "@mantine/core"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"

import { setStoredToken } from "../../src/api/client"
import { AuthProvider } from "../../src/auth/AuthContext"
import { FindingsPage } from "../../src/pages/FindingsPage"

const FINDINGS = [
  {
    id: "f-1",
    account_id: "a-1",
    domain: "portal.monitored.example",
    login_host: "portal.monitored.example",
    username: "alice@monitored.example",
    email_domain: "monitored.example",
    identity_class: "company_email",
    password_status: "leaked",
    password_length: 12,
    password_masked: "Str*********",
    hibp_pwned_count: 1,
    occurred_date: "2026-12-01",
    retrieved_at: "2026-12-02T05:00:00Z",
    source_label: "Secretline: ulp dump",
    verification_status: "unverified",
    severity: "p1_candidate",
    admin_notes: null,
  },
  {
    id: "f-2",
    account_id: "a-2",
    domain: "app.vendor.example",
    login_host: "app.vendor.example",
    username: "bob@vendor.example",
    email_domain: "vendor.example",
    identity_class: "third_party",
    password_status: "leaked",
    password_length: 12,
    password_masked: "Ven*********",
    hibp_pwned_count: 0,
    occurred_date: "2026-12-01",
    retrieved_at: "2026-12-02T05:00:00Z",
    source_label: "Secretline: ulp dump",
    verification_status: "unverified",
    severity: "p3",
    admin_notes: null,
  },
]

afterEach(() => {
  cleanup()
  setStoredToken(null)
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("FindingsPage bulk selection", () => {
  it("clears selectedIds when filter parameters change so hidden rows cannot be bulk deleted", async () => {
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
      if (url.includes("/api/v1/findings?")) {
        const parsed = new URL(url, "http://localhost")
        const dom = parsed.searchParams.get("domain") ?? ""
        const filtered = dom ? FINDINGS.filter((f) => f.domain.includes(dom)) : FINDINGS
        return new Response(JSON.stringify({ items: filtered, total: filtered.length, limit: 50, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      }
      return new Response(null, { status: 404 })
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

    const aliceBox = await screen.findByRole("checkbox", { name: "Select alice@monitored.example" })
    fireEvent.click(aliceBox)
    expect(await screen.findByRole("button", { name: "Bulk soft-delete" })).toBeTruthy()

    const domainInput = screen.getByPlaceholderText("Filter domain...")
    fireEvent.change(domainInput, { target: { value: "vendor" } })

    await waitFor(() => expect(screen.queryByRole("button", { name: "Bulk soft-delete" })).toBeNull())
  })
})
