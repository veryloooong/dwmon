import { MantineProvider } from "@mantine/core"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { setStoredToken } from "../../src/api/client"
import { AuthProvider } from "../../src/auth/AuthContext"
import { ArtifactsPage, buildArchiveTree } from "../../src/pages/ArtifactsPage"

vi.mock("@uiw/react-codemirror", () => ({
  default: ({ value }: { value: string }) => <pre data-testid="codemirror-viewer">{value}</pre>,
}))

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
  setStoredToken(null)
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

const ARTIFACTS = [
  {
    id: "art-html",
    run_id: "run-1",
    filename: "capture.html",
    sha256: "a".repeat(64),
    size_bytes: 120,
    is_archive: false,
    retained: true,
    expires_at: "2027-01-20T00:00:00Z",
    purged_at: null,
    created_at: "2026-12-28T00:00:00Z",
  },
  {
    id: "art-zip",
    run_id: "run-2",
    source_name: "telegram-hood-hub-3",
    source_channel: "4356109395",
    filename: "failed-telegram-99_dump.7z",
    sha256: "b".repeat(64),
    size_bytes: 2048,
    is_archive: true,
    retained: true,
    expires_at: "2027-01-20T00:00:00Z",
    purged_at: null,
    created_at: "2026-12-29T00:00:00Z",
  },
]

describe("buildArchiveTree", () => {
  it("groups nested archive paths into folder/file tree nodes", () => {
    const nodes = buildArchiveTree([
      { path: "logs/stealer/passwords.txt", size: 42, is_dir: false, encrypted: true, modified: null },
      { path: "readme.txt", size: 10, is_dir: false, encrypted: false, modified: null },
    ])
    expect(nodes.map((n) => n.label)).toEqual(["logs", "readme.txt"])
    expect(nodes[0].children?.[0].label).toBe("stealer")
    expect(nodes[0].children?.[0].children?.[0].value).toBe("logs/stealer/passwords.txt")
  })
})

describe("ArtifactsPage", () => {
  it("previews HTML source with sandboxed iframe toggle, unlocks password-protected archive, and hides Download for analyst", async () => {
    setStoredToken("valid-jwt-token")
    const archiveListPayloads: unknown[] = []

    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.endsWith("/auth/me")) {
        return new Response(
          JSON.stringify({ id: "u-1", username: "analyst1", role: "analyst", active: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.includes("/api/v1/artifacts?")) {
        return new Response(
          JSON.stringify({ items: ARTIFACTS, total: ARTIFACTS.length, limit: 50, offset: 0 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.endsWith("/api/v1/artifacts/art-html/preview")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            text: "<html><body><h1>Safe Preview</h1></body></html>",
            truncated: false,
            is_binary: false,
            byte_length: 46,
            total_size_bytes: 120,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.endsWith("/api/v1/artifacts/art-zip/archive/list")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { password?: string }
        archiveListPayloads.push(body)
        if (!body.password) {
          return new Response(
            JSON.stringify({ status: "password_required", entries: [], truncated: false }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        }
        return new Response(
          JSON.stringify({
            status: "ok",
            entries: [
              { path: "nested/creds.txt", size: 24, is_dir: false, encrypted: true, modified: null },
            ],
            truncated: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url.endsWith("/api/v1/artifacts/art-zip/archive/entry")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            text: "user: alice@monitored.example",
            truncated: false,
            is_binary: false,
            byte_length: 29,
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
          <MemoryRouter initialEntries={["/artifacts"]}>
            <AuthProvider>
              <ArtifactsPage />
            </AuthProvider>
          </MemoryRouter>
        </MantineProvider>
      </QueryClientProvider>,
    )

    // Select HTML artifact -> activates side-by-side split layout
    const htmlRow = await screen.findByText("capture.html")
    fireEvent.click(htmlRow)
    expect(screen.getByTestId("artifacts-layout").style.display).toBe("grid")

    expect(await screen.findByTestId("codemirror-viewer")).toBeTruthy()
    expect(screen.getByTestId("codemirror-viewer").textContent).toContain("Safe Preview")
    // Download button hidden for analyst (admin-only)
    expect(screen.queryByRole("button", { name: /Download/i })).toBeNull()

    // Toggle sandboxed HTML preview iframe
    fireEvent.click(screen.getByRole("button", { name: /Sandboxed preview/i }))
    const iframe = await screen.findByTitle("Sandboxed HTML preview")
    expect(iframe.getAttribute("sandbox")).toBe("")

    // Select password-protected archive -> shows source + channel + msg #99
    fireEvent.click(screen.getByText("failed-telegram-99_dump.7z"))
    expect(await screen.findByText(/telegram-hood-hub-3.*ch:4356109395.*msg #99/i)).toBeTruthy()
    const pwInput = await screen.findByLabelText(/Archive password/i)
    fireEvent.change(pwInput, { target: { value: "ArchivePass99" } })
    fireEvent.click(screen.getByRole("button", { name: /Unlock/i }))

    await waitFor(() => expect(archiveListPayloads).toHaveLength(2))
    // Expand nested folder and verify child entry is indented
    const folderNode = await screen.findByText("nested")
    fireEvent.click(folderNode)
    const entryNode = await screen.findByText("creds.txt")
    const entryContainer = entryNode.closest("[data-value]") as HTMLElement | null
    expect(entryContainer?.style.paddingLeft).toBe("20px")
    fireEvent.click(entryNode)

    await waitFor(() =>
      expect(screen.getByTestId("codemirror-viewer").textContent).toContain("alice@monitored.example"),
    )

    // Close viewer collapses split layout back to full-width table
    fireEvent.click(screen.getByRole("button", { name: "Close viewer" }))
    expect(screen.getByTestId("artifacts-layout").style.display).toBe("")
  })
})
