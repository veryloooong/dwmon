import { MantineProvider } from "@mantine/core"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import {
  ManualFindingModal,
  parseManualBulkLines,
} from "../../src/components/ManualFindingModal"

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

describe("parseManualBulkLines", () => {
  it("parses CSV and TSV lines, skips blank lines and header, and respects quoted fields", () => {
    const raw = [
      "domain,username,password,occurred_date,source_label",
      "sso.monitored.example,alice@monitored.example,\"Pass,Word99!\",2026-08-01,OathNet: credential leak",
      "imgur.com\tbob@monitored.example\tSecret123\t2013-09-01",
      "",
      "emarketer.com,carol@monitored.example",
    ].join("\n")

    const items = parseManualBulkLines(raw, "Manual entry")
    expect(items).toEqual([
      {
        domain: "sso.monitored.example",
        username: "alice@monitored.example",
        password: "Pass,Word99!",
        occurred_date: "2026-08-01",
        source_label: "OathNet: credential leak",
      },
      {
        domain: "imgur.com",
        username: "bob@monitored.example",
        password: "Secret123",
        occurred_date: "2013-09-01",
        source_label: "Manual entry",
      },
      {
        domain: "emarketer.com",
        username: "carol@monitored.example",
        password: "",
        occurred_date: null,
        source_label: "Manual entry",
      },
    ])
  })
})

describe("ManualFindingModal", () => {
  it("submits a single finding with Save (keeps open) and Save & close (closes)", async () => {
    const onSubmit = vi.fn().mockResolvedValue({
      created_count: 1,
      duplicate_count: 0,
      rejected_count: 0,
      findings: [],
    })
    const onClose = vi.fn()
    const onCreated = vi.fn()

    render(
      <MantineProvider>
        <ManualFindingModal opened onClose={onClose} onCreated={onCreated} onSubmit={onSubmit} />
      </MantineProvider>,
    )

    expect(screen.queryByLabelText(/Add & keep open/i)).toBeNull()

    fireEvent.change(screen.getByLabelText(/Domain \/ URL/i), {
      target: { value: "https://sso.monitored.example/login" },
    })
    fireEvent.change(screen.getByLabelText(/Username/i), {
      target: { value: "alice@monitored.example" },
    })
    fireEvent.change(screen.getByLabelText(/^Password/i), {
      target: { value: "StrongPass99!" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^Save$/i }))

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    expect(onSubmit).toHaveBeenCalledWith([
      expect.objectContaining({
        domain: "https://sso.monitored.example/login",
        username: "alice@monitored.example",
        password: "StrongPass99!",
        source_label: "Manual entry",
      }),
    ])
    expect(onCreated).toHaveBeenCalledTimes(1)
    expect(onClose).not.toHaveBeenCalled()
    expect(await screen.findByText(/1 created/i)).toBeTruthy()

    fireEvent.change(screen.getByLabelText(/Domain \/ URL/i), {
      target: { value: "imgur.com" },
    })
    fireEvent.change(screen.getByLabelText(/Username/i), {
      target: { value: "bob@monitored.example" },
    })
    fireEvent.click(screen.getByRole("button", { name: /^Save & close$/i }))

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(2))
    expect(onCreated).toHaveBeenCalledTimes(2)
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it("parses and submits bulk pasted rows from the Bulk paste tab", async () => {
    const onSubmit = vi.fn().mockResolvedValue({
      created_count: 2,
      duplicate_count: 1,
      rejected_count: 0,
      findings: [],
    })
    const onCreated = vi.fn()

    render(
      <MantineProvider>
        <ManualFindingModal opened onClose={() => {}} onCreated={onCreated} onSubmit={onSubmit} />
      </MantineProvider>,
    )

    fireEvent.click(screen.getByRole("tab", { name: /Bulk paste/i }))
    fireEvent.change(screen.getByLabelText(/Rows \(CSV or TSV\)/i), {
      target: {
        value: "imgur.com,alice@monitored.example,Pass123456\nemarketer.com,bob@monitored.example,",
      },
    })
    fireEvent.click(screen.getByRole("button", { name: /Add 2 rows/i }))

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1))
    expect(onSubmit.mock.calls[0][0]).toHaveLength(2)
    expect(onCreated).toHaveBeenCalledTimes(1)
    expect(await screen.findByText(/2 created, 1 duplicate/i)).toBeTruthy()
  })
})
