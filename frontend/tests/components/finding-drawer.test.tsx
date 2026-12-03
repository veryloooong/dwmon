import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import { FindingDrawer } from "../../src/components/FindingDrawer"

const alice = { id: "fixture-alice", username: "alice@monitored.example", password_masked: "Syn*****" }
const bob = { id: "fixture-bob", username: "bob@monitored.example", password_masked: "Oth*****" }
const plaintext = "SyntheticRevealMarker"

const getDrawer = () => within(screen.getByRole("dialog", { name: "Finding details" }))

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe("finding drawer", () => {
  it("shows a mask and does not request plaintext when it opens", () => {
    const calls: string[] = []
    render(<FindingDrawer finding={alice} canReveal onClose={() => {}} onReveal={async (id) => {
      calls.push(id)
      return plaintext
    }} />)

    expect(getDrawer().getByText(alice.password_masked)).toBeTruthy()
    expect(getDrawer().queryByText(plaintext)).toBeNull()
    expect(calls).toEqual([])
  })

  it("omits password reveal for read-only users", () => {
    render(<FindingDrawer finding={alice} canReveal={false} onClose={() => {}} onReveal={async () => plaintext} />)

    expect(getDrawer().getByText(alice.password_masked)).toBeTruthy()
    expect(getDrawer().queryByRole("button", { name: "Reveal password" })).toBeNull()
  })

  it("returns to masked mode after the selected finding changes", async () => {
    const onReveal = async (id: string) => {
      expect(id).toBe(alice.id)
      return plaintext
    }
    const props = { canReveal: true, onClose: () => {}, onReveal }
    const { rerender } = render(<FindingDrawer finding={alice} {...props} />)

    fireEvent.click(getDrawer().getByRole("button", { name: "Reveal password" }))
    expect(await getDrawer().findByText(plaintext)).toBeTruthy()

    rerender(<FindingDrawer finding={bob} {...props} />)
    expect(getDrawer().getByText(bob.password_masked)).toBeTruthy()
    expect(getDrawer().queryByText(plaintext)).toBeNull()
  })

  it("discards a reveal response that arrives after the finding changes", async () => {
    // Hold Alice's response until Bob is selected to reproduce the stale-response race.
    let resolveReveal!: (password: string) => void
    const response = new Promise<string>((resolve) => { resolveReveal = resolve })
    const props = { canReveal: true, onClose: () => {}, onReveal: () => response }
    const { rerender } = render(<FindingDrawer finding={alice} {...props} />)

    fireEvent.click(getDrawer().getByRole("button", { name: "Reveal password" }))
    rerender(<FindingDrawer finding={bob} {...props} />)
    await act(async () => resolveReveal(plaintext))

    expect(getDrawer().getByText(bob.password_masked)).toBeTruthy()
    expect(getDrawer().queryByText(plaintext)).toBeNull()
  })

  it("removes the revealed password and copy control after 30 seconds", async () => {
    vi.useFakeTimers()
    render(<FindingDrawer finding={alice} canReveal onClose={() => {}} onReveal={async () => plaintext} />)

    await act(async () => {
      fireEvent.click(getDrawer().getByRole("button", { name: "Reveal password" }))
    })
    act(() => vi.advanceTimersByTime(29_999))
    expect(getDrawer().getByText(plaintext)).toBeTruthy()
    expect(getDrawer().getByRole("button", { name: "Copy password" })).toBeTruthy()

    act(() => vi.advanceTimersByTime(1))
    expect(getDrawer().queryByText(plaintext)).toBeNull()
    expect(getDrawer().queryByRole("button", { name: "Copy password" })).toBeNull()
    expect(getDrawer().getByText(alice.password_masked)).toBeTruthy()
  })

  it("keeps the password masked when the reveal request fails", async () => {
    const rejectReveal = async () => { throw new Error("Insufficient permissions") }
    render(<FindingDrawer finding={alice} canReveal onClose={() => {}} onReveal={rejectReveal} />)

    fireEvent.click(getDrawer().getByRole("button", { name: "Reveal password" }))

    expect((await getDrawer().findByRole("alert")).textContent).toBe("Insufficient permissions")
    expect(getDrawer().getByText(alice.password_masked)).toBeTruthy()
    expect(getDrawer().queryByRole("button", { name: "Copy password" })).toBeNull()
  })
})
