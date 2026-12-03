import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import type { ComponentType } from "react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"

type FixtureFinding = {
  id: string
  username: string
  password_masked: string
}

type DrawerProps = {
  finding: FixtureFinding
  canReveal: boolean
  onReveal: (id: string) => Promise<string>
  onClose: () => void
}

// Keep the suite runnable while the component is pending so it can report a missing component directly.
const modules = import.meta.glob<{ FindingDrawer: ComponentType<DrawerProps> }>("/src/components/FindingDrawer.tsx")
let FindingDrawer: ComponentType<DrawerProps>

const alice = { id: "fixture-alice", username: "alice@monitored.example", password_masked: "Syn*****" }
const bob = { id: "fixture-bob", username: "bob@monitored.example", password_masked: "Oth*****" }
const plaintext = "SyntheticRevealMarker"

const getDrawer = () => within(screen.getByRole("dialog", { name: "Finding details" }))

beforeEach(async () => {
  const load = modules["/src/components/FindingDrawer.tsx"]
  expect(load, "Phase 3 FindingDrawer component is missing").toBeDefined()
  const module = await load()
  expect(module.FindingDrawer, "Export the FindingDrawer component").toBeDefined()
  FindingDrawer = module.FindingDrawer
})

afterEach(cleanup)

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
})
