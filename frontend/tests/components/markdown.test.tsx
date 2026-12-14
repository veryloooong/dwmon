import { cleanup, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"

import { Markdown } from "../../src/components/Markdown"

afterEach(() => {
  cleanup()
})

describe("Markdown", () => {
  it("renders GFM pipe tables with alignment and inline formatting", () => {
    const md = [
      "### Exposure summary",
      "",
      "| Source | Severity | Count | Pattern |",
      "| :--- | :---: | ---: | --- |",
      "| **Telegram** | `p1_candidate` | 12 | `foo|bar` |",
      "| Web HTML | `p2` | 4 | a \\| b |",
    ].join("\n")

    render(<Markdown text={md} />)

    expect(screen.getByRole("heading", { level: 3, name: "Exposure summary" })).toBeTruthy()
    const table = screen.getByRole("table")
    expect(table).toBeTruthy()

    const headers = screen.getAllByRole("columnheader").map((el) => el.textContent)
    expect(headers).toEqual(["Source", "Severity", "Count", "Pattern"])

    const cells = screen.getAllByRole("cell")
    expect(cells.map((el) => el.textContent)).toEqual([
      "Telegram",
      "p1_candidate",
      "12",
      "foo|bar",
      "Web HTML",
      "p2",
      "4",
      "a | b",
    ])
    expect(cells[1].style.textAlign).toBe("center")
    expect(cells[2].style.textAlign).toBe("right")
    expect(cells[0].querySelector("strong")?.textContent).toBe("Telegram")
    expect(cells[1].querySelector("code")?.textContent).toBe("p1_candidate")
  })

  it("renders lists, blockquotes, fenced code blocks, and safe links", () => {
    const md = [
      "- First *item*",
      "- Second ~~old~~ item",
      "",
      "1. Step one",
      "2. Step two",
      "",
      "> Watch **P1** alerts",
      "",
      "```json",
      '{"status": "ok"}',
      "```",
      "",
      "See [docs](https://example.org/guide) for details.",
    ].join("\n")

    const { container } = render(<Markdown text={md} />)

    expect(container.querySelectorAll("ul li")).toHaveLength(2)
    expect(container.querySelectorAll("ol li")).toHaveLength(2)
    expect(container.querySelector("blockquote strong")?.textContent).toBe("P1")
    expect(container.querySelector("pre code")?.textContent).toBe('{"status": "ok"}')

    const link = screen.getByRole("link", { name: "docs" }) as HTMLAnchorElement
    expect(link.href).toBe("https://example.org/guide")
    expect(link.target).toBe("_blank")
    expect(link.rel).toContain("noopener")
    expect(link.rel).toContain("noreferrer")
  })

  it("neutralizes raw HTML and unsafe link protocols", () => {
    const md = [
      "<script>window.pwned = 1</script>",
      '<img src="x" onerror="alert(1)" />',
      "[evil](javascript:alert(1))",
      "[data](data:text/html,<script>alert(1)</script>)",
    ].join("\n\n")

    const { container } = render(<Markdown text={md} />)

    expect(container.querySelector("script")).toBeNull()
    expect(container.querySelector("img")).toBeNull()
    expect(container.querySelector("a")).toBeNull()
    expect(container.textContent).toContain("<script>window.pwned = 1</script>")
    expect(container.textContent).toContain("evil")
  })
})
