import { Fragment, type ReactNode } from "react"

type Align = "left" | "center" | "right" | undefined

function safeHref(raw: string): string | null {
  try {
    const parsed = new URL(raw)
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href
    }
  } catch {
    return null
  }
  return null
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim()
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1)
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) trimmed = trimmed.slice(0, -1)

  const cells: string[] = []
  let current = ""
  let inCode = false

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i]
    if (ch === "\\" && !inCode && trimmed[i + 1] === "|") {
      current += "|"
      i += 1
      continue
    }
    if (ch === "`") {
      inCode = !inCode
      current += ch
      continue
    }
    if (ch === "|" && !inCode) {
      cells.push(current.trim())
      current = ""
      continue
    }
    current += ch
  }
  cells.push(current.trim())
  return cells
}

function parseTableSeparator(line: string): Align[] | null {
  if (!line.includes("|") && !line.includes("-")) return null
  const cells = splitTableRow(line)
  if (cells.length === 0) return null
  const aligns: Align[] = []
  for (const cell of cells) {
    if (!/^:?-{3,}:?$/.test(cell)) return null
    const left = cell.startsWith(":")
    const right = cell.endsWith(":")
    aligns.push(left && right ? "center" : right ? "right" : left ? "left" : undefined)
  }
  return aligns
}

const INLINE_RE =
  /`([^`\n]+)`|\[([^\]\n]+)\]\(([^)\s]+)\)|\*\*([^*\n]+)\*\*|~~([^~\n]+)~~|\*([^*\n]+)\*/g

function renderInline(text: string): ReactNode[] {
  const nodes: ReactNode[] = []
  let last = 0
  let key = 0

  for (const match of text.matchAll(INLINE_RE)) {
    const idx = match.index ?? 0
    if (idx > last) {
      nodes.push(text.slice(last, idx))
    }
    const [full, code, linkLabel, linkHref, bold, strike, italic] = match
    if (code !== undefined) {
      nodes.push(<code key={key++}>{code}</code>)
    } else if (linkLabel !== undefined && linkHref !== undefined) {
      const href = safeHref(linkHref)
      if (href) {
        nodes.push(
          <a key={key++} href={href} target="_blank" rel="noopener noreferrer">
            {linkLabel}
          </a>,
        )
      } else {
        nodes.push(linkLabel)
      }
    } else if (bold !== undefined) {
      nodes.push(<strong key={key++}>{bold}</strong>)
    } else if (strike !== undefined) {
      nodes.push(<del key={key++}>{strike}</del>)
    } else if (italic !== undefined) {
      nodes.push(<em key={key++}>{italic}</em>)
    } else {
      nodes.push(full)
    }
    last = idx + full.length
  }

  if (last < text.length) {
    nodes.push(text.slice(last))
  }
  return nodes
}

function isBlockStart(lines: string[], idx: number): boolean {
  const line = lines[idx]
  if (!line.trim()) return true
  if (/^```/.test(line.trimStart())) return true
  if (/^#{1,6}\s+/.test(line)) return true
  if (/^(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line.trim())) return true
  if (/^>\s?/.test(line)) return true
  if (/^\s*[-*+]\s+/.test(line)) return true
  if (/^\s*\d+\.\s+/.test(line)) return true
  if (line.includes("|") && idx + 1 < lines.length && parseTableSeparator(lines[idx + 1]) !== null) {
    return true
  }
  return false
}

export function Markdown({ text }: { text: string }) {
  if (!text) return null
  const lines = text.replace(/\r\n?/g, "\n").split("\n")
  const blocks: ReactNode[] = []
  let i = 0
  let key = 0

  while (i < lines.length) {
    const line = lines[i]
    const trimmed = line.trim()

    if (!trimmed) {
      i += 1
      continue
    }

    // Fenced code block
    const fence = line.trimStart().match(/^```([a-zA-Z0-9_-]*)/)
    if (fence) {
      const codeLines: string[] = []
      i += 1
      while (i < lines.length && !/^```\s*$/.test(lines[i].trimStart())) {
        codeLines.push(lines[i])
        i += 1
      }
      if (i < lines.length) i += 1
      blocks.push(
        <pre key={key++}>
          <code className={fence[1] ? `language-${fence[1]}` : undefined}>{codeLines.join("\n")}</code>
        </pre>,
      )
      continue
    }

    // Heading
    const heading = line.match(/^(#{1,6})\s+(.*)$/)
    if (heading) {
      const level = heading[1].length
      const content = renderInline(heading[2].trim())
      if (level === 1) blocks.push(<h1 key={key++}>{content}</h1>)
      else if (level === 2) blocks.push(<h2 key={key++}>{content}</h2>)
      else if (level === 3) blocks.push(<h3 key={key++}>{content}</h3>)
      else if (level === 4) blocks.push(<h4 key={key++}>{content}</h4>)
      else if (level === 5) blocks.push(<h5 key={key++}>{content}</h5>)
      else blocks.push(<h6 key={key++}>{content}</h6>)
      i += 1
      continue
    }

    // Horizontal rule
    if (/^(?:-{3,}|\*{3,}|_{3,})\s*$/.test(trimmed)) {
      blocks.push(<hr key={key++} />)
      i += 1
      continue
    }

    // GFM pipe table
    if (line.includes("|") && i + 1 < lines.length) {
      const aligns = parseTableSeparator(lines[i + 1])
      if (aligns) {
        const headers = splitTableRow(line)
        const colCount = Math.max(headers.length, aligns.length)
        const rows: string[][] = []
        i += 2
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
          if (/^```/.test(lines[i].trimStart()) || /^#{1,6}\s+/.test(lines[i])) break
          rows.push(splitTableRow(lines[i]))
          i += 1
        }
        blocks.push(
          <div key={key++} className="dw-table-wrap">
            <table className="dw-md-table">
              <thead>
                <tr>
                  {Array.from({ length: colCount }, (_, col) => (
                    <th key={col} scope="col" style={aligns[col] ? { textAlign: aligns[col] } : undefined}>
                      {renderInline(headers[col] ?? "")}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {Array.from({ length: colCount }, (_, col) => (
                      <td key={col} style={aligns[col] ? { textAlign: aligns[col] } : undefined}>
                        {renderInline(row[col] ?? "")}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>,
        )
        continue
      }
    }

    // Blockquote
    if (/^>\s?/.test(line)) {
      const quoteLines: string[] = []
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^>\s?/, ""))
        i += 1
      }
      blocks.push(
        <blockquote key={key++}>
          <Markdown text={quoteLines.join("\n")} />
        </blockquote>,
      )
      continue
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ""))
        i += 1
      }
      blocks.push(
        <ul key={key++}>
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item)}</li>
          ))}
        </ul>,
      )
      continue
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""))
        i += 1
      }
      blocks.push(
        <ol key={key++}>
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item)}</li>
          ))}
        </ol>,
      )
      continue
    }

    // Paragraph
    const paraLines: string[] = [line]
    i += 1
    while (i < lines.length && !isBlockStart(lines, i)) {
      paraLines.push(lines[i])
      i += 1
    }
    blocks.push(
      <p key={key++}>
        {paraLines.map((pLine, idx) => (
          <Fragment key={idx}>
            {idx > 0 && <br />}
            {renderInline(pLine)}
          </Fragment>
        ))}
      </p>,
    )
  }

  return <div className="dw-md">{blocks}</div>
}
