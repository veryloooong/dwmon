function parseStrictInt(token: string): number | null {
  return /^\d+$/.test(token) ? Number(token) : null
}

function parseField(field: string, min: number, max: number): Set<number> | null {
  const out = new Set<number>()
  for (const part of field.split(",")) {
    const trimmed = part.trim()
    if (!trimmed) return null
    const slashParts = trimmed.split("/")
    if (slashParts.length > 2) return null
    const [rangePart, stepPart] = slashParts
    const step = slashParts.length === 2 ? parseStrictInt(stepPart) : 1
    if (step === null || step < 1) return null

    let start: number | null = min
    let end: number | null = max
    if (rangePart !== "*") {
      if (rangePart.includes("-")) {
        const rangeParts = rangePart.split("-")
        if (rangeParts.length !== 2) return null
        start = parseStrictInt(rangeParts[0])
        end = parseStrictInt(rangeParts[1])
      } else {
        start = parseStrictInt(rangePart)
        end = slashParts.length === 2 ? max : start
      }
    }
    if (start === null || end === null || start < min || end > max || start > end) {
      return null
    }
    for (let v = start; v <= end; v += step) {
      out.add(v)
    }
  }
  return out.size > 0 ? out : null
}

export function getNextCronRuns(expr: string, count = 5, from: Date = new Date()): Date[] {
  const parts = expr.trim().split(/\s+/)
  if (parts.length !== 5) return []

  const minutes = parseField(parts[0], 0, 59)
  const hours = parseField(parts[1], 0, 23)
  const doms = parseField(parts[2], 1, 31)
  const months = parseField(parts[3], 1, 12)
  const dows = parseField(parts[4], 0, 7)
  if (!minutes || !hours || !doms || !months || !dows) return []

  // Support Sunday as both 0 and 7
  const normalizedDows = new Set(Array.from(dows, (d) => (d === 7 ? 0 : d)))
  const domWild = parts[2] === "*"
  const dowWild = parts[4] === "*"

  const results: Date[] = []
  const cursor = new Date(Date.UTC(
    from.getUTCFullYear(),
    from.getUTCMonth(),
    from.getUTCDate(),
    from.getUTCHours(),
    from.getUTCMinutes() + 1,
    0,
    0,
  ))

  // Search up to 370 days ahead (handles leap years & annual crons cleanly)
  const maxIterations = 370 * 24 * 60
  for (let i = 0; i < maxIterations && results.length < count; i += 1) {
    const m = cursor.getUTCMonth() + 1
    if (!months.has(m)) {
      cursor.setUTCMonth(cursor.getUTCMonth() + 1, 1)
      cursor.setUTCHours(0, 0, 0, 0)
      continue
    }
    const domMatch = doms.has(cursor.getUTCDate())
    const dowMatch = normalizedDows.has(cursor.getUTCDay())
    const dayOk = domWild && dowWild ? true : domWild ? dowMatch : dowWild ? domMatch : domMatch || dowMatch
    if (!dayOk) {
      cursor.setUTCDate(cursor.getUTCDate() + 1)
      cursor.setUTCHours(0, 0, 0, 0)
      continue
    }
    if (!hours.has(cursor.getUTCHours())) {
      cursor.setUTCHours(cursor.getUTCHours() + 1, 0, 0, 0)
      continue
    }
    if (minutes.has(cursor.getUTCMinutes())) {
      results.push(new Date(cursor.getTime()))
    }
    cursor.setUTCMinutes(cursor.getUTCMinutes() + 1, 0, 0)
  }

  return results
}
