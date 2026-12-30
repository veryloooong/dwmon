import type { ManualFindingItemIn, ManualFindingsCreateOut } from "./types"

const TOKEN_KEY = "dwmon_access_token"

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_KEY)
  }
}

type UnauthorizedHandler = () => void
let unauthorizedHandler: UnauthorizedHandler | null = null

export function registerUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler
}

export function notifyIfUnauthorized(status: number, path?: string): void {
  if (status !== 401) return
  if (path && (path.endsWith("/auth/login") || path.endsWith("/auth/logout"))) return
  setStoredToken(null)
  unauthorizedHandler?.()
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function formatDetail(detail: unknown, fallback: string): string {
  if (typeof detail === "string" && detail.trim()) return detail
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((item) => {
        if (typeof item === "string") return item
        if (item && typeof item === "object") {
          const rec = item as { loc?: unknown[]; msg?: unknown }
          const loc = Array.isArray(rec.loc) ? rec.loc.filter((p) => p !== "body").join(".") : ""
          const msg = typeof rec.msg === "string" ? rec.msg : JSON.stringify(item)
          return loc ? `${loc}: ${msg}` : msg
        }
        return String(item)
      })
      .filter(Boolean)
    if (msgs.length > 0) return msgs.join("; ")
  }
  if (detail && typeof detail === "object") {
    return JSON.stringify(detail)
  }
  return fallback
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken()
  const headers = new Headers(init.headers)
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`)
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json")
  }
  const resp = await fetch(`/api/v1${path}`, { ...init, headers })
  if (!resp.ok) {
    notifyIfUnauthorized(resp.status, path)
    let detail = `HTTP ${resp.status}`
    try {
      const payload = (await resp.json()) as { detail?: unknown }
      if (payload?.detail !== undefined) detail = formatDetail(payload.detail, detail)
    } catch {
      // keep default detail
    }
    throw new ApiError(resp.status, detail)
  }
  if (resp.status === 204 || resp.headers.get("content-length") === "0") {
    return undefined as T
  }
  return (await resp.json()) as T
}

export async function downloadExport(kind: "csv" | "xlsx" | "xlsx-redacted"): Promise<void> {
  const token = getStoredToken()
  const resp = await fetch(`/api/v1/exports/${kind}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (!resp.ok) {
    notifyIfUnauthorized(resp.status, `/exports/${kind}`)
    throw new ApiError(resp.status, `Export failed (HTTP ${resp.status})`)
  }
  const blob = await resp.blob()
  const ext = kind === "csv" ? "csv" : "xlsx"
  const fname = kind === "xlsx-redacted" ? "leaked-credentials-redacted.xlsx" : `leaked-credentials.${ext}`
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = fname
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}

export async function uploadOathnetHtml(file: File): Promise<{ id: string; status: string }> {
  const form = new FormData()
  form.append("file", file)
  return apiFetch("/uploads/oathnet-html", { method: "POST", body: form })
}

export async function createManualFindings(
  items: ManualFindingItemIn[],
): Promise<ManualFindingsCreateOut> {
  return apiFetch("/findings/manual", {
    method: "POST",
    body: JSON.stringify({ items }),
  })
}

async function triggerBlobDownload(resp: Response, fallbackName: string): Promise<void> {
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`
    try {
      const body = (await resp.json()) as { detail?: string }
      if (body.detail) detail = body.detail
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail)
  }
  const blob = await resp.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = fallbackName
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}

export async function downloadArtifact(artifactId: string, filename: string): Promise<void> {
  const token = getStoredToken()
  const resp = await fetch(`/api/v1/artifacts/${encodeURIComponent(artifactId)}/download`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  await triggerBlobDownload(resp, filename)
}

export async function downloadArchiveEntry(
  artifactId: string,
  memberPath: string,
  password: string,
): Promise<void> {
  const token = getStoredToken()
  const headers: Record<string, string> = { "Content-Type": "application/json" }
  if (token) headers.Authorization = `Bearer ${token}`
  const resp = await fetch(
    `/api/v1/artifacts/${encodeURIComponent(artifactId)}/archive/download-entry`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ member_path: memberPath, password }),
    },
  )
  const base = memberPath.split("/").pop() || "entry.bin"
  await triggerBlobDownload(resp, base)
}

export type RunLogLine = {
  id?: number
  level: string
  text: string
}

function parseRunLog(data: string): RunLogLine {
  if (data.startsWith("{")) {
    const event = JSON.parse(data) as {
      timestamp: string
      stage: string
      level: string
      message: string
    }
    return {
      level: event.level,
      text: `${event.timestamp} [${event.level}] [${event.stage}] ${event.message}`,
    }
  }
  return { level: data.match(/\b(INFO|WARN|ERROR)\b/i)?.[0].toUpperCase() ?? "", text: data }
}

export async function streamRunLogs(
  runId: string,
  onLine: (line: RunLogLine) => void,
  signal?: AbortSignal,
  afterId = 0,
): Promise<boolean> {
  const token = getStoredToken()
  const qs = afterId > 0 ? `?after_id=${afterId}` : ""
  const resp = await fetch(`/api/v1/runs/${runId}/logs${qs}`, {
    headers: { Accept: "text/event-stream", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    signal,
  })
  if (!resp.ok || !resp.body) {
    notifyIfUnauthorized(resp.status, `/runs/${runId}/logs`)
    throw new ApiError(resp.status, `Log stream failed (HTTP ${resp.status})`)
  }
  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ""
  let eventName = ""
  let eventId: number | undefined
  let pending: string[] = []
  let completed = false
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split("\n")
      buffer = lines.pop() ?? ""
      for (const raw of lines) {
        const line = raw.replace(/\r$/, "")
        if (line === "") {
          if (eventName === "done") {
            completed = true
          } else if (pending.length > 0) {
            const parsed = parseRunLog(pending.join("\n"))
            onLine(eventId !== undefined ? { id: eventId, ...parsed } : parsed)
          }
          eventName = ""
          eventId = undefined
          pending = []
        } else if (line.startsWith("event:")) {
          eventName = line.slice(6).trim()
        } else if (line.startsWith("id:")) {
          const parsedId = Number(line.slice(3).trim())
          if (Number.isInteger(parsedId) && parsedId > 0) eventId = parsedId
        } else if (line.startsWith("data:")) {
          pending.push(line.slice(5).replace(/^ /, ""))
        }
      }
    }
    return completed
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}
