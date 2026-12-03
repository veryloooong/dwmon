import createClient from "openapi-fetch"

import type { paths } from "./schema.generated"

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

export const apiClient = createClient<paths>({ baseUrl: "" })

apiClient.use({
  onRequest({ request }) {
    const token = getStoredToken()
    if (token && !request.headers.has("Authorization")) {
      request.headers.set("Authorization", `Bearer ${token}`)
    }
    return request
  },
})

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
    let detail = `HTTP ${resp.status}`
    try {
      const payload = (await resp.json()) as { detail?: unknown }
      if (payload?.detail !== undefined) detail = formatDetail(payload.detail, detail)
    } catch {
      // keep default detail
    }
    throw new ApiError(resp.status, detail)
  }
  return (await resp.json()) as T
}

export async function downloadExport(kind: "csv" | "xlsx" | "xlsx-redacted"): Promise<void> {
  const token = getStoredToken()
  const resp = await fetch(`/api/v1/exports/${kind}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (!resp.ok) {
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

export async function streamRunLogs(
  runId: string,
  onLine: (line: string) => void,
  signal?: AbortSignal,
): Promise<void> {
  const token = getStoredToken()
  const resp = await fetch(`/api/v1/runs/${runId}/logs`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    signal,
  })
  if (!resp.ok || !resp.body) {
    throw new ApiError(resp.status, `Log stream failed (HTTP ${resp.status})`)
  }
  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ""
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    const parts = buffer.split("\n")
    buffer = parts.pop() ?? ""
    for (const raw of parts) {
      const trimmed = raw.trim()
      if (trimmed.startsWith("data:")) {
        onLine(trimmed.slice(5).trim())
      }
    }
  }
  if (buffer.trim().startsWith("data:")) {
    onLine(buffer.trim().slice(5).trim())
  }
}
