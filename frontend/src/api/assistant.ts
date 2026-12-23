import { getStoredToken, notifyIfUnauthorized } from "./client"
import type { components } from "./schema.generated"

export type AssistantDraft = components["schemas"]["AssistantDraft"]
export type Exchange = components["schemas"]["Exchange"]
export type AssistantToolCall = { name: string; label: string }

export async function streamChat(
  message: string,
  signal: AbortSignal,
  append: (text: string) => void,
  preview: (draft: AssistantDraft) => void,
  onToolCall?: (tool: AssistantToolCall) => void,
) {
  const response = await fetch("/api/v1/assistant/chat", {
    method: "POST", signal,
    headers: {
      Authorization: `Bearer ${getStoredToken()}`, "Content-Type": "application/json", Accept: "text/event-stream",
    },
    body: JSON.stringify({ message }),
  })
  if (response.status === 401) {
    notifyIfUnauthorized(response.status, "/assistant/chat")
    throw new Error("Session expired. Sign in again.")
  }
  if (response.status === 409) throw new Error("An administrator must configure the assistant in Settings.")
  if (response.status === 422) {
    let detail = "Could not start chat."
    try {
      const payload = (await response.json()) as { detail?: unknown }
      if (typeof payload?.detail === "string" && payload.detail.trim()) {
        detail = payload.detail
      }
    } catch {
      // keep fallback message
    }
    throw new Error(detail)
  }
  if (response.status === 429) throw new Error("Too many requests. Try again in a minute.")
  if (!response.ok || !response.body) throw new Error("Could not start chat.")
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
  let buffer = ""
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) throw new Error("The assistant disconnected before finishing.")
      const frames = (buffer + value).split(/\r?\n\r?\n/)
      buffer = frames.pop() ?? ""
      for (const frame of frames) {
        const [event, data] = frame.split(/\r?\n/)
        if (event === "event: done") return
        if (event === "event: error") throw new Error("Assistant request failed. Check provider settings.")
        if (!data?.startsWith("data: ")) continue
        let payload: unknown
        try {
          payload = JSON.parse(data.slice(6))
        } catch {
          continue
        }
        if (!payload || typeof payload !== "object") continue
        if (event === "event: delta") {
          const text = (payload as { text?: unknown }).text
          if (typeof text === "string") append(text)
        }
        if (event === "event: tool_call") {
          const tool = payload as { name?: unknown; label?: unknown }
          if (
            typeof tool.name === "string"
            && tool.name.length > 0
            && typeof tool.label === "string"
            && tool.label.length > 0
          ) {
            onToolCall?.({ name: tool.name, label: tool.label })
          }
        }
        if (event === "event: source_draft") {
          const candidate = payload as { name?: unknown; kind?: unknown; config?: unknown }
          if (
            typeof candidate.name === "string"
            && typeof candidate.kind === "string"
            && candidate.config !== null
            && typeof candidate.config === "object"
          ) {
            preview(payload as AssistantDraft)
          }
        }
      }
    }
  } finally {
    await reader.cancel().catch(() => {})
  }
}
