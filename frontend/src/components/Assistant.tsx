import { useEffect, useRef, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  ActionIcon, Alert, Box, Button, Code, Drawer, Group, PasswordInput, Stack, Text, Textarea, TextInput, Tooltip,
} from "@mantine/core"
import { MessageSquare } from "lucide-react"
import { useNavigate } from "react-router-dom"
import {
  cancelActiveChat,
  fetchActiveChat,
  resumeChatStream,
  streamChat,
  type AssistantDraft,
  type AssistantToolCall,
  type Exchange,
} from "../api/assistant"
import { apiFetch } from "../api/client"
import type { components } from "../api/schema.generated"
import { Markdown } from "./Markdown"

type Provider = components["schemas"]["ProviderView"]
type ProviderInput = components["schemas"]["ProviderInput"]
type Preview = components["schemas"]["Preview"]

export function ProviderSettings() {
  const queryClient = useQueryClient()
  const { data, isError } = useQuery({
    queryKey: ["assistant", "settings"],
    queryFn: () => apiFetch<Provider>("/assistant/settings"),
  })
  const [key, setKey] = useState("")
  const [endpointUrl, setEndpointUrl] = useState("")
  const [operation, setOperation] = useState<"save" | "test" | "remove" | null>(null)
  const [saved, setSaved] = useState(false)
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean }>()

  useEffect(() => {
    if (data) setEndpointUrl(data.endpoint_url)
  }, [data])

  const hasSavedKey = Boolean(data?.key_configured || saved)
  const endpointChanged = endpointUrl.trim() !== (data?.endpoint_url ?? "")
  const keyRequired = !hasSavedKey || endpointChanged

  async function removeProvider() {
    if (operation) return
    setOperation("remove")
    setFeedback(undefined)
    try {
      await apiFetch("/assistant/settings", { method: "DELETE" })
      setKey("")
      setSaved(false)
      await queryClient.invalidateQueries({ queryKey: ["assistant", "settings"] })
      setFeedback({ text: "Provider removed" })
    } catch {
      setFeedback({ text: "Could not remove provider.", error: true })
    } finally {
      setOperation(null)
    }
  }

  return (
    <Box className="dw-panel" p="md">
      <Stack gap="sm">
        <Text fw={600}>AI assistant provider</Text>
        <Text size="sm" c="dimmed">
          Admins and analysts can send messages and masked findings to this OpenAI-compatible provider.
          Leave the key blank to keep the saved key when changing only the model or headers.
          Saving resets the context sent to the provider.
        </Text>
        {isError && <Alert color="red">Could not load provider settings.</Alert>}
        {data && (
          <form key={`${data.endpoint_url}|${data.model}|${data.key_configured}|${JSON.stringify(data.extra_headers ?? {})}`} onSubmit={async event => {
            event.preventDefault()
            if (operation) return
            const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null
            const action = submitter?.value === "test" ? "test" : "save"
            const fields = new FormData(event.currentTarget)
            const rawExtraHeaders = String(fields.get("extra_headers") ?? "").trim()
            let extraHeaders: Record<string, string> = {}
            if (rawExtraHeaders) {
              try {
                const parsed: unknown = JSON.parse(rawExtraHeaders)
                if (
                  !parsed
                  || typeof parsed !== "object"
                  || Array.isArray(parsed)
                  || Object.values(parsed).some(v => typeof v !== "string")
                ) {
                  throw new Error("Invalid extra headers")
                }
                extraHeaders = parsed as Record<string, string>
              } catch {
                setFeedback({ text: "Extra headers must be a JSON object of string values.", error: true })
                return
              }
            }
            const body: ProviderInput = {
              endpoint_url: String(fields.get("endpoint_url")).trim(),
              model: String(fields.get("model")).trim(),
              extra_headers: extraHeaders,
              ...(key.trim() !== "" ? { api_key: key } : {}),
            }
            setOperation(action)
            setFeedback(undefined)
            try {
              if (action === "test") {
                await apiFetch("/assistant/settings/test", { method: "POST", body: JSON.stringify(body) })
                setFeedback({ text: "Test request succeeded" })
              } else {
                const next = await apiFetch<Provider>("/assistant/settings", { method: "PUT", body: JSON.stringify(body) })
                queryClient.setQueryData(["assistant", "settings"], next)
                setSaved(true)
                setFeedback({ text: "Provider saved" })
              }
            } catch {
              setFeedback({
                text: action === "test"
                  ? "Test request failed. Check the endpoint, model, key and streaming support."
                  : "Could not save provider. Check the HTTPS endpoint, model and key.",
                error: true,
              })
            } finally {
              if (action === "save") setKey("")
              setOperation(null)
            }
          }}>
            <Stack gap="sm">
              <Group grow>
                <TextInput name="endpoint_url" label="Chat Completions-compatible endpoint URL" type="url" required
                  value={endpointUrl} onChange={e => setEndpointUrl(e.currentTarget.value)}
                  placeholder="https://provider.example/v1/chat/completions" />
                <TextInput name="model" label="Provider model" required defaultValue={data.model} />
              </Group>
              <PasswordInput aria-label="Provider API key" label="Provider API key" required={keyRequired} autoComplete="new-password"
                placeholder={keyRequired ? "Enter provider key" : "Leave blank to keep saved key"}
                value={key} onChange={e => setKey(e.currentTarget.value)} />
              <Textarea
                name="extra_headers"
                label="Extra headers (JSON)"
                description="Optional non-secret headers sent to the provider. Use {session_id} for the per-conversation ID."
                placeholder='{"x-cmd-zdr": "1"}'
                autosize
                minRows={2}
                maxRows={6}
                styles={{ input: { fontFamily: "var(--font-mono)" } }}
                defaultValue={data.extra_headers && Object.keys(data.extra_headers).length > 0 ? JSON.stringify(data.extra_headers, null, 2) : ""}
              />
              <Group>
                <Button type="submit" loading={operation === "save"} disabled={operation !== null && operation !== "save"} size="xs">
                  Save provider
                </Button>
                <Button type="submit" value="test" variant="default" loading={operation === "test"}
                  disabled={operation !== null && operation !== "test"} size="xs">Test connection</Button>
                {(data.key_configured || saved) && (
                  <Button type="button" variant="subtle" color="red" loading={operation === "remove"}
                    disabled={operation !== null && operation !== "remove"} size="xs" onClick={() => void removeProvider()}>
                    Remove provider
                  </Button>
                )}
                {feedback && <Text size="sm" c={feedback.error ? "red" : "cyan"}
                  role={feedback.error ? "alert" : "status"}>{feedback.text}</Text>}
              </Group>
            </Stack>
          </form>
        )}
      </Stack>
    </Box>
  )
}

export function Assistant({ admin }: { admin: boolean }) {
  const [opened, setOpened] = useState(false)
  return <>
    <Tooltip label="Open assistant">
      <ActionIcon aria-label="Open assistant" variant="subtle" color="gray" onClick={() => setOpened(true)}>
        <MessageSquare size={17} />
      </ActionIcon>
    </Tooltip>
    <Drawer opened={opened} onClose={() => setOpened(false)} position="right" size="lg" title="Assistant">
      {opened && <Chat admin={admin} close={() => setOpened(false)} />}
    </Drawer>
  </>
}

type ReplySegment = { kind: "text"; text: string } | { kind: "tool"; label: string }
type ChatRow = Exchange & { segments?: ReplySegment[] }

function appendDelta(rows: ChatRow[], text: string): ChatRow[] {
  return rows.map((row, i) => {
    if (i !== rows.length - 1) return row
    const segs = row.segments ?? []
    const last = segs[segs.length - 1]
    let nextSegments: ReplySegment[]
    if (last?.kind === "text") {
      nextSegments = [...segs.slice(0, -1), { kind: "text", text: last.text + text }]
    } else {
      const cleaned = last?.kind === "tool" ? text.replace(/^\n+/, "") : text
      nextSegments = cleaned ? [...segs, { kind: "text", text: cleaned }] : segs
    }
    return { ...row, reply: row.reply + text, segments: nextSegments }
  })
}

function appendTool(rows: ChatRow[], tool: AssistantToolCall): ChatRow[] {
  return rows.map((row, i) => {
    if (i !== rows.length - 1) return row
    const segs = row.segments ?? []
    return { ...row, segments: [...segs, { kind: "tool", label: tool.label }] }
  })
}

function Chat({ admin, close }: { admin: boolean; close: () => void }) {
  const navigate = useNavigate()
  const [history, setHistory] = useState<ChatRow[]>([])
  const [message, setMessage] = useState("")
  const [draft, setDraft] = useState<AssistantDraft>()
  const [status, setStatus] = useState("")
  const [busy, setBusy] = useState(true)
  const [activeJobId, setActiveJobId] = useState<string | null>(null)
  const [error, setError] = useState("")
  const active = useRef<AbortController | null>(null)
  const log = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const controller = new AbortController()
    active.current = controller
    void (async () => {
      try {
        const activeChat = await fetchActiveChat(controller.signal)
        const rows = await apiFetch<Exchange[]>("/assistant/history", { signal: controller.signal })
        if (controller.signal.aborted) return
        if (activeChat.active && activeChat.job_id && activeChat.message) {
          setActiveJobId(activeChat.job_id)
          setHistory([...rows, { message: activeChat.message, reply: "", segments: [] }])
          try {
            await resumeChatStream(
              activeChat.job_id,
              controller.signal,
              text => setHistory(curr => appendDelta(curr, text)),
              setDraft,
              tool => setHistory(curr => appendTool(curr, tool)),
            )
          } catch (err) {
            if (!controller.signal.aborted) {
              setError(err instanceof Error ? err.message : "Could not resume chat.")
            }
          } finally {
            if (!controller.signal.aborted) {
              setActiveJobId(null)
              setBusy(false)
            }
          }
          return
        }
        setHistory(rows)
        setBusy(false)
      } catch {
        if (!controller.signal.aborted) {
          setError("Could not load history.")
          setBusy(false)
        }
      }
    })()
    return () => active.current?.abort()
  }, [])

  useEffect(() => {
    if (log.current) log.current.scrollTop = log.current.scrollHeight
  }, [history])

  async function run(action: (signal: AbortSignal) => Promise<void>, onError?: () => void) {
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setError("")
    setStatus("")
    try {
      await action(controller.signal)
    } catch (err) {
      if (!controller.signal.aborted) {
        onError?.()
        setError(err instanceof Error ? err.message : "Request failed")
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  function send() {
    const question = message.trim()
    if (!question || busy) return
    let receivedDelta = false
    setMessage("")
    setDraft(undefined)
    setActiveJobId(null)
    setHistory(rows => [...rows.slice(-49), { message: question, reply: "", segments: [] }])
    void run(
      async signal => {
        try {
          await streamChat(
            question,
            signal,
            text => {
              receivedDelta = true
              setHistory(rows => appendDelta(rows, text))
            },
            setDraft,
            tool => {
              receivedDelta = true
              setHistory(rows => appendTool(rows, tool))
            },
            setActiveJobId,
          )
        } finally {
          if (!signal.aborted) setActiveJobId(null)
        }
      },
      () => {
        if (!receivedDelta) {
          setHistory(rows => {
            const last = rows[rows.length - 1]
            if (last && last.message === question && last.reply === "") {
              return rows.slice(0, -1)
            }
            return rows
          })
          setMessage(prev => prev || question)
        }
      },
    )
  }

  function stop() {
    const jobId = activeJobId
    if (!jobId) return
    active.current?.abort()
    setActiveJobId(null)
    setBusy(false)
    void cancelActiveChat(jobId).catch(() => {})
  }

  return <Stack gap="sm">
    <Text size="xs" c="dimmed">
      Your conversation history and requested masked data go to the configured provider.
      Never paste credentials. Your last 50 exchanges are saved.
    </Text>
    <Box role="log" ref={log} mah="58vh" style={{ overflowY: "auto", overflowWrap: "anywhere" }}>
      {history.map((row, index) => <Box key={index} mb="md">
        <Text size="xs" c="cyan" fw={600}>You</Text>
        <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>{row.message}</Text>
        <Text size="xs" mt="xs" c="dimmed" fw={600}>Assistant</Text>
        {row.segments?.length
          ? row.segments.map((seg, segIndex) =>
            seg.kind === "tool"
              ? <Text key={segIndex} size="xs" c="dimmed" my={4}>{seg.label}</Text>
              : <Markdown key={segIndex} text={seg.text} />)
          : <Markdown text={row.reply} />}
      </Box>)}
    </Box>
    {draft && admin && <Stack role="region" aria-label="Source draft" className="dw-panel" p="sm">
      <Text fw={600}>Source draft · {draft.name}</Text>
      <Code block mah={200}>{JSON.stringify(draft, null, 2)}</Code>
      <Group>
        <Button size="xs" variant="default" disabled={busy} onClick={() => run(async signal => {
          const result = await apiFetch<Preview>("/assistant/drafts/dry-run", {
            method: "POST", body: JSON.stringify(draft), signal,
          })
          setStatus(`Dry run ${result.status} · ${result.metrics.candidates ?? result.metrics.fetched} candidates`)
        })}>Dry run</Button>
        <Button size="xs" disabled={busy} onClick={() => {
          close()
          navigate("/sources", { state: { assistantDraft: draft } })
        }}>Open in source editor</Button>
      </Group>
      {status && <Text role="status" size="sm">{status}</Text>}
    </Stack>}
    {error && <Alert color="red">{error}</Alert>}
    <Textarea label="Message" autosize minRows={2} maxRows={6} maxLength={4000} value={message}
      placeholder="Ask about findings, runs or quotas" onChange={e => setMessage(e.currentTarget.value)}
      onKeyDown={event => {
        if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
          event.preventDefault()
          send()
        }
      }} />
    <Group justify="space-between">
      <Button variant="subtle" color="gray" size="xs" disabled={busy || !history.length}
        onClick={() => run(async signal => {
          await apiFetch("/assistant/history", { method: "DELETE", signal })
          setHistory([])
          setDraft(undefined)
        })}>Clear chat</Button>
      <Group gap="xs">
        {busy && activeJobId && (
          <Button size="xs" variant="default" color="red" onClick={stop}>Stop</Button>
        )}
        <Button size="sm" loading={busy} disabled={!message.trim()} onClick={send}>Send</Button>
      </Group>
    </Group>
  </Stack>
}
