import { useEffect, useRef, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import {
  ActionIcon, Alert, Box, Button, Code, Drawer, Group, PasswordInput, Stack, Text, Textarea, TextInput, Tooltip,
} from "@mantine/core"
import { MessageSquare } from "lucide-react"
import { useNavigate } from "react-router-dom"
import { streamChat, type AssistantDraft, type Exchange } from "../api/assistant"
import { apiFetch } from "../api/client"
import type { components } from "../api/schema.generated"

type Provider = components["schemas"]["ProviderView"]
type Preview = components["schemas"]["Preview"]

export function ProviderSettings() {
  const { data, isError } = useQuery({
    queryKey: ["assistant", "settings"],
    queryFn: () => apiFetch<Provider>("/assistant/settings"),
  })
  const [key, setKey] = useState("")
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState(false)

  return (
    <Box className="dw-panel" p="md">
      <Stack gap="sm">
        <Text fw={600}>AI assistant provider</Text>
        <Text size="sm" c="dimmed">
          Admins and analysts can send messages and masked findings to this OpenAI-compatible provider.
          Enter the key each time you save. Saving resets the context sent to the provider.
        </Text>
        {isError && <Alert color="red">Could not load provider settings.</Alert>}
        {data && (
          <form onSubmit={async event => {
            event.preventDefault()
            const form = new FormData(event.currentTarget)
            setSaving(true)
            setError(false)
            setSaved(false)
            try {
              await apiFetch<Provider>("/assistant/settings", {
                method: "PUT", body: JSON.stringify({
                  base_url: form.get("base_url"), model: form.get("model"), api_key: key,
                }),
              })
              setSaved(true)
            } catch {
              setError(true)
            } finally {
              setKey("")
              setSaving(false)
            }
          }}>
            <Stack gap="sm">
              <Group grow>
                <TextInput name="base_url" label="Provider base URL" type="url" required
                  defaultValue={data.base_url} placeholder="https://provider.example/v1" />
                <TextInput name="model" label="Provider model" required defaultValue={data.model} />
              </Group>
              <PasswordInput aria-label="Provider API key" label="Provider API key" required autoComplete="new-password"
                placeholder={data.key_configured || saved ? "Key configured" : "Enter provider key"}
                value={key} onChange={e => setKey(e.currentTarget.value)} />
              <Group>
                <Button type="submit" loading={saving} size="xs">Save provider</Button>
                {saved && <Text size="sm" c="cyan">Provider saved</Text>}
                {error && <Text c="red" role="alert">Could not save provider. Check the HTTPS URL, model and key.</Text>}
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

function Chat({ admin, close }: { admin: boolean; close: () => void }) {
  const navigate = useNavigate()
  const [history, setHistory] = useState<Exchange[]>([])
  const [message, setMessage] = useState("")
  const [draft, setDraft] = useState<AssistantDraft>()
  const [status, setStatus] = useState("")
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState("")
  const active = useRef<AbortController | null>(null)
  const log = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const controller = new AbortController()
    active.current = controller
    apiFetch<Exchange[]>("/assistant/history", { signal: controller.signal })
      .then(setHistory)
      .catch(() => { if (!controller.signal.aborted) setError("Could not load history.") })
      .finally(() => { if (!controller.signal.aborted) setBusy(false) })
    return () => active.current?.abort()
  }, [])

  useEffect(() => {
    if (log.current) log.current.scrollTop = log.current.scrollHeight
  }, [history])

  async function run(action: (signal: AbortSignal) => Promise<void>) {
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setError("")
    setStatus("")
    try {
      await action(controller.signal)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed")
    } finally {
      setBusy(false)
    }
  }

  function send() {
    const question = message.trim()
    if (!question || busy) return
    setMessage("")
    setDraft(undefined)
    setHistory(rows => [...rows.slice(-49), { message: question, reply: "" }])
    void run(signal => streamChat(question, signal, text => {
      setHistory(rows => rows.map((row, i) => i === rows.length - 1 ? { ...row, reply: row.reply + text } : row))
    }, setDraft))
  }

  return <Stack gap="sm">
    <Text size="xs" c="dimmed">
      Your message, the previous five messages and requested masked data go to the configured provider.
      Never paste credentials. Your last 50 exchanges are saved.
    </Text>
    <Box role="log" ref={log} mah="45vh" style={{ overflowY: "auto", overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>
      {history.map((row, index) => <Box key={index} mb="md">
        <Text size="xs" c="cyan" fw={600}>You</Text>
        <Text size="sm">{row.message}</Text>
        <Text size="xs" mt="xs" c="dimmed" fw={600}>Assistant</Text>
        <Text size="sm">{row.reply}</Text>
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
      <Button size="sm" loading={busy} disabled={!message.trim()} onClick={send}>Send</Button>
    </Group>
  </Stack>
}
