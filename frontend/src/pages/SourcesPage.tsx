import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Box,
  Button,
  Group,
  Modal,
  Select,
  Stack,
  Switch,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core"
import { Play, Upload } from "lucide-react"
import { useNavigate } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { PipelineRunOut, SourceOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { OathnetUploadModal } from "../components/OathnetUploadModal"
import { StatusPill } from "../components/SeverityPill"

interface SourceDraft {
  queue: string
  enabled: boolean
  cron_expr: string
  catch_up: boolean
  config: Record<string, unknown>
}

export function SourcesPage() {
  const { isAdmin, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const { data: sources, isLoading } = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const [uploadOpen, setUploadOpen] = useState(false)
  const [editing, setEditing] = useState<SourceOut | null>(null)
  const [draft, setDraft] = useState<SourceDraft | null>(null)
  const [jsonText, setJsonText] = useState("")
  const [jsonError, setJsonError] = useState<string | null>(null)
  const [editorTab, setEditorTab] = useState<string | null>("form")
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)

  const openEditor = (src: SourceOut) => {
    const initial: SourceDraft = {
      queue: src.queue,
      enabled: src.enabled,
      cron_expr: src.cron_expr,
      catch_up: src.catch_up,
      config: src.config ?? {},
    }
    setEditing(src)
    setDraft(initial)
    setJsonText(JSON.stringify(initial, null, 2))
    setJsonError(null)
    setEditorTab("form")
    setStatusMsg(null)
  }

  const updateDraft = (patch: Partial<SourceDraft>) => {
    if (!draft) return
    const next = { ...draft, ...patch }
    setDraft(next)
    setJsonText(JSON.stringify(next, null, 2))
    setJsonError(null)
  }

  const handleJsonChange = (val: string) => {
    setJsonText(val)
    if (!draft) return
    try {
      const parsed = JSON.parse(val) as Record<string, unknown>
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setJsonError("JSON root must be an object")
        return
      }
      setDraft({
        queue: typeof parsed.queue === "string" ? parsed.queue : draft.queue,
        enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : draft.enabled,
        cron_expr: typeof parsed.cron_expr === "string" ? parsed.cron_expr : draft.cron_expr,
        catch_up: typeof parsed.catch_up === "boolean" ? parsed.catch_up : draft.catch_up,
        config:
          parsed.config && typeof parsed.config === "object" && !Array.isArray(parsed.config)
            ? (parsed.config as Record<string, unknown>)
            : draft.config,
      })
      setJsonError(null)
    } catch {
      setJsonError("Invalid JSON syntax")
    }
  }

  const handleDryRun = async () => {
    if (!editing) return
    setTesting(true)
    setStatusMsg(null)
    try {
      const res = await apiFetch<PipelineRunOut>(`/sources/${editing.id}/test`, { method: "POST" })
      setStatusMsg(`Dry run ${res.status} (${JSON.stringify(res.metrics ?? {})})`)
    } catch (err) {
      setStatusMsg(`Dry run failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setTesting(false)
    }
  }

  const handleSave = async () => {
    if (!editing || !draft || jsonError) return
    setSaving(true)
    setStatusMsg(null)
    try {
      await apiFetch<SourceOut>(`/sources/${editing.id}`, {
        method: "PATCH",
        body: JSON.stringify(draft),
      })
      await queryClient.invalidateQueries({ queryKey: ["sources"] })
      setStatusMsg("Saved")
    } catch (err) {
      setStatusMsg(`Save failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setSaving(false)
    }
  }

  const handleTriggerRun = async (id: string) => {
    const res = await apiFetch<PipelineRunOut>(`/sources/${id}/run`, { method: "POST" })
    await queryClient.invalidateQueries({ queryKey: ["runs"] })
    navigate(`/runs/${res.id}`)
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Title order={2} style={{ fontSize: 18 }}>
          Sources
        </Title>
        {canTriage && (
          <Button size="xs" variant="default" leftSection={<Upload size={13} />} onClick={() => setUploadOpen(true)}>
            Upload OathNet HTML
          </Button>
        )}
      </Group>

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Kind</th>
              <th>Queue</th>
              <th>Schedule</th>
              <th>Enabled</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {(sources ?? []).map((src) => (
              <tr key={src.id}>
                <td className="dw-mono" style={{ fontWeight: 600 }}>
                  {src.name}
                </td>
                <td className="dw-mono">{src.kind}</td>
                <td className="dw-mono">{src.queue}</td>
                <td className="dw-mono">{src.cron_expr}</td>
                <td>
                  <StatusPill status={src.enabled ? "enabled" : "disabled"} />
                </td>
                <td>
                  <Group gap="xs" wrap="nowrap">
                    {isAdmin && (
                      <>
                        <Button size="compact-xs" variant="default" onClick={() => openEditor(src)}>
                          Edit {src.name}
                        </Button>
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          leftSection={<Play size={11} />}
                          onClick={() => void handleTriggerRun(src.id)}
                        >
                          Run
                        </Button>
                      </>
                    )}
                  </Group>
                </td>
              </tr>
            ))}
            {!isLoading && (sources ?? []).length === 0 && (
              <tr>
                <td colSpan={6} style={{ color: "var(--dw-text-muted)" }}>
                  No sources configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <Modal
        opened={Boolean(editing && draft)}
        onClose={() => setEditing(null)}
        title={editing ? `Edit ${editing.name}` : "Edit source"}
        size="lg"
      >
        {editing && draft && (
          <Stack gap="md">
            <Tabs value={editorTab} onChange={setEditorTab} color="cyan">
              <Tabs.List>
                <Tabs.Tab value="form">Form</Tabs.Tab>
                <Tabs.Tab value="json">JSON</Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="form" pt="sm">
                <Stack gap="sm">
                  <TextInput
                    label="Schedule (cron)"
                    className="dw-mono"
                    value={draft.cron_expr}
                    onChange={(e) => updateDraft({ cron_expr: e.currentTarget.value })}
                  />
                  <Group grow>
                    <Select
                      label="Queue"
                      value={draft.queue}
                      data={["fast", "heavy"]}
                      onChange={(val) => updateDraft({ queue: val ?? "fast" })}
                    />
                    <TextInput
                      label="Target URL"
                      value={typeof draft.config.url === "string" ? draft.config.url : ""}
                      onChange={(e) =>
                        updateDraft({ config: { ...draft.config, url: e.currentTarget.value } })
                      }
                    />
                  </Group>
                  <Group>
                    <Switch
                      label="Enabled"
                      checked={draft.enabled}
                      onChange={(e) => updateDraft({ enabled: e.currentTarget.checked })}
                    />
                    <Switch
                      label="Catch-up missed runs"
                      checked={draft.catch_up}
                      onChange={(e) => updateDraft({ catch_up: e.currentTarget.checked })}
                    />
                  </Group>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="json" pt="sm">
                <Textarea
                  aria-label="Source JSON"
                  minRows={10}
                  autosize
                  styles={{ input: { fontFamily: "ui-monospace, monospace", fontSize: 12 } }}
                  value={jsonText}
                  onChange={(e) => handleJsonChange(e.currentTarget.value)}
                  error={jsonError}
                />
              </Tabs.Panel>
            </Tabs>

            {statusMsg && (
              <Box role="status" className="dw-panel" p="xs">
                <Text size="xs" className="dw-mono">
                  {statusMsg}
                </Text>
              </Box>
            )}

            <Group justify="space-between">
              <Button variant="default" onClick={() => void handleDryRun()} loading={testing}>
                Dry run
              </Button>
              <Group gap="xs">
                <Button variant="subtle" onClick={() => setEditing(null)}>
                  Close
                </Button>
                <Button color="cyan" onClick={() => void handleSave()} loading={saving} disabled={Boolean(jsonError)}>
                  Save
                </Button>
              </Group>
            </Group>
          </Stack>
        )}
      </Modal>

      <OathnetUploadModal
        opened={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onUploaded={(runId) => {
          void queryClient.invalidateQueries({ queryKey: ["sources"] })
          navigate(`/runs/${runId}`)
        }}
      />
    </Stack>
  )
}
