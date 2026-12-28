import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Group, Modal, PasswordInput, Stack, Text, TextInput } from "@mantine/core"
import { Plus } from "lucide-react"

import { apiFetch } from "../../api/client"
import type { ScriptCookieOut } from "../../api/types"
import { QueryErrorAlert } from "../QueryErrorAlert"

export function ScriptCookiesPanel() {
  const queryClient = useQueryClient()
  const { data: scriptCookies, isLoading, isError, error } = useQuery({
    queryKey: ["script-cookies"],
    queryFn: () => apiFetch<ScriptCookieOut[]>("/script-cookies"),
  })

  const [modalOpen, setModalOpen] = useState(false)
  const [host, setHost] = useState("")
  const [hostLocked, setHostLocked] = useState(false)
  const [value, setValue] = useState("")
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [status, setStatus] = useState<string | null>(null)

  const openModal = (existingHost = "") => {
    setHost(existingHost)
    setHostLocked(Boolean(existingHost))
    setValue("")
    setFormError(null)
    setModalOpen(true)
  }

  const closeModal = () => {
    setModalOpen(false)
    setHost("")
    setHostLocked(false)
    setValue("")
    setFormError(null)
  }

  const handleSave = async () => {
    const cleanHost = host.trim().toLowerCase()
    if (!cleanHost || !value.trim()) return
    setSaving(true)
    setFormError(null)
    setStatus(null)
    try {
      await apiFetch<ScriptCookieOut>(`/script-cookies/${encodeURIComponent(cleanHost)}`, {
        method: "PUT",
        body: JSON.stringify({ cookie: value }),
      })
      await queryClient.invalidateQueries({ queryKey: ["script-cookies"] })
      setStatus(`Saved session cookie for ${cleanHost} — active on next run.`)
      closeModal()
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save cookie")
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (targetHost: string) => {
    setStatus(null)
    try {
      await apiFetch<void>(`/script-cookies/${encodeURIComponent(targetHost)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["script-cookies"] })
      setStatus(`Removed session cookie for ${targetHost}.`)
    } catch (err) {
      setStatus(`Remove failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    }
  }

  return (
    <>
      <Box className="dw-table-wrap">
        <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
          <Text size="sm" fw={600}>
            Scripted Collector Cookies ({scriptCookies?.length ?? 0})
          </Text>
          <Button
            size="compact-xs"
            color="cyan"
            leftSection={<Plus size={12} />}
            onClick={() => openModal()}
          >
            Add cookie
          </Button>
        </Group>
        {status && (
          <Text role="status" size="xs" c="cyan" className="dw-mono" px="sm" py="xs">
            {status}
          </Text>
        )}
        <table className="dw-table">
          <thead>
            <tr>
              <th>Host</th>
              <th>Status</th>
              <th>Updated</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {(scriptCookies ?? []).map((item) => (
              <tr key={item.host}>
                <td className="dw-mono">{item.host}</td>
                <td className="dw-mono">Configured ({item.cookie_length} chars)</td>
                <td className="dw-mono">
                  {item.updated_at ? item.updated_at.slice(0, 19).replace("T", " ") : "—"}
                </td>
                <td>
                  <Group gap="xs" wrap="nowrap">
                    <Button size="compact-xs" variant="default" onClick={() => openModal(item.host)}>
                      Update
                    </Button>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="red"
                      onClick={() => void handleDelete(item.host)}
                    >
                      Remove
                    </Button>
                  </Group>
                </td>
              </tr>
            ))}
            {!isLoading && !isError && (scriptCookies ?? []).length === 0 && (
              <tr>
                <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                  No scripted collector cookies configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {isError && <QueryErrorAlert error={error} label="Could not load script cookies" />}
      </Box>

      <Modal
        opened={modalOpen}
        onClose={closeModal}
        title={hostLocked ? `Update cookie for ${host}` : "Add scripted collector cookie"}
        size="md"
      >
        <Stack gap="md">
          <TextInput
            label="Host"
            placeholder="secretline.top"
            className="dw-mono"
            disabled={hostLocked}
            value={host}
            onChange={(e) => setHost(e.currentTarget.value)}
          />
          <PasswordInput
            label="Cookie header value"
            description="Paste the Cookie header from browser DevTools. Stored write-only and never displayed again."
            placeholder="sid=...; cf_clearance=..."
            value={value}
            onChange={(e) => setValue(e.currentTarget.value)}
          />
          {formError && (
            <Text size="xs" c="red">
              {formError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={closeModal}>
              Cancel
            </Button>
            <Button
              color="cyan"
              loading={saving}
              disabled={!host.trim() || !value.trim()}
              onClick={() => void handleSave()}
            >
              Save cookie
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  )
}
