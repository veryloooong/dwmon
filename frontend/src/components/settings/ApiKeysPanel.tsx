import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Checkbox, Group, Modal, Stack, Text, TextInput } from "@mantine/core"
import { Check, Copy, Plus } from "lucide-react"

import { apiFetch } from "../../api/client"
import type { ApiKeyCreatedOut, ApiKeyOut } from "../../api/types"
import { QueryErrorAlert } from "../QueryErrorAlert"

const ALL_KEY_SCOPES = [
  "findings:read",
  "accounts:read",
  "findings:reveal",
  "findings:write",
  "exports:read",
  "notifications:write",
  "admin",
] as const

export function ApiKeysPanel() {
  const queryClient = useQueryClient()
  const { data: apiKeys, isLoading, isError, error } = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => apiFetch<ApiKeyOut[]>("/auth/api-keys"),
  })

  const [modalOpen, setModalOpen] = useState(false)
  const [name, setName] = useState("")
  const [scopes, setScopes] = useState<string[]>(["findings:read"])
  const [createdKey, setCreatedKey] = useState<ApiKeyCreatedOut | null>(null)
  const [copied, setCopied] = useState(false)
  const [saving, setSaving] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [status, setStatus] = useState<string | null>(null)

  const toggleScope = (scope: string, checked: boolean) => {
    setScopes((prev) => (checked ? Array.from(new Set([...prev, scope])) : prev.filter((s) => s !== scope)))
  }

  const handleCreate = async () => {
    if (!name.trim() || scopes.length === 0) return
    setSaving(true)
    setFormError(null)
    setStatus(null)
    try {
      const created = await apiFetch<ApiKeyCreatedOut>("/auth/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: name.trim(), scopes }),
      })
      setCreatedKey(created)
      await queryClient.invalidateQueries({ queryKey: ["api-keys"] })
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to create API key")
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (key: ApiKeyOut) => {
    setDeletingId(key.id)
    setStatus(null)
    try {
      await apiFetch<void>(`/auth/api-keys/${encodeURIComponent(key.id)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["api-keys"] })
      await queryClient.invalidateQueries({ queryKey: ["audit"] })
      setStatus(`Deleted API key "${key.name}".`)
    } catch (err) {
      setStatus(`Delete failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    } finally {
      setDeletingId(null)
    }
  }

  const closeModal = () => {
    setModalOpen(false)
    setCreatedKey(null)
    setName("")
    setScopes(["findings:read"])
    setCopied(false)
    setFormError(null)
  }

  const handleCopy = async () => {
    if (!createdKey) return
    try {
      await navigator.clipboard.writeText(createdKey.api_key)
      setCopied(true)
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <>
      <Box className="dw-table-wrap">
        <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
          <Text size="sm" fw={600}>
            API Keys ({apiKeys?.length ?? 0})
          </Text>
          <Button
            size="compact-xs"
            color="cyan"
            leftSection={<Plus size={12} />}
            onClick={() => {
              setCreatedKey(null)
              setName("")
              setScopes(["findings:read"])
              setCopied(false)
              setFormError(null)
              setModalOpen(true)
            }}
          >
            New API key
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
              <th>Name</th>
              <th>Scopes</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {(apiKeys ?? []).map((k) => (
              <tr key={k.id}>
                <td className="dw-mono">{k.name}</td>
                <td className="dw-mono">{k.scopes.join(", ")}</td>
                <td className="dw-mono">{k.created_at.slice(0, 19).replace("T", " ")}</td>
                <td>
                  <Button
                    size="compact-xs"
                    variant="subtle"
                    color="red"
                    loading={deletingId === k.id}
                    disabled={deletingId !== null}
                    aria-label={`Delete API key ${k.name}`}
                    onClick={() => void handleDelete(k)}
                  >
                    Delete
                  </Button>
                </td>
              </tr>
            ))}
            {!isLoading && !isError && (apiKeys ?? []).length === 0 && (
              <tr>
                <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                  No API keys issued.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {isError && <QueryErrorAlert error={error} label="Could not load API keys" />}
      </Box>

      <Modal opened={modalOpen} onClose={closeModal} title="New API key" size="md">
        {!createdKey ? (
          <Stack gap="md">
            <TextInput
              label="Name"
              placeholder="e.g. SIEM exporter"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
            />
            <Stack gap="xs">
              <Text size="xs" fw={600}>
                Scopes
              </Text>
              {ALL_KEY_SCOPES.map((sc) => (
                <Checkbox
                  key={sc}
                  label={sc}
                  checked={scopes.includes(sc)}
                  onChange={(e) => toggleScope(sc, e.currentTarget.checked)}
                />
              ))}
            </Stack>
            {formError && (
              <Text size="xs" c="red" role="alert">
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
                disabled={!name.trim() || scopes.length === 0}
                onClick={() => void handleCreate()}
              >
                Create key
              </Button>
            </Group>
          </Stack>
        ) : (
          <Stack gap="md">
            <Text size="xs" c="dimmed">
              Copy this API key now. It will not be shown again.
            </Text>
            <Box className="dw-panel" p="sm">
              <Group justify="space-between" wrap="nowrap">
                <code className="dw-mono" style={{ fontSize: 12, wordBreak: "break-all" }}>
                  {createdKey.api_key}
                </code>
                <Button
                  size="compact-xs"
                  variant="default"
                  leftSection={copied ? <Check size={12} /> : <Copy size={12} />}
                  onClick={() => void handleCopy()}
                >
                  Copy key
                </Button>
              </Group>
            </Box>
            <Group justify="flex-end">
              <Button color="cyan" onClick={closeModal}>
                Done
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </>
  )
}
