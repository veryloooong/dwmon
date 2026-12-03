import { useEffect, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Group, Stack, Switch, Text, Textarea, TextInput, Title } from "@mantine/core"

import { apiFetch } from "../api/client"
import type { ApiKeyOut, ScopeSettingsOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"

export function SettingsPage() {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()

  const { data: settings } = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<ScopeSettingsOut>("/settings"),
  })

  const { data: apiKeys } = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => apiFetch<ApiKeyOut[]>("/auth/api-keys"),
    enabled: isAdmin,
  })

  const [domainsText, setDomainsText] = useState("")
  const [exclusionsText, setExclusionsText] = useState("")
  const [maxMb, setMaxMb] = useState("1")
  const [ttlDays, setTtlDays] = useState("7")
  const [redisStreams, setRedisStreams] = useState(false)
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!settings) return
    setDomainsText(settings.company_domains.join("\n"))
    setExclusionsText(settings.exclusion_patterns.join("\n"))
    setMaxMb(String(settings.artifact_retention_max_mb))
    setTtlDays(String(settings.artifact_retention_ttl_days))
    setRedisStreams(Boolean(settings.output_settings?.redis_streams_enabled))
  }, [settings])

  const handleSave = async () => {
    const parsedMaxMb = Number(maxMb.trim())
    const parsedTtlDays = Number(ttlDays.trim())
    if (!Number.isInteger(parsedMaxMb) || parsedMaxMb < 1 || parsedMaxMb > 2048) {
      setStatusMsg("Save failed: Artifact retention max MB must be an integer between 1 and 2048")
      return
    }
    if (!Number.isInteger(parsedTtlDays) || parsedTtlDays < 1 || parsedTtlDays > 3650) {
      setStatusMsg("Save failed: Artifact retention days must be an integer between 1 and 3650")
      return
    }
    setSaving(true)
    setStatusMsg(null)
    try {
      await apiFetch<ScopeSettingsOut>("/settings", {
        method: "PATCH",
        body: JSON.stringify({
          company_domains: domainsText.split("\n").map((s) => s.trim()).filter(Boolean),
          exclusion_patterns: exclusionsText.split("\n").map((s) => s.trim()).filter(Boolean),
          artifact_retention_max_mb: parsedMaxMb,
          artifact_retention_ttl_days: parsedTtlDays,
          output_settings: { ...(settings?.output_settings ?? {}), redis_streams_enabled: redisStreams },
        }),
      })
      await queryClient.invalidateQueries({ queryKey: ["settings"] })
      await queryClient.invalidateQueries({ queryKey: ["audit"] })
      setStatusMsg("Settings saved")
    } catch (err) {
      setStatusMsg(`Save failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setSaving(false)
    }
  }

  const handleReclassify = async () => {
    setSaving(true)
    setStatusMsg(null)
    try {
      const res = await apiFetch<{ updated_findings: number }>("/settings/reclassify", { method: "POST" })
      setStatusMsg(`Reclassified ${res.updated_findings} findings`)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Stack gap="md">
      <Title order={2} style={{ fontSize: 18 }}>
        Settings
      </Title>

      <Box className="dw-panel" p="md">
        <Stack gap="sm">
          <Textarea
            label="Company domains (one per line)"
            minRows={4}
            autosize
            styles={{ input: { fontFamily: "ui-monospace, monospace", fontSize: 12 } }}
            value={domainsText}
            onChange={(e) => setDomainsText(e.currentTarget.value)}
            disabled={!isAdmin}
          />
          <Textarea
            label="Exclusion patterns (one regex per line)"
            minRows={2}
            autosize
            styles={{ input: { fontFamily: "ui-monospace, monospace", fontSize: 12 } }}
            value={exclusionsText}
            onChange={(e) => setExclusionsText(e.currentTarget.value)}
            disabled={!isAdmin}
          />
          <Group grow>
            <TextInput
              label="Artifact retention max MB"
              description="Allowed: 1–2048 MB"
              value={maxMb}
              onChange={(e) => setMaxMb(e.currentTarget.value)}
              disabled={!isAdmin}
            />
            <TextInput
              label="Artifact retention days"
              description="Allowed: 1–3650 days"
              value={ttlDays}
              onChange={(e) => setTtlDays(e.currentTarget.value)}
              disabled={!isAdmin}
            />
          </Group>
          <Switch
            label="Redis Streams SIEM event publishing"
            checked={redisStreams}
            onChange={(e) => setRedisStreams(e.currentTarget.checked)}
            disabled={!isAdmin}
          />

          {statusMsg && (
            <Text role="status" size="xs" c="cyan" className="dw-mono">
              {statusMsg}
            </Text>
          )}

          {isAdmin && (
            <Group justify="flex-end" gap="xs">
              <Button variant="default" onClick={() => void handleReclassify()} loading={saving}>
                Reclassify findings
              </Button>
              <Button color="cyan" onClick={() => void handleSave()} loading={saving}>
                Save settings
              </Button>
            </Group>
          )}
        </Stack>
      </Box>

      {isAdmin && (
        <Box className="dw-table-wrap">
          <Box px="sm" py="xs" style={{ borderBottom: "1px solid var(--dw-border)" }}>
            <Text size="sm" fw={600}>
              API Keys ({apiKeys?.length ?? 0})
            </Text>
          </Box>
          <table className="dw-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Scopes</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {(apiKeys ?? []).map((k) => (
                <tr key={k.id}>
                  <td className="dw-mono">{k.name}</td>
                  <td className="dw-mono">{k.scopes.join(", ")}</td>
                  <td className="dw-mono">{k.created_at.slice(0, 19).replace("T", " ")}</td>
                </tr>
              ))}
              {(apiKeys ?? []).length === 0 && (
                <tr>
                  <td colSpan={3} style={{ color: "var(--dw-text-muted)" }}>
                    No API keys issued.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </Box>
      )}
    </Stack>
  )
}
