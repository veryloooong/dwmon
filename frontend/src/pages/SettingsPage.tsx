import { useEffect, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Group, NativeSelect, Stack, Switch, Text, Textarea, TextInput, Title } from "@mantine/core"

import { apiFetch } from "../api/client"
import type { ScopeSettingsOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { ProviderSettings } from "../components/Assistant"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { ApiKeysPanel } from "../components/settings/ApiKeysPanel"
import { ScriptCookiesPanel } from "../components/settings/ScriptCookiesPanel"
import { TelegramSessionsPanel } from "../components/settings/TelegramSessionsPanel"

export function SettingsPage() {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()

  const { data: settings, isError: settingsError, error: settingsErrorObj } = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<ScopeSettingsOut>("/settings"),
  })

  const [domainsText, setDomainsText] = useState("")
  const [exclusionsText, setExclusionsText] = useState("")
  const [maxMb, setMaxMb] = useState("1")
  const [ttlDays, setTtlDays] = useState("7")
  const [redisStreams, setRedisStreams] = useState(false)
  const [webhookEnabled, setWebhookEnabled] = useState(false)
  const [webhookUrl, setWebhookUrl] = useState("")
  const [eventSchema, setEventSchema] = useState("dwmon")
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!settings) return
    setDomainsText(settings.company_domains.join("\n"))
    setExclusionsText(settings.exclusion_patterns.join("\n"))
    setMaxMb(String(settings.artifact_retention_max_mb))
    setTtlDays(String(settings.artifact_retention_ttl_days))
    setRedisStreams(Boolean(settings.output_settings?.redis_streams_enabled))
    setWebhookEnabled(Boolean(settings.output_settings?.webhook_enabled))
    setWebhookUrl(
      typeof settings.output_settings?.webhook_url === "string" ? settings.output_settings.webhook_url : "",
    )
    setEventSchema(
      typeof settings.output_settings?.event_schema === "string" ? settings.output_settings.event_schema : "dwmon",
    )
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
    const exclusionPatterns =
      exclusionsText === settings?.exclusion_patterns.join("\n")
        ? undefined
        : exclusionsText
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean)
    setSaving(true)
    setStatusMsg(null)
    try {
      await apiFetch<ScopeSettingsOut>("/settings", {
        method: "PATCH",
        body: JSON.stringify({
          company_domains: domainsText
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
          exclusion_patterns: exclusionPatterns,
          artifact_retention_max_mb: parsedMaxMb,
          artifact_retention_ttl_days: parsedTtlDays,
          output_settings: {
            ...(settings?.output_settings ?? {}),
            redis_streams_enabled: redisStreams,
            webhook_enabled: webhookEnabled,
            webhook_url: webhookUrl.trim() || null,
            event_schema: eventSchema,
          },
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
      await queryClient.invalidateQueries({ queryKey: ["findings"] })
      await queryClient.invalidateQueries({ queryKey: ["accounts"] })
      await queryClient.invalidateQueries({ queryKey: ["overview"] })
      setStatusMsg(`Reclassified ${res.updated_findings} findings`)
    } catch (err) {
      setStatusMsg(`Reclassify failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Stack gap="md">
      <Title order={2} style={{ fontSize: 18 }}>
        Settings
      </Title>

      {settingsError && <QueryErrorAlert error={settingsErrorObj} label="Could not load settings" />}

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
            description="Up to 64 patterns"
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

          <Group gap="lg" wrap="wrap">
            <Switch
              label="Redis Streams SIEM event publishing"
              checked={redisStreams}
              onChange={(e) => setRedisStreams(e.currentTarget.checked)}
              disabled={!isAdmin}
            />
            <Switch
              label="Enable SIEM webhook"
              checked={webhookEnabled}
              onChange={(e) => setWebhookEnabled(e.currentTarget.checked)}
              disabled={!isAdmin}
            />
          </Group>

          <Group grow>
            <TextInput
              label="Webhook URL"
              placeholder="https://siem.example.invalid/events"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.currentTarget.value)}
              disabled={!isAdmin}
            />
            <NativeSelect
              label="Event schema"
              value={eventSchema}
              data={[
                { value: "dwmon", label: "dwmon" },
                { value: "ecs", label: "ECS" },
                { value: "ocsf", label: "OCSF" },
              ]}
              onChange={(e) => setEventSchema(e.currentTarget.value)}
              disabled={!isAdmin}
            />
          </Group>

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

      {isAdmin && <ProviderSettings />}
      {isAdmin && <ApiKeysPanel />}
      {isAdmin && <ScriptCookiesPanel />}
      {isAdmin && <TelegramSessionsPanel />}
    </Stack>
  )
}
