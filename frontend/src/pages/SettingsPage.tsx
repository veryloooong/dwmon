import { ProviderSettings } from "../components/Assistant"
import { useEffect, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Box,
  Button,
  Checkbox,
  Group,
  Modal,
  NativeSelect,
  PasswordInput,
  Stack,
  Switch,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core"
import { Check, Copy, Plus } from "lucide-react"

import { apiFetch } from "../api/client"
import type {
  ApiKeyCreatedOut,
  ApiKeyOut,
  ScopeSettingsOut,
  ScriptCookieOut,
  TelegramLoginStepOut,
  TelegramSessionOut,
} from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { QueryErrorAlert } from "../components/QueryErrorAlert"

const ALL_KEY_SCOPES = [
  "findings:read", "accounts:read", "findings:reveal", "findings:write", "exports:read", "notifications:write", "admin",
] as const

export function SettingsPage() {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()

  const { data: settings, isError: settingsError, error: settingsErrorObj } = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<ScopeSettingsOut>("/settings"),
  })

  const { data: apiKeys, isLoading: apiKeysLoading, isError: apiKeysError, error: apiKeysErrorObj } = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => apiFetch<ApiKeyOut[]>("/auth/api-keys"),
    enabled: isAdmin,
  })

  const {
    data: scriptCookies,
    isLoading: cookiesLoading,
    isError: cookiesError,
    error: cookiesErrorObj,
  } = useQuery({
    queryKey: ["script-cookies"],
    queryFn: () => apiFetch<ScriptCookieOut[]>("/script-cookies"),
    enabled: isAdmin,
  })

  const {
    data: tgSessions,
    isLoading: tgLoading,
    isError: tgSessionsError,
    error: tgSessionsErrorObj,
  } = useQuery({
    queryKey: ["telegram-sessions"],
    queryFn: () => apiFetch<TelegramSessionOut[]>("/telegram-sessions"),
    enabled: isAdmin,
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

  // API key creation state
  const [keyModalOpen, setKeyModalOpen] = useState(false)
  const [keyName, setKeyName] = useState("")
  const [keyScopes, setKeyScopes] = useState<string[]>(["findings:read"])
  const [createdKey, setCreatedKey] = useState<ApiKeyCreatedOut | null>(null)
  const [keyCopied, setKeyCopied] = useState(false)
  const [keySaving, setKeySaving] = useState(false)
  const [deletingKeyId, setDeletingKeyId] = useState<string | null>(null)
  const [keyError, setKeyError] = useState<string | null>(null)
  const [keyStatus, setKeyStatus] = useState<string | null>(null)

  // Scripted collector cookie state
  const [cookieModalOpen, setCookieModalOpen] = useState(false)
  const [cookieHost, setCookieHost] = useState("")
  const [cookieHostLocked, setCookieHostLocked] = useState(false)
  const [cookieValue, setCookieValue] = useState("")
  const [cookieSaving, setCookieSaving] = useState(false)
  const [cookieError, setCookieError] = useState<string | null>(null)
  const [cookieStatus, setCookieStatus] = useState<string | null>(null)

  // Telegram interactive session login state
  const [tgModalOpen, setTgModalOpen] = useState(false)
  const [tgStep, setTgStep] = useState<"credentials" | "code_required" | "password_required">("credentials")
  const [tgName, setTgName] = useState("")
  const [tgPhone, setTgPhone] = useState("")
  const [tgLoginId, setTgLoginId] = useState<string | null>(null)
  const [tgCode, setTgCode] = useState("")
  const [tgPassword, setTgPassword] = useState("")
  const [tgBusy, setTgBusy] = useState(false)
  const [tgError, setTgError] = useState<string | null>(null)
  const [tgStatus, setTgStatus] = useState<string | null>(null)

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
    const exclusionPatterns = exclusionsText === settings?.exclusion_patterns.join("\n")
      ? undefined
      : exclusionsText.split("\n").map((s) => s.trim()).filter(Boolean)
    setSaving(true)
    setStatusMsg(null)
    try {
      await apiFetch<ScopeSettingsOut>("/settings", {
        method: "PATCH",
        body: JSON.stringify({
          company_domains: domainsText.split("\n").map((s) => s.trim()).filter(Boolean),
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

  const toggleScope = (scope: string, checked: boolean) => {
    setKeyScopes((prev) => (checked ? Array.from(new Set([...prev, scope])) : prev.filter((s) => s !== scope)))
  }

  const handleCreateKey = async () => {
    if (!keyName.trim() || keyScopes.length === 0) return
    setKeySaving(true)
    setKeyError(null)
    setKeyStatus(null)
    try {
      const created = await apiFetch<ApiKeyCreatedOut>("/auth/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: keyName.trim(), scopes: keyScopes }),
      })
      setCreatedKey(created)
      await queryClient.invalidateQueries({ queryKey: ["api-keys"] })
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to create API key")
    } finally {
      setKeySaving(false)
    }
  }

  const handleDeleteKey = async (key: ApiKeyOut) => {
    setDeletingKeyId(key.id)
    setKeyStatus(null)
    try {
      await apiFetch<void>(`/auth/api-keys/${encodeURIComponent(key.id)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["api-keys"] })
      await queryClient.invalidateQueries({ queryKey: ["audit"] })
      setKeyStatus(`Deleted API key "${key.name}".`)
    } catch (err) {
      setKeyStatus(`Delete failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    } finally {
      setDeletingKeyId(null)
    }
  }

  const closeKeyModal = () => {
    setKeyModalOpen(false)
    setCreatedKey(null)
    setKeyName("")
    setKeyScopes(["findings:read"])
    setKeyCopied(false)
    setKeyError(null)
  }

  const openCookieModal = (host = "") => {
    setCookieHost(host)
    setCookieHostLocked(Boolean(host))
    setCookieValue("")
    setCookieError(null)
    setCookieModalOpen(true)
  }

  const closeCookieModal = () => {
    setCookieModalOpen(false)
    setCookieHost("")
    setCookieHostLocked(false)
    setCookieValue("")
    setCookieError(null)
  }

  const handleSaveCookie = async () => {
    const cleanHost = cookieHost.trim().toLowerCase()
    if (!cleanHost || !cookieValue.trim()) return
    setCookieSaving(true)
    setCookieError(null)
    setCookieStatus(null)
    try {
      await apiFetch<ScriptCookieOut>(`/script-cookies/${encodeURIComponent(cleanHost)}`, {
        method: "PUT",
        body: JSON.stringify({ cookie: cookieValue }),
      })
      await queryClient.invalidateQueries({ queryKey: ["script-cookies"] })
      setCookieStatus(`Saved session cookie for ${cleanHost} — active on next run.`)
      closeCookieModal()
    } catch (err) {
      setCookieError(err instanceof Error ? err.message : "Failed to save cookie")
    } finally {
      setCookieSaving(false)
    }
  }

  const handleDeleteCookie = async (host: string) => {
    setCookieStatus(null)
    try {
      await apiFetch<void>(`/script-cookies/${encodeURIComponent(host)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["script-cookies"] })
      setCookieStatus(`Removed session cookie for ${host}.`)
    } catch (err) {
      setCookieStatus(`Remove failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    }
  }

  const openTgModal = () => {
    setTgStep("credentials")
    setTgName("")
    setTgPhone("")
    setTgLoginId(null)
    setTgCode("")
    setTgPassword("")
    setTgError(null)
    setTgModalOpen(true)
  }

  const closeTgModal = () => {
    const activeLoginId = tgLoginId
    setTgModalOpen(false)
    setTgStep("credentials")
    setTgName("")
    setTgPhone("")
    setTgLoginId(null)
    setTgCode("")
    setTgPassword("")
    setTgError(null)
    if (activeLoginId) {
      void apiFetch<void>(`/telegram-sessions/login/${encodeURIComponent(activeLoginId)}`, {
        method: "DELETE",
      }).catch(() => undefined)
    }
  }

  const handleTgStart = async () => {
    const cleanName = tgName.trim().toLowerCase()
    const cleanPhone = tgPhone.trim()
    if (!cleanName || !cleanPhone) return
    setTgBusy(true)
    setTgError(null)
    setTgStatus(null)
    try {
      const res = await apiFetch<TelegramLoginStepOut>("/telegram-sessions/login/start", {
        method: "POST",
        body: JSON.stringify({ name: cleanName, phone: cleanPhone }),
      })
      setTgName(cleanName)
      setTgLoginId(res.login_id)
      setTgStep("code_required")
      setTgCode("")
    } catch (err) {
      setTgError(err instanceof Error ? err.message : "Failed to send Telegram verification code")
    } finally {
      setTgBusy(false)
    }
  }

  const handleTgVerify = async () => {
    if (!tgLoginId) return
    const payload = tgStep === "code_required" ? { code: tgCode.trim() } : { password: tgPassword }
    if (tgStep === "code_required" && !payload.code) return
    if (tgStep === "password_required" && !payload.password) return
    setTgBusy(true)
    setTgError(null)
    try {
      const res = await apiFetch<TelegramLoginStepOut>(
        `/telegram-sessions/login/${encodeURIComponent(tgLoginId)}/verify`,
        {
          method: "POST",
          body: JSON.stringify(payload),
        },
      )
      if (res.status === "password_required") {
        setTgStep("password_required")
        setTgPassword("")
        return
      }
      if (res.status === "completed") {
        const savedName = res.session?.name ?? tgName
        setTgLoginId(null)
        setTgModalOpen(false)
        setTgStep("credentials")
        setTgName("")
        setTgPhone("")
        setTgCode("")
        setTgPassword("")
        await queryClient.invalidateQueries({ queryKey: ["telegram-sessions"] })
        setTgStatus(`Added Telegram session "${savedName}" — available to workers immediately.`)
      }
    } catch (err) {
      setTgError(err instanceof Error ? err.message : "Telegram verification failed")
    } finally {
      setTgBusy(false)
    }
  }

  const handleDeleteTgSession = async (name: string) => {
    setTgStatus(null)
    try {
      await apiFetch<void>(`/telegram-sessions/${encodeURIComponent(name)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["telegram-sessions"] })
      setTgStatus(`Removed Telegram session "${name}".`)
    } catch (err) {
      setTgStatus(`Remove failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    }
  }

  const handleCopyKey = async () => {
    if (!createdKey) return
    try {
      await navigator.clipboard.writeText(createdKey.api_key)
      setKeyCopied(true)
    } catch {
      // ignore clipboard errors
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
      {isAdmin && (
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
                setKeyName("")
                setKeyScopes(["findings:read"])
                setKeyCopied(false)
                setKeyError(null)
                setKeyModalOpen(true)
              }}
            >
              New API key
            </Button>
          </Group>
          {keyStatus && (
            <Text role="status" size="xs" c="cyan" className="dw-mono" px="sm" py="xs">
              {keyStatus}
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
                      loading={deletingKeyId === k.id}
                      disabled={deletingKeyId !== null}
                      aria-label={`Delete API key ${k.name}`}
                      onClick={() => void handleDeleteKey(k)}
                    >
                      Delete
                    </Button>
                  </td>
                </tr>
              ))}
              {!apiKeysLoading && !apiKeysError && (apiKeys ?? []).length === 0 && (
                <tr>
                  <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                    No API keys issued.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {apiKeysError && <QueryErrorAlert error={apiKeysErrorObj} label="Could not load API keys" />}
        </Box>
      )}

      {isAdmin && (
        <Box className="dw-table-wrap">
          <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
            <Text size="sm" fw={600}>
              Scripted Collector Cookies ({scriptCookies?.length ?? 0})
            </Text>
            <Button
              size="compact-xs"
              color="cyan"
              leftSection={<Plus size={12} />}
              onClick={() => openCookieModal()}
            >
              Add cookie
            </Button>
          </Group>
          {cookieStatus && (
            <Text role="status" size="xs" c="cyan" className="dw-mono" px="sm" py="xs">
              {cookieStatus}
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
                      <Button
                        size="compact-xs"
                        variant="default"
                        onClick={() => openCookieModal(item.host)}
                      >
                        Update
                      </Button>
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        color="red"
                        onClick={() => void handleDeleteCookie(item.host)}
                      >
                        Remove
                      </Button>
                    </Group>
                  </td>
                </tr>
              ))}
              {!cookiesLoading && !cookiesError && (scriptCookies ?? []).length === 0 && (
                <tr>
                  <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                    No scripted collector cookies configured.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {cookiesError && <QueryErrorAlert error={cookiesErrorObj} label="Could not load script cookies" />}
        </Box>
      )}

      {isAdmin && (
        <Box className="dw-table-wrap">
          <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
            <Text size="sm" fw={600}>
              Telegram Sessions ({tgSessions?.length ?? 0})
            </Text>
            <Button
              size="compact-xs"
              color="cyan"
              leftSection={<Plus size={12} />}
              onClick={openTgModal}
            >
              Add session
            </Button>
          </Group>
          {tgStatus && (
            <Text role="status" size="xs" c="cyan" className="dw-mono" px="sm" py="xs">
              {tgStatus}
            </Text>
          )}
          <table className="dw-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>Status</th>
                <th>Updated</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {(tgSessions ?? []).map((item) => (
                <tr key={item.name}>
                  <td className="dw-mono">
                    {item.name}
                    {item.is_default ? " (default)" : ""}
                  </td>
                  <td className="dw-mono">{item.in_use ? "In use" : "Idle"}</td>
                  <td className="dw-mono">
                    {item.updated_at ? item.updated_at.slice(0, 19).replace("T", " ") : "—"}
                  </td>
                  <td>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="red"
                      disabled={item.in_use}
                      aria-label={`Remove Telegram session ${item.name}`}
                      onClick={() => void handleDeleteTgSession(item.name)}
                    >
                      Remove
                    </Button>
                  </td>
                </tr>
              ))}
              {!tgLoading && !tgSessionsError && (tgSessions ?? []).length === 0 && (
                <tr>
                  <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                    No Telegram sessions configured.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {tgSessionsError && (
            <QueryErrorAlert error={tgSessionsErrorObj} label="Could not load Telegram sessions" />
          )}
        </Box>
      )}

      <Modal
        opened={tgModalOpen}
        onClose={closeTgModal}
        title="Add Telegram session"
        size="md"
      >
        <Stack gap="md">
          {tgStep === "credentials" && (
            <>
              <TextInput
                label="Session name"
                description="Lowercase slug (e.g. tg-sim2). Workers can auto-pick from all sessions or pin one per source."
                placeholder="tg-sim2"
                className="dw-mono"
                value={tgName}
                onChange={(e) => setTgName(e.currentTarget.value)}
              />
              <TextInput
                label="Phone number"
                description="International E.164 format. Uses deployment TG_API_ID / TG_API_HASH; never stored or logged."
                placeholder="+15551234567"
                className="dw-mono"
                value={tgPhone}
                onChange={(e) => setTgPhone(e.currentTarget.value)}
              />
            </>
          )}
          {tgStep === "code_required" && (
            <>
              <Text size="xs" c="dimmed">
                Enter the verification code sent to Telegram for session <span className="dw-mono">{tgName}</span>.
              </Text>
              <TextInput
                label="Verification code"
                placeholder="12345"
                className="dw-mono"
                value={tgCode}
                onChange={(e) => setTgCode(e.currentTarget.value)}
              />
            </>
          )}
          {tgStep === "password_required" && (
            <>
              <Text size="xs" c="dimmed">
                Two-step verification is enabled on this Telegram account. Enter the cloud password for{" "}
                <span className="dw-mono">{tgName}</span>.
              </Text>
              <PasswordInput
                label="2FA password"
                placeholder="Cloud password"
                value={tgPassword}
                onChange={(e) => setTgPassword(e.currentTarget.value)}
              />
            </>
          )}
          {tgError && (
            <Text size="xs" c="red" role="alert">
              {tgError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={closeTgModal}>
              Cancel
            </Button>
            {tgStep === "credentials" ? (
              <Button
                color="cyan"
                loading={tgBusy}
                disabled={!tgName.trim() || !tgPhone.trim()}
                onClick={() => void handleTgStart()}
              >
                Send code
              </Button>
            ) : tgStep === "code_required" ? (
              <Button
                color="cyan"
                loading={tgBusy}
                disabled={!tgCode.trim()}
                onClick={() => void handleTgVerify()}
              >
                Verify code
              </Button>
            ) : (
              <Button
                color="cyan"
                loading={tgBusy}
                disabled={!tgPassword}
                onClick={() => void handleTgVerify()}
              >
                Complete login
              </Button>
            )}
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={cookieModalOpen}
        onClose={closeCookieModal}
        title={cookieHostLocked ? `Update cookie for ${cookieHost}` : "Add scripted collector cookie"}
        size="md"
      >
        <Stack gap="md">
          <TextInput
            label="Host"
            placeholder="secretline.top"
            className="dw-mono"
            disabled={cookieHostLocked}
            value={cookieHost}
            onChange={(e) => setCookieHost(e.currentTarget.value)}
          />
          <PasswordInput
            label="Cookie header value"
            description="Paste the Cookie header from browser DevTools. Stored write-only and never displayed again."
            placeholder="sid=...; cf_clearance=..."
            value={cookieValue}
            onChange={(e) => setCookieValue(e.currentTarget.value)}
          />
          {cookieError && (
            <Text size="xs" c="red">
              {cookieError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={closeCookieModal}>
              Cancel
            </Button>
            <Button
              color="cyan"
              loading={cookieSaving}
              disabled={!cookieHost.trim() || !cookieValue.trim()}
              onClick={() => void handleSaveCookie()}
            >
              Save cookie
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal opened={keyModalOpen} onClose={closeKeyModal} title="New API key" size="md">
        {!createdKey ? (
          <Stack gap="md">
            <TextInput
              label="Name"
              placeholder="e.g. SIEM exporter"
              value={keyName}
              onChange={(e) => setKeyName(e.currentTarget.value)}
            />
            <Stack gap="xs">
              <Text size="xs" fw={600}>
                Scopes
              </Text>
              {ALL_KEY_SCOPES.map((sc) => (
                <Checkbox
                  key={sc}
                  label={sc}
                  checked={keyScopes.includes(sc)}
                  onChange={(e) => toggleScope(sc, e.currentTarget.checked)}
                />
              ))}
            </Stack>
            {keyError && (
              <Text size="xs" c="red" role="alert">
                {keyError}
              </Text>
            )}
            <Group justify="flex-end">
              <Button variant="default" onClick={closeKeyModal}>
                Cancel
              </Button>
              <Button
                color="cyan"
                loading={keySaving}
                disabled={!keyName.trim() || keyScopes.length === 0}
                onClick={() => void handleCreateKey()}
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
                  leftSection={keyCopied ? <Check size={12} /> : <Copy size={12} />}
                  onClick={() => void handleCopyKey()}
                >
                  Copy key
                </Button>
              </Group>
            </Box>
            <Group justify="flex-end">
              <Button color="cyan" onClick={closeKeyModal}>
                Done
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}
