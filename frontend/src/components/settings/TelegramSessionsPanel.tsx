import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Group, Modal, PasswordInput, Stack, Text, TextInput } from "@mantine/core"
import { Plus } from "lucide-react"

import { apiFetch } from "../../api/client"
import type { TelegramLoginStepOut, TelegramSessionOut } from "../../api/types"
import { QueryErrorAlert } from "../QueryErrorAlert"

export function TelegramSessionsPanel() {
  const queryClient = useQueryClient()
  const { data: tgSessions, isLoading, isError, error } = useQuery({
    queryKey: ["telegram-sessions"],
    queryFn: () => apiFetch<TelegramSessionOut[]>("/telegram-sessions"),
  })

  const [modalOpen, setModalOpen] = useState(false)
  const [step, setStep] = useState<"credentials" | "code_required" | "password_required">("credentials")
  const [name, setName] = useState("")
  const [nameLocked, setNameLocked] = useState(false)
  const [phone, setPhone] = useState("")
  const [loginId, setLoginId] = useState<string | null>(null)
  const [code, setCode] = useState("")
  const [password, setPassword] = useState("")
  const [busy, setBusy] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [status, setStatus] = useState<string | null>(null)

  const openModal = (existingName = "") => {
    setStep("credentials")
    setName(existingName)
    setNameLocked(Boolean(existingName))
    setPhone("")
    setLoginId(null)
    setCode("")
    setPassword("")
    setFormError(null)
    setModalOpen(true)
  }

  const closeModal = () => {
    const activeLoginId = loginId
    setModalOpen(false)
    setStep("credentials")
    setName("")
    setNameLocked(false)
    setPhone("")
    setLoginId(null)
    setCode("")
    setPassword("")
    setFormError(null)
    if (activeLoginId) {
      void apiFetch<void>(`/telegram-sessions/login/${encodeURIComponent(activeLoginId)}`, {
        method: "DELETE",
      }).catch(() => undefined)
    }
  }

  const handleStart = async () => {
    const cleanName = name.trim().toLowerCase()
    const cleanPhone = phone.trim()
    if (!cleanName || !cleanPhone) return
    setBusy(true)
    setFormError(null)
    setStatus(null)
    try {
      const res = await apiFetch<TelegramLoginStepOut>("/telegram-sessions/login/start", {
        method: "POST",
        body: JSON.stringify({ name: cleanName, phone: cleanPhone, replace: nameLocked }),
      })
      setName(cleanName)
      setLoginId(res.login_id)
      setStep("code_required")
      setCode("")
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to send Telegram verification code")
    } finally {
      setBusy(false)
    }
  }

  const handleVerify = async () => {
    if (!loginId) return
    const payload = step === "code_required" ? { code: code.trim() } : { password }
    if (step === "code_required" && !payload.code) return
    if (step === "password_required" && !payload.password) return
    setBusy(true)
    setFormError(null)
    try {
      const res = await apiFetch<TelegramLoginStepOut>(
        `/telegram-sessions/login/${encodeURIComponent(loginId)}/verify`,
        {
          method: "POST",
          body: JSON.stringify(payload),
        },
      )
      if (res.status === "password_required") {
        setStep("password_required")
        setPassword("")
        return
      }
      if (res.status === "completed") {
        const savedName = res.session?.name ?? name
        const wasRefresh = nameLocked
        setLoginId(null)
        setModalOpen(false)
        setStep("credentials")
        setName("")
        setNameLocked(false)
        setPhone("")
        setCode("")
        setPassword("")
        await queryClient.invalidateQueries({ queryKey: ["telegram-sessions"] })
        setStatus(
          wasRefresh
            ? `Refreshed Telegram session "${savedName}" — active on next run.`
            : `Added Telegram session "${savedName}" — available to workers immediately.`,
        )
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Telegram verification failed")
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async (sessionName: string) => {
    setStatus(null)
    try {
      await apiFetch<void>(`/telegram-sessions/${encodeURIComponent(sessionName)}`, { method: "DELETE" })
      await queryClient.invalidateQueries({ queryKey: ["telegram-sessions"] })
      setStatus(`Removed Telegram session "${sessionName}".`)
    } catch (err) {
      setStatus(`Remove failed: ${err instanceof Error ? err.message : "Unknown error"}`)
    }
  }

  return (
    <>
      <Box className="dw-table-wrap">
        <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
          <Text size="sm" fw={600}>
            Telegram Sessions ({tgSessions?.length ?? 0})
          </Text>
          <Button size="compact-xs" color="cyan" leftSection={<Plus size={12} />} onClick={() => openModal()}>
            Add session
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
                  <Group gap="xs" wrap="nowrap">
                    <Button
                      size="compact-xs"
                      variant="default"
                      disabled={item.in_use}
                      aria-label={`Update Telegram session ${item.name}`}
                      onClick={() => openModal(item.name)}
                    >
                      Update
                    </Button>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="red"
                      disabled={item.in_use}
                      aria-label={`Remove Telegram session ${item.name}`}
                      onClick={() => void handleDelete(item.name)}
                    >
                      Remove
                    </Button>
                  </Group>
                </td>
              </tr>
            ))}
            {!isLoading && !isError && (tgSessions ?? []).length === 0 && (
              <tr>
                <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                  No Telegram sessions configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {isError && <QueryErrorAlert error={error} label="Could not load Telegram sessions" />}
      </Box>

      <Modal
        opened={modalOpen}
        onClose={closeModal}
        title={nameLocked ? `Refresh Telegram session ${name}` : "Add Telegram session"}
        size="md"
      >
        <Stack gap="md">
          {step === "credentials" && (
            <>
              <TextInput
                label="Session name"
                description="Lowercase slug (e.g. tg-sim2). Workers can auto-pick from all sessions or pin one per source."
                placeholder="tg-sim2"
                className="dw-mono"
                disabled={nameLocked}
                value={name}
                onChange={(e) => setName(e.currentTarget.value)}
              />
              <TextInput
                label="Phone number"
                description="International E.164 format. Uses deployment TG_API_ID / TG_API_HASH; never stored or logged."
                placeholder="+15551234567"
                className="dw-mono"
                value={phone}
                onChange={(e) => setPhone(e.currentTarget.value)}
              />
            </>
          )}
          {step === "code_required" && (
            <>
              <Text size="xs" c="dimmed">
                Enter the verification code sent to Telegram for session <span className="dw-mono">{name}</span>.
              </Text>
              <TextInput
                label="Verification code"
                placeholder="12345"
                className="dw-mono"
                value={code}
                onChange={(e) => setCode(e.currentTarget.value)}
              />
            </>
          )}
          {step === "password_required" && (
            <>
              <Text size="xs" c="dimmed">
                Two-step verification is enabled on this Telegram account. Enter the cloud password for{" "}
                <span className="dw-mono">{name}</span>.
              </Text>
              <PasswordInput
                label="2FA password"
                placeholder="Cloud password"
                value={password}
                onChange={(e) => setPassword(e.currentTarget.value)}
              />
            </>
          )}
          {formError && (
            <Text size="xs" c="red" role="alert">
              {formError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={closeModal}>
              Cancel
            </Button>
            {step === "credentials" ? (
              <Button
                color="cyan"
                loading={busy}
                disabled={!name.trim() || !phone.trim()}
                onClick={() => void handleStart()}
              >
                Send code
              </Button>
            ) : step === "code_required" ? (
              <Button
                color="cyan"
                loading={busy}
                disabled={!code.trim()}
                onClick={() => void handleVerify()}
              >
                Verify code
              </Button>
            ) : (
              <Button
                color="cyan"
                loading={busy}
                disabled={!password}
                onClick={() => void handleVerify()}
              >
                Complete login
              </Button>
            )}
          </Group>
        </Stack>
      </Modal>
    </>
  )
}
