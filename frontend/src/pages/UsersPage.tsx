import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Button,
  Group,
  Modal,
  NativeSelect,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core"
import { Plus } from "lucide-react"

import { apiFetch } from "../api/client"
import { ROLES } from "../api/enums.generated"
import type { Role, UserOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { StatusPill } from "../components/SeverityPill"

const ROLE_LABELS: Record<Role, string> = {
  admin: "Admin",
  analyst: "Analyst",
  read_only: "Read only",
}

export function UsersPage() {
  const { user: currentUser, isAdmin } = useAuth()
  const queryClient = useQueryClient()

  const [createOpen, setCreateOpen] = useState(false)
  const [newUsername, setNewUsername] = useState("")
  const [newPassword, setNewPassword] = useState("")
  const [newRole, setNewRole] = useState<Role>("analyst")

  const [resetTarget, setResetTarget] = useState<UserOut | null>(null)
  const [resetPassword, setResetPassword] = useState("")

  const [saving, setSaving] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const { data: users = [], isLoading, isError, error } = useQuery({
    queryKey: ["users"],
    queryFn: () => apiFetch<UserOut[]>("/users"),
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return (
      <Text size="sm" c="red">
        Admin access required.
      </Text>
    )
  }

  const roleOptions = ROLES.map((r) => ({ value: r, label: ROLE_LABELS[r] ?? r }))
  const nonAdminRoleOptions = ROLES.filter((r) => r !== "admin").map((r) => ({
    value: r,
    label: ROLE_LABELS[r] ?? r,
  }))

  const handleCreate = async () => {
    setSaving(true)
    setErrorMsg(null)
    try {
      await apiFetch<UserOut>("/users", {
        method: "POST",
        body: JSON.stringify({
          username: newUsername.trim(),
          password: newPassword,
          role: newRole,
        }),
      })
      setNewUsername("")
      setNewPassword("")
      setNewRole("analyst")
      setCreateOpen(false)
      await queryClient.invalidateQueries({ queryKey: ["users"] })
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Create failed")
    } finally {
      setSaving(false)
    }
  }

  const updateUser = async (
    id: string,
    body: { role?: Role; active?: boolean; password?: string },
  ): Promise<boolean> => {
    setSaving(true)
    setErrorMsg(null)
    try {
      await apiFetch<UserOut>(`/users/${id}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      })
      await queryClient.invalidateQueries({ queryKey: ["users"] })
      return true
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Update failed")
      return false
    } finally {
      setSaving(false)
    }
  }

  const handleResetPassword = async () => {
    if (!resetTarget || resetPassword.length < 8) return
    const ok = await updateUser(resetTarget.id, { password: resetPassword })
    if (!ok) return
    setResetPassword("")
    setResetTarget(null)
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Users
          </Title>
          <Text size="xs" c="dimmed" className="dw-mono">
            {users.length} account(s)
          </Text>
        </Group>
        <Button
          size="xs"
          color="cyan"
          leftSection={<Plus size={14} />}
          onClick={() => {
            setErrorMsg(null)
            setCreateOpen(true)
          }}
        >
          New user
        </Button>
      </Group>

      {!createOpen && !resetTarget && errorMsg && (
        <Text role="alert" size="xs" c="red">
          {errorMsg}
        </Text>
      )}

      <Text size="xs" c="dimmed">
        Admin accounts, admin promotions, and other-admin password resets are restricted to the host CLI (
        <span className="dw-mono">dwmon create-admin</span> / <span className="dw-mono">dwmon reset-password</span>).
      </Text>

      {isError && <QueryErrorAlert error={error} label="Could not load users" />}

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const isSelf = currentUser?.id === u.id
              const isOtherAdmin = u.role === "admin" && !isSelf
              return (
                <tr key={u.id}>
                  <td className="dw-mono">
                    {u.username}
                    {isSelf ? " (you)" : ""}
                  </td>
                  <td>
                    <NativeSelect
                      aria-label={`Role for ${u.username}`}
                      size="xs"
                      w={130}
                      value={u.role}
                      data={u.role === "admin" ? roleOptions : nonAdminRoleOptions}
                      disabled={isSelf || saving}
                      onChange={(e) => void updateUser(u.id, { role: e.currentTarget.value as Role })}
                    />
                  </td>
                  <td>
                    <StatusPill status={u.active ? "active" : "disabled"} />
                  </td>
                  <td>
                    <Group gap="xs">
                      <Button
                        size="compact-xs"
                        variant="default"
                        disabled={isOtherAdmin || saving}
                        title={isOtherAdmin ? "Reset other admin passwords via host CLI" : undefined}
                        onClick={() => {
                          setErrorMsg(null)
                          setResetPassword("")
                          setResetTarget(u)
                        }}
                      >
                        Reset password
                      </Button>
                      <Button
                        size="compact-xs"
                        variant="light"
                        color={u.active ? "red" : "cyan"}
                        disabled={isSelf || saving}
                        onClick={() => void updateUser(u.id, { active: !u.active })}
                      >
                        {u.active ? "Disable" : "Enable"}
                      </Button>
                    </Group>
                  </td>
                </tr>
              )
            })}
            {!isLoading && !isError && users.length === 0 && (
              <tr>
                <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                  No users found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <Modal
        opened={createOpen}
        onClose={() => {
          setErrorMsg(null)
          setCreateOpen(false)
        }}
        title="New user"
        size="sm"
      >
        <Stack gap="sm">
          <TextInput
            label="Username"
            placeholder="analyst@example.com"
            value={newUsername}
            onChange={(e) => setNewUsername(e.currentTarget.value)}
          />
          <PasswordInput
            label="Password"
            placeholder="At least 8 characters"
            value={newPassword}
            onChange={(e) => setNewPassword(e.currentTarget.value)}
          />
          <NativeSelect
            label="Role"
            value={newRole}
            data={nonAdminRoleOptions}
            onChange={(e) => setNewRole(e.currentTarget.value as Role)}
          />
          {errorMsg && (
            <Text role="alert" size="xs" c="red">
              {errorMsg}
            </Text>
          )}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                setErrorMsg(null)
                setCreateOpen(false)
              }}
            >
              Cancel
            </Button>
            <Button
              color="cyan"
              loading={saving}
              disabled={!newUsername.trim() || newPassword.length < 8}
              onClick={() => void handleCreate()}
            >
              Create user
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={Boolean(resetTarget)}
        onClose={() => {
          setErrorMsg(null)
          setResetTarget(null)
        }}
        title={resetTarget ? `Reset password: ${resetTarget.username}` : "Reset password"}
        size="sm"
      >
        <Stack gap="sm">
          <PasswordInput
            label="New password"
            placeholder="At least 8 characters"
            value={resetPassword}
            onChange={(e) => setResetPassword(e.currentTarget.value)}
          />
          {errorMsg && (
            <Text role="alert" size="xs" c="red">
              {errorMsg}
            </Text>
          )}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                setErrorMsg(null)
                setResetTarget(null)
              }}
            >
              Cancel
            </Button>
            <Button
              color="cyan"
              loading={saving}
              disabled={resetPassword.length < 8}
              onClick={() => void handleResetPassword()}
            >
              Save password
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  )
}
