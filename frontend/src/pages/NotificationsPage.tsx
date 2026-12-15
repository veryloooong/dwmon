import { useEffect, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Checkbox, Group, Stack, Text, Title } from "@mantine/core"

import { apiFetch } from "../api/client"
import { unreadNotificationsOptions } from "../api/notifications"
import type { NotificationOut, Paginated } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { MarkAllNotificationsButton } from "../components/MarkAllNotificationsButton"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { StatusPill } from "../components/SeverityPill"

const PAGE_LIMIT = 50

export function NotificationsPage() {
  const { user, canTriage } = useAuth()
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [offset, setOffset] = useState(0)
  const queryClient = useQueryClient()

  const p = new URLSearchParams()
  p.set("limit", String(PAGE_LIMIT))
  p.set("offset", String(offset))
  if (unreadOnly) p.set("unread_only", "true")
  const qs = `?${p.toString()}`

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["notifications", user?.id, unreadOnly, offset],
    queryFn: () => apiFetch<Paginated<NotificationOut>>(`/notifications${qs}`),
  })
  const { data: unreadData } = useQuery(unreadNotificationsOptions(user?.id))

  useEffect(() => {
    if (!data || offset <= 0) return
    if (offset >= data.total) {
      const nextOffset = data.total === 0 ? 0 : Math.floor((data.total - 1) / PAGE_LIMIT) * PAGE_LIMIT
      setOffset(nextOffset)
    }
  }, [data, offset])

  const markRead = async (id: string) => {
    await apiFetch(`/notifications/${id}/read`, { method: "PATCH" })
    await queryClient.invalidateQueries({ queryKey: ["notifications", user?.id] })
  }

  const items = data?.items ?? []

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Notifications
          </Title>
          <Text size="xs" c="dimmed" className="dw-mono">
            {data ? `${data.total.toLocaleString()} total` : ""}
          </Text>
        </Group>
        <Group gap="sm">
          <Checkbox
            label="Unread only"
            size="xs"
            checked={unreadOnly}
            onChange={(e) => {
              setUnreadOnly(e.currentTarget.checked)
              setOffset(0)
            }}
          />
          <MarkAllNotificationsButton unreadCount={unreadData?.total ?? 0} />
        </Group>
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load notifications" />}

      <div className="dw-table-wrap">
        {items.map((n, idx) => (
          <Box
            key={n.id}
            px="sm"
            py={6}
            style={{
              borderBottom: idx < items.length - 1 ? "1px solid var(--dw-border)" : undefined,
              opacity: n.read ? 0.72 : 1,
            }}
          >
            <Group justify="space-between" align="center" wrap="nowrap" gap="sm">
              <Group gap="xs" wrap="nowrap" style={{ minWidth: 0, flex: 1 }}>
                <StatusPill status={n.level} />
                <Text size="xs" fw={600} style={{ whiteSpace: "nowrap", flexShrink: 0 }}>
                  {n.title}
                </Text>
                <Text size="xs" c="dimmed" truncate style={{ minWidth: 0 }}>
                  {n.body}
                </Text>
              </Group>
              <Group gap="xs" wrap="nowrap" style={{ flexShrink: 0 }}>
                <Text size="xs" c="dimmed" className="dw-mono">
                  {n.created_at.slice(0, 19).replace("T", " ")}
                </Text>
                {canTriage && !n.read && (
                  <Button size="compact-xs" variant="light" color="cyan" onClick={() => void markRead(n.id)}>
                    Mark as read
                  </Button>
                )}
              </Group>
            </Group>
          </Box>
        ))}
        {!isLoading && !isError && items.length === 0 && (
          <Box p="md">
            <Text size="xs" c="dimmed">
              No notifications match the current view.
            </Text>
          </Box>
        )}
        {data && (
          <PaginationBar total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
        )}
      </div>
    </Stack>
  )
}
