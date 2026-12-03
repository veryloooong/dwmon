import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Button, Checkbox, Group, Stack, Text, Title } from "@mantine/core"

import { apiFetch } from "../api/client"
import type { NotificationOut, Paginated } from "../api/types"
import { StatusPill } from "../components/SeverityPill"

export function NotificationsPage() {
  const [unreadOnly, setUnreadOnly] = useState(false)
  const queryClient = useQueryClient()

  const qs = unreadOnly ? "?unread_only=true&limit=50" : "?limit=50"
  const { data, isLoading } = useQuery({
    queryKey: ["notifications", unreadOnly],
    queryFn: () => apiFetch<Paginated<NotificationOut>>(`/notifications${qs}`),
  })

  const markRead = async (id: string) => {
    await apiFetch(`/notifications/${id}/read`, { method: "PATCH" })
    await queryClient.invalidateQueries({ queryKey: ["notifications"] })
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Title order={2} style={{ fontSize: 18 }}>
          Notifications
        </Title>
        <Checkbox
          label="Unread only"
          checked={unreadOnly}
          onChange={(e) => setUnreadOnly(e.currentTarget.checked)}
        />
      </Group>

      <Stack gap="xs">
        {(data?.items ?? []).map((n) => (
          <Box key={n.id} className="dw-panel" p="sm">
            <Group justify="space-between" align="flex-start" wrap="nowrap">
              <Stack gap={4}>
                <Group gap="xs">
                  <StatusPill status={n.level} />
                  <Text size="sm" fw={600}>
                    {n.title}
                  </Text>
                </Group>
                <Text size="xs" c="dimmed">
                  {n.body}
                </Text>
                <Text size="xs" c="dimmed" className="dw-mono">
                  {n.created_at.slice(0, 19).replace("T", " ")}
                </Text>
              </Stack>
              {!n.read && (
                <Button size="xs" variant="light" color="cyan" onClick={() => void markRead(n.id)}>
                  Mark as read
                </Button>
              )}
            </Group>
          </Box>
        ))}
        {!isLoading && (data?.items ?? []).length === 0 && (
          <Box className="dw-panel" p="md">
            <Text size="xs" c="dimmed">
              No notifications match the current view.
            </Text>
          </Box>
        )}
      </Stack>
    </Stack>
  )
}
