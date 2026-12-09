import { Button, Stack, Text } from "@mantine/core"
import { useMutation, useQueryClient } from "@tanstack/react-query"

import { apiClient } from "../api/client"
import { useAuth } from "../auth/AuthContext"

export function MarkAllNotificationsButton({ unreadCount }: { unreadCount: number }) {
  const { user, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const markAll = useMutation({
    mutationFn: async () => {
      const { response } = await apiClient.PATCH("/api/v1/notifications/read-all")
      if (!response.ok) throw new Error("Could not mark alerts as read")
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["notifications", user?.id] }),
  })

  if (!canTriage) return null

  return (
    <Stack gap={2}>
      <Button
        size="compact-xs"
        variant="light"
        color="cyan"
        disabled={unreadCount === 0}
        loading={markAll.isPending}
        onClick={() => markAll.mutate()}
      >
        Mark all as read
      </Button>
      {markAll.isError && <Text role="alert" size="xs" c="red">Could not mark alerts as read. Try again.</Text>}
    </Stack>
  )
}
