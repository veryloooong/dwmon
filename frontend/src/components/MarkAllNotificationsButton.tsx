import { Button, Stack, Text } from "@mantine/core"
import { useMutation, useQueryClient } from "@tanstack/react-query"

import { apiFetch } from "../api/client"
import { useAuth } from "../auth/AuthContext"

export function MarkAllNotificationsButton({ unreadCount }: { unreadCount: number }) {
  const { user, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const markAll = useMutation({
    mutationFn: async () => {
      while (true) {
        const data = await apiFetch<{ marked: number; has_more: boolean }>("/notifications/read-all", {
          method: "PATCH",
        })
        if (!data?.has_more) return
      }
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["notifications", user?.id] }),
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
