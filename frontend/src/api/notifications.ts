import { queryOptions } from "@tanstack/react-query"

import { apiFetch } from "./client"
import type { NotificationOut, Paginated } from "./types"

export function unreadNotificationsOptions(userId: string | undefined) {
  return queryOptions({
    queryKey: ["notifications", userId, "unread-popover"],
    queryFn: () => apiFetch<Paginated<NotificationOut>>("/notifications?unread_only=true&limit=20"),
    enabled: Boolean(userId),
  })
}
