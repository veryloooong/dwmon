import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, Stack, Text, Title } from "@mantine/core"

import { apiFetch } from "../api/client"
import type { AuditEventOut, Paginated } from "../api/types"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"

const PAGE_LIMIT = 100

export function AuditLogPage() {
  const [offset, setOffset] = useState(0)
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["audit", offset],
    queryFn: () => apiFetch<Paginated<AuditEventOut>>(`/audit?limit=${PAGE_LIMIT}&offset=${offset}`),
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Title order={2} style={{ fontSize: 18 }}>
          Audit log
        </Title>
        <Text size="xs" c="dimmed" className="dw-mono">
          Immutable security & admin events
        </Text>
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load audit log" />}

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>Diff</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items ?? []).map((ev) => (
              <tr key={ev.id}>
                <td className="dw-mono">{ev.created_at.slice(0, 19).replace("T", " ")}</td>
                <td className="dw-mono">{ev.actor}</td>
                <td className="dw-mono" style={{ color: "var(--dw-accent)" }}>
                  {ev.action}
                </td>
                <td className="dw-mono">{ev.target_type}</td>
                <td className="dw-mono">{JSON.stringify(ev.diff)}</td>
              </tr>
            ))}
            {!isLoading && !isError && (data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={5} style={{ color: "var(--dw-text-muted)" }}>
                  No audit events recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {data && (
          <PaginationBar total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
        )}
      </div>
    </Stack>
  )
}
