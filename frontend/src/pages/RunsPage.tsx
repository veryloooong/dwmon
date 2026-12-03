import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, Stack, Text, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { Paginated, PipelineRunOut, SourceOut } from "../api/types"
import { StatusPill } from "../components/SeverityPill"

export function RunsPage() {
  const { data: runsData, isLoading } = useQuery({
    queryKey: ["runs"],
    queryFn: () => apiFetch<Paginated<PipelineRunOut>>("/runs?limit=50"),
  })

  const { data: sources } = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const sourceMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const s of sources ?? []) m.set(s.id, s.name)
    return m
  }, [sources])

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Title order={2} style={{ fontSize: 18 }}>
          Runs
        </Title>
        <Text size="xs" c="dimmed" className="dw-mono">
          {runsData ? `${runsData.total} runs` : ""}
        </Text>
      </Group>

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>Trigger</th>
              <th>Status</th>
              <th>Fetched</th>
              <th>New Rows</th>
              <th>Started</th>
              <th>Error</th>
            </tr>
          </thead>
          <tbody>
            {(runsData?.items ?? []).map((r) => (
              <tr key={r.id}>
                <td>
                  <Link
                    to={`/runs/${r.id}`}
                    style={{ color: "var(--dw-accent)", textDecoration: "none", fontWeight: 500 }}
                  >
                    {sourceMap.get(r.source_id) ?? r.source_id.slice(0, 8)}
                  </Link>
                </td>
                <td className="dw-mono">{r.trigger}</td>
                <td>
                  <StatusPill status={r.status} />
                </td>
                <td className="dw-mono">{String(r.metrics?.fetched ?? 0)}</td>
                <td className="dw-mono">{String(r.metrics?.new_rows ?? 0)}</td>
                <td className="dw-mono">{r.started_at.slice(0, 19).replace("T", " ")}</td>
                <td style={{ color: "var(--dw-danger)" }}>{r.error_summary ?? ""}</td>
              </tr>
            ))}
            {!isLoading && (runsData?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={7} style={{ color: "var(--dw-text-muted)" }}>
                  No pipeline runs recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </Stack>
  )
}
