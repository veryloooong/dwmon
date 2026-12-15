import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, NativeSelect, Stack, Text, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { Paginated, PipelineRunOut, SourceOut } from "../api/types"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { StatusPill } from "../components/SeverityPill"

const PAGE_LIMIT = 50

export function RunsPage() {
  const [sourceId, setSourceId] = useState("")
  const [offset, setOffset] = useState(0)

  const p = new URLSearchParams()
  p.set("limit", String(PAGE_LIMIT))
  p.set("offset", String(offset))
  if (sourceId) p.set("source_id", sourceId)
  const qs = `?${p.toString()}`

  const { data: runsData, isLoading, isError, error } = useQuery({
    queryKey: ["runs", qs],
    queryFn: () => apiFetch<Paginated<PipelineRunOut>>(`/runs${qs}`),
    refetchInterval: 15_000,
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

  const sourceFilterOptions = useMemo(
    () => [
      { value: "", label: "All sources" },
      ...(sources ?? []).map((s) => ({ value: s.id, label: s.name })),
    ],
    [sources],
  )

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Runs
          </Title>
          <Text size="xs" c="dimmed" className="dw-mono">
            {runsData ? `${runsData.total} runs` : ""}
          </Text>
        </Group>
        <NativeSelect
          label="Source"
          size="xs"
          w={220}
          value={sourceId}
          data={sourceFilterOptions}
          onChange={(e) => {
            setSourceId(e.currentTarget.value)
            setOffset(0)
          }}
        />
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load runs" />}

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
            {!isLoading && !isError && (runsData?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={7} style={{ color: "var(--dw-text-muted)" }}>
                  No pipeline runs recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {runsData && (
          <PaginationBar
            total={runsData.total}
            limit={runsData.limit}
            offset={runsData.offset}
            onChange={setOffset}
          />
        )}
      </div>
    </Stack>
  )
}
