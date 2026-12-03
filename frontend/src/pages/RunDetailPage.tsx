import { useEffect, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, Stack, Tabs, Text, Title } from "@mantine/core"
import { ArrowLeft } from "lucide-react"
import { Link, useParams } from "react-router-dom"

import { apiFetch, streamRunLogs } from "../api/client"
import type { RunStageOut } from "../api/types"
import { StatusPill } from "../components/SeverityPill"

export function RunDetailPage() {
  const { runId } = useParams<{ runId: string }>()
  const [activeTab, setActiveTab] = useState<string | null>("stages")
  const [logLines, setLogLines] = useState<string[]>([])
  const [logError, setLogError] = useState<string | null>(null)

  const { data: stages, isLoading } = useQuery({
    queryKey: ["run-stages", runId],
    queryFn: () => apiFetch<RunStageOut[]>(`/runs/${runId}/stages`),
    enabled: Boolean(runId),
  })

  useEffect(() => {
    if (activeTab !== "logs" || !runId) return
    const controller = new AbortController()
    setLogLines([])
    setLogError(null)
    void streamRunLogs(
      runId,
      (line) => {
        setLogLines((prev) => [...prev, line])
      },
      controller.signal,
    ).catch((err) => {
      if (!controller.signal.aborted) {
        setLogError(err instanceof Error ? err.message : "Failed to stream logs")
      }
    })
    return () => controller.abort()
  }, [activeTab, runId])

  return (
    <Stack gap="md">
      <Group gap="sm">
        <Link to="/runs" style={{ color: "var(--dw-text-muted)", display: "inline-flex", alignItems: "center", gap: 4, textDecoration: "none", fontSize: 12 }}>
          <ArrowLeft size={14} /> Runs
        </Link>
      </Group>

      <Group justify="space-between">
        <Title order={2} style={{ fontSize: 18 }}>
          Run <span className="dw-mono">{runId?.slice(0, 8)}</span>
        </Title>
      </Group>

      <Tabs value={activeTab} onChange={setActiveTab} color="cyan">
        <Tabs.List>
          <Tabs.Tab value="stages">Stages</Tabs.Tab>
          <Tabs.Tab value="logs">Logs</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="stages" pt="sm">
          <section aria-label="Run stages" className="dw-table-wrap">
            <table className="dw-table">
              <thead>
                <tr>
                  <th>Stage</th>
                  <th>Status</th>
                  <th>Metrics</th>
                  <th>Excerpt</th>
                </tr>
              </thead>
              <tbody>
                {(stages ?? []).map((st) => (
                  <tr key={st.id}>
                    <td className="dw-mono" style={{ fontWeight: 600 }}>
                      {st.stage}
                    </td>
                    <td>
                      <StatusPill status={st.status} />
                    </td>
                    <td className="dw-mono">{JSON.stringify(st.metrics)}</td>
                    <td className="dw-mono">{st.log_excerpt ?? ""}</td>
                  </tr>
                ))}
                {!isLoading && (stages ?? []).length === 0 && (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                      No stage records found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        </Tabs.Panel>

        <Tabs.Panel value="logs" pt="sm">
          {logError && (
            <Text size="xs" c="red" mb="xs">
              {logError}
            </Text>
          )}
          <pre role="log" className="dw-log-box">
            {logLines.length > 0 ? logLines.join("\n") : "Connecting to SSE log stream..."}
          </pre>
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}
