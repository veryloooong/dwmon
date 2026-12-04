import { useEffect, useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Button, Group, NativeSelect, Stack, Tabs, Text, TextInput, Title } from "@mantine/core"
import { ArrowLeft, Copy, Download, RotateCw } from "lucide-react"
import { Link, useNavigate, useParams } from "react-router-dom"

import { apiFetch, streamRunLogs } from "../api/client"
import type { Paginated, PipelineRunOut, RunStageOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { StatusPill } from "../components/SeverityPill"

export function RunDetailPage() {
  const { runId } = useParams<{ runId: string }>()
  const { isAdmin } = useAuth()
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const [activeTab, setActiveTab] = useState<string | null>("stages")
  const [logLines, setLogLines] = useState<string[]>([])
  const [logError, setLogError] = useState<string | null>(null)
  const [logSearch, setLogSearch] = useState("")
  const [logLevel, setLogLevel] = useState("")
  const [rerunning, setRerunning] = useState(false)

  const { data: runsData } = useQuery({
    queryKey: ["runs", "lookup"],
    queryFn: () => apiFetch<Paginated<PipelineRunOut>>("/runs?limit=100"),
    enabled: Boolean(runId),
  })

  const runRecord = useMemo(
    () => (runsData?.items ?? []).find((r) => r.id === runId) ?? null,
    [runsData, runId],
  )

  const { data: stages, isLoading } = useQuery({
    queryKey: ["run-stages", runId],
    queryFn: () => apiFetch<RunStageOut[]>(`/runs/${runId}/stages`),
    enabled: Boolean(runId),
    refetchInterval: (query) => query.state.data?.some((stage) => stage.status === "running") ? 15_000 : false,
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

  const filteredLines = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return logLines.filter((line) => {
      if (logLevel && !line.toUpperCase().includes(logLevel)) return false
      if (q && !line.toLowerCase().includes(q)) return false
      return true
    })
  }, [logLines, logSearch, logLevel])

  const handleRerun = async () => {
    if (!runRecord) return
    setRerunning(true)
    try {
      const next = await apiFetch<PipelineRunOut>(`/sources/${runRecord.source_id}/run`, { method: "POST" })
      await queryClient.invalidateQueries({ queryKey: ["runs"] })
      navigate(`/runs/${next.id}`)
    } finally {
      setRerunning(false)
    }
  }

  const handleCopyLogs = async () => {
    try {
      await navigator.clipboard.writeText(filteredLines.join("\n"))
    } catch {
      // ignore clipboard errors
    }
  }

  const handleDownloadLogs = () => {
    const blob = new Blob([filteredLines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" })
    const url = URL.createObjectURL(blob)
    const a = document.createElement("a")
    a.href = url
    a.download = `run-${runId ?? "logs"}.txt`
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 5000)
  }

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
        {isAdmin && (
          <Button
            size="xs"
            variant="light"
            color="cyan"
            leftSection={<RotateCw size={13} />}
            loading={rerunning}
            disabled={!runRecord}
            onClick={() => void handleRerun()}
          >
            Re-run
          </Button>
        )}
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
          <Group gap="xs" mb="xs" align="flex-end" justify="space-between" wrap="wrap">
            <Group gap="xs" align="flex-end">
              <TextInput
                type="search"
                role="searchbox"
                aria-label="Search logs"
                placeholder="Search logs..."
                size="xs"
                w={220}
                value={logSearch}
                onChange={(e) => setLogSearch(e.currentTarget.value)}
              />
              <NativeSelect
                label="Log level"
                size="xs"
                w={130}
                value={logLevel}
                data={[
                  { value: "", label: "All levels" },
                  { value: "INFO", label: "Info" },
                  { value: "WARN", label: "Warning" },
                  { value: "ERROR", label: "Error" },
                ]}
                onChange={(e) => setLogLevel(e.currentTarget.value)}
              />
            </Group>
            <Group gap="xs">
              <Button
                size="compact-xs"
                variant="default"
                leftSection={<Copy size={12} />}
                disabled={filteredLines.length === 0}
                onClick={() => void handleCopyLogs()}
              >
                Copy logs
              </Button>
              <Button
                size="compact-xs"
                variant="default"
                leftSection={<Download size={12} />}
                disabled={filteredLines.length === 0}
                onClick={handleDownloadLogs}
              >
                Download logs
              </Button>
            </Group>
          </Group>
          {logError && (
            <Text size="xs" c="red" mb="xs">
              {logError}
            </Text>
          )}
          <pre role="log" className="dw-log-box">
            {filteredLines.length > 0
              ? filteredLines.join("\n")
              : logLines.length > 0
                ? "No log lines match the filter."
                : "Connecting to SSE log stream..."}
          </pre>
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}
