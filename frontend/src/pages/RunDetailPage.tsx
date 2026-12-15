import { useEffect, useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Button, Group, NativeSelect, Stack, Tabs, Text, TextInput, Title } from "@mantine/core"
import { ArrowLeft, Copy, Download, ExternalLink, RotateCw, Square } from "lucide-react"
import { Link, useNavigate, useParams } from "react-router-dom"

import { ApiError, apiFetch, streamRunLogs, type RunLogLine } from "../api/client"
import type { FindingOut, Paginated, PipelineRunOut, RunStageOut, SourceOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { SeverityPill, StatusPill } from "../components/SeverityPill"

function formatDuration(startedAt: string, finishedAt: string | null): string {
  const start = new Date(startedAt).getTime()
  const end = finishedAt ? new Date(finishedAt).getTime() : Date.now()
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return "-"
  const secs = Math.floor((end - start) / 1000)
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  const remSecs = secs % 60
  if (mins < 60) return `${mins}m ${remSecs}s`
  const hrs = Math.floor(mins / 60)
  return `${hrs}h ${mins % 60}m`
}

export function RunDetailPage() {
  const { runId } = useParams<{ runId: string }>()
  const { isAdmin } = useAuth()
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const [activeTab, setActiveTab] = useState<string | null>("stages")
  const [logLines, setLogLines] = useState<RunLogLine[]>([])
  const [logFinished, setLogFinished] = useState(false)
  const [logError, setLogError] = useState<string | null>(null)
  const [logSearch, setLogSearch] = useState("")
  const [logLevel, setLogLevel] = useState("")
  const [rerunning, setRerunning] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  const { data: runRecord, isError: runError, error: runErrorObj } = useQuery({
    queryKey: ["run", runId],
    queryFn: () => apiFetch<PipelineRunOut>(`/runs/${runId}`),
    enabled: Boolean(runId),
    refetchInterval: (query) =>
      query.state.data?.status === "running" || query.state.data?.status === "queued" ? 15_000 : false,
  })

  const { data: sources } = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const sourceRecord = useMemo(
    () => (sources ?? []).find((s) => s.id === runRecord?.source_id) ?? null,
    [sources, runRecord],
  )

  const { data: stages, isLoading, isError: stagesError, error: stagesErrorObj } = useQuery({
    queryKey: ["run-stages", runId],
    queryFn: () => apiFetch<RunStageOut[]>(`/runs/${runId}/stages`),
    enabled: Boolean(runId),
    refetchInterval: (query) =>
      query.state.data?.some((stage) => stage.status === "running") ? 15_000 : false,
  })

  const {
    data: runFindings,
    isLoading: findingsLoading,
    isError: findingsError,
    error: findingsErrorObj,
  } = useQuery({
    queryKey: ["run-findings", runId, runRecord?.status ?? ""],
    queryFn: () => apiFetch<Paginated<FindingOut>>(`/findings?run_id=${runId}&limit=50`),
    enabled: Boolean(runId),
    refetchInterval:
      runRecord?.status === "running" || runRecord?.status === "queued" ? 15_000 : false,
  })

  useEffect(() => {
    if (activeTab !== "logs" || !runId) return
    const controller = new AbortController()
    const sleepAbortable = (ms: number) =>
      new Promise<void>((resolve) => {
        const timer = window.setTimeout(resolve, ms)
        controller.signal.addEventListener(
          "abort",
          () => {
            window.clearTimeout(timer)
            resolve()
          },
          { once: true },
        )
      })

    setLogLines([])
    setLogFinished(false)
    setLogError(null)

    let lastEventId = 0
    const seenControlLines = new Set<string>()
    let pendingBatch: RunLogLine[] = []
    let flushTimer: number | null = null

    const flushBatch = () => {
      if (flushTimer !== null) {
        window.clearTimeout(flushTimer)
        flushTimer = null
      }
      if (controller.signal.aborted || pendingBatch.length === 0) return
      const chunk = pendingBatch
      pendingBatch = []
      setLogLines((prev) => (prev.length === 0 ? chunk : [...prev, ...chunk]))
    }

    void (async () => {
      const cached = queryClient.getQueryData<PipelineRunOut>(["run", runId])
      let sawActive = cached?.status === "running" || cached?.status === "queued"
      let didTerminalSync = false
      let consecutiveErrors = 0

      while (!controller.signal.aborted) {
        let completed = false
        let streamErr: unknown = null
        try {
          completed = await streamRunLogs(
            runId,
            (line) => {
              if (controller.signal.aborted) return
              consecutiveErrors = 0
              setLogError(null)
              if (line.id !== undefined) {
                if (line.id <= lastEventId) return
                lastEventId = line.id
              } else if (seenControlLines.has(line.text)) {
                return
              } else {
                seenControlLines.add(line.text)
              }
              pendingBatch.push(line)
              if (flushTimer === null) {
                flushTimer = window.setTimeout(() => {
                  flushTimer = null
                  flushBatch()
                }, 100)
              }
            },
            controller.signal,
            lastEventId,
          )
        } catch (err) {
          if (controller.signal.aborted) return
          if (err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 429) {
            flushBatch()
            setLogError(err.message)
            return
          }
          streamErr = err
          consecutiveErrors += 1
        }

        flushBatch()
        if (controller.signal.aborted) return

        if (completed) {
          setLogError(null)
          setLogFinished(true)
          void queryClient.invalidateQueries({ queryKey: ["run", runId] })
          void queryClient.invalidateQueries({ queryKey: ["run-stages", runId] })
          return
        }

        let latestStatus: string | undefined
        try {
          const latest = await apiFetch<PipelineRunOut>(`/runs/${runId}`)
          if (controller.signal.aborted) return
          queryClient.setQueryData(["run", runId], latest)
          void queryClient.invalidateQueries({ queryKey: ["run-stages", runId] })
          latestStatus = latest.status
        } catch (statusErr) {
          if (controller.signal.aborted) return
          const nonRetryable = statusErr instanceof ApiError && statusErr.status >= 400 && statusErr.status < 500
          if (!nonRetryable && (sawActive || streamErr !== null) && consecutiveErrors < 5) {
            if (streamErr === null) consecutiveErrors += 1
            await sleepAbortable(1_500)
            continue
          }
          void queryClient.invalidateQueries({ queryKey: ["run", runId] })
          void queryClient.invalidateQueries({ queryKey: ["run-stages", runId] })
          const err = streamErr ?? statusErr
          setLogError(err instanceof Error ? err.message : "Failed to stream logs")
          return
        }

        const stillActive = latestStatus === "running" || latestStatus === "queued"
        if (stillActive) {
          sawActive = true
          if (streamErr !== null && consecutiveErrors >= 5) {
            setLogError(streamErr instanceof Error ? streamErr.message : "Failed to stream logs")
            return
          }
          await sleepAbortable(1_500)
          continue
        }

        if ((sawActive || streamErr !== null) && !didTerminalSync) {
          didTerminalSync = true
          continue
        }

        if (streamErr !== null) {
          setLogError(streamErr instanceof Error ? streamErr.message : "Failed to stream logs")
          return
        }

        setLogFinished(true)
        return
      }
    })()

    return () => {
      if (flushTimer !== null) window.clearTimeout(flushTimer)
      controller.abort()
    }
  }, [activeTab, queryClient, runId])

  const filteredLines = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return logLines
      .filter(({ level, text }) => (!logLevel || level === logLevel) && (!q || text.toLowerCase().includes(q)))
      .map(({ text }) => text)
  }, [logLines, logSearch, logLevel])

  const isActiveRun = runRecord?.status === "running" || runRecord?.status === "queued"

  const handleRerun = async () => {
    if (!runRecord) return
    setRerunning(true)
    setActionError(null)
    try {
      const next = await apiFetch<PipelineRunOut>(`/sources/${runRecord.source_id}/run`, { method: "POST" })
      await queryClient.invalidateQueries({ queryKey: ["runs"] })
      navigate(`/runs/${next.id}`)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to trigger re-run")
    } finally {
      setRerunning(false)
    }
  }

  const handleCancel = async () => {
    if (!runId) return
    setCancelling(true)
    setActionError(null)
    try {
      await apiFetch<PipelineRunOut>(`/runs/${runId}/cancel`, { method: "POST" })
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["run", runId] }),
        queryClient.invalidateQueries({ queryKey: ["run-stages", runId] }),
        queryClient.invalidateQueries({ queryKey: ["runs"] }),
        queryClient.invalidateQueries({ queryKey: ["overview-stats"] }),
      ])
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to cancel run")
    } finally {
      setCancelling(false)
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

      <Group justify="space-between" wrap="wrap" gap="sm">
        <Group gap="sm" align="center">
          <Title order={2} style={{ fontSize: 18 }}>
            Run <span className="dw-mono">{runId?.slice(0, 8)}</span>
          </Title>
          {runRecord && <StatusPill status={runRecord.status} />}
        </Group>

        <Group gap="xs">
          {runRecord && (
            <Button
              component={Link}
              to="/sources"
              size="xs"
              variant="default"
              rightSection={<ExternalLink size={12} />}
            >
              {sourceRecord ? `Source: ${sourceRecord.name}` : "View source"}
            </Button>
          )}
          {runId && (
            <Button
              component={Link}
              to={`/findings?run_id=${runId}`}
              size="xs"
              variant="default"
              rightSection={<ExternalLink size={12} />}
            >
              Findings ({runFindings?.total ?? 0})
            </Button>
          )}
          {isAdmin && isActiveRun && (
            <Button
              size="xs"
              variant="light"
              color="red"
              leftSection={<Square size={12} />}
              loading={cancelling}
              onClick={() => void handleCancel()}
            >
              Cancel run
            </Button>
          )}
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
      </Group>

      {runRecord && (
        <Group
          gap="lg"
          wrap="wrap"
          style={{
            padding: "8px 12px",
            borderRadius: 6,
            border: "1px solid var(--dw-border)",
            background: "var(--dw-surface)",
            fontSize: 12,
          }}
        >
          <Text size="xs">
            <span style={{ color: "var(--dw-text-muted)" }}>Source: </span>
            <Link to="/sources" className="dw-mono" style={{ color: "var(--dw-accent)", textDecoration: "none" }}>
              {sourceRecord?.name ?? runRecord.source_id.slice(0, 8)}
            </Link>
          </Text>
          <Text size="xs">
            <span style={{ color: "var(--dw-text-muted)" }}>Trigger: </span>
            <span className="dw-mono">{runRecord.trigger}</span>
          </Text>
          <Text size="xs">
            <span style={{ color: "var(--dw-text-muted)" }}>Started: </span>
            <span className="dw-mono">{new Date(runRecord.started_at).toLocaleString()}</span>
          </Text>
          <Text size="xs">
            <span style={{ color: "var(--dw-text-muted)" }}>Finished: </span>
            <span className="dw-mono">
              {runRecord.finished_at ? new Date(runRecord.finished_at).toLocaleString() : "In progress"}
            </span>
          </Text>
          <Text size="xs">
            <span style={{ color: "var(--dw-text-muted)" }}>Duration: </span>
            <span className="dw-mono">{formatDuration(runRecord.started_at, runRecord.finished_at)}</span>
          </Text>
        </Group>
      )}

      {runRecord?.error_summary && (
        <Text
          size="xs"
          className="dw-mono"
          style={{
            padding: "8px 12px",
            borderRadius: 6,
            border: "1px solid var(--dw-danger)",
            color: "var(--dw-danger)",
          }}
        >
          {runRecord.error_summary}
        </Text>
      )}

      {runError && <QueryErrorAlert error={runErrorObj} label="Could not load run" />}

      {actionError && (
        <Text size="xs" c="red">
          {actionError}
        </Text>
      )}

      <Tabs value={activeTab} onChange={setActiveTab} color="cyan">
        <Tabs.List>
          <Tabs.Tab value="stages">Stages</Tabs.Tab>
          <Tabs.Tab value="findings">Findings ({runFindings?.total ?? 0})</Tabs.Tab>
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
                    <td className="dw-mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                      {st.log_excerpt ?? ""}
                    </td>
                  </tr>
                ))}
                {!isLoading && !stagesError && (stages ?? []).length === 0 && (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--dw-text-muted)" }}>
                      No stage records found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            {stagesError && <QueryErrorAlert error={stagesErrorObj} label="Could not load run stages" />}
          </section>
        </Tabs.Panel>

        <Tabs.Panel value="findings" pt="sm">
          <section aria-label="Run findings" className="dw-table-wrap">
            <table className="dw-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Domain</th>
                  <th>Username</th>
                  <th>Password</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {(runFindings?.items ?? []).map((f) => (
                  <tr
                    key={f.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => navigate(`/findings?run_id=${runId}&finding=${f.id}`)}
                  >
                    <td>
                      <SeverityPill severity={f.severity} />
                    </td>
                    <td className="dw-mono">{f.domain}</td>
                    <td className="dw-mono">{f.username}</td>
                    <td className="dw-mono">{f.password_masked || "-"}</td>
                    <td>
                      <StatusPill status={f.verification_status} />
                    </td>
                  </tr>
                ))}
                {!findingsLoading && !findingsError && (runFindings?.items ?? []).length === 0 && (
                  <tr>
                    <td colSpan={5} style={{ color: "var(--dw-text-muted)" }}>
                      No new findings recorded in this run.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            {findingsError && <QueryErrorAlert error={findingsErrorObj} label="Could not load run findings" />}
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
                : logFinished || logError
                  ? "No log events available."
                  : "Waiting for log events…"}
          </pre>
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}
