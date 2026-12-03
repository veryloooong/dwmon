import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { BarChart } from "@mantine/charts"
import { Box, Grid, Group, Stack, Text, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { FindingOut, NotificationOut, Paginated, PipelineRunOut, SourceOut } from "../api/types"
import { StatusPill } from "../components/SeverityPill"

export function OverviewPage() {
  const { data: findingsData } = useQuery({
    queryKey: ["overview", "findings"],
    queryFn: () => apiFetch<Paginated<FindingOut>>("/findings?limit=200"),
  })

  const { data: sourcesData } = useQuery({
    queryKey: ["overview", "sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const { data: runsData } = useQuery({
    queryKey: ["overview", "runs"],
    queryFn: () => apiFetch<Paginated<PipelineRunOut>>("/runs?limit=10"),
  })

  const { data: unreadData } = useQuery({
    queryKey: ["overview", "unread"],
    queryFn: () => apiFetch<Paginated<NotificationOut>>("/notifications?unread_only=true&limit=10"),
  })

  const totalFindings = findingsData?.total ?? 0
  const unverifiedP1 = useMemo(
    () =>
      (findingsData?.items ?? []).filter(
        (f) => f.verification_status === "unverified" && f.severity.startsWith("p1"),
      ).length,
    [findingsData],
  )
  const enabledSources = useMemo(
    () => (sourcesData ?? []).filter((s) => s.enabled).length,
    [sourcesData],
  )
  const failingRuns = useMemo(
    () => (runsData?.items ?? []).filter((r) => r.status === "failed").length,
    [runsData],
  )
  const unreadAlerts = unreadData?.total ?? 0

  const sourceMap = useMemo(() => {
    const map = new Map<string, string>()
    for (const s of sourcesData ?? []) map.set(s.id, s.name)
    return map
  }, [sourcesData])

  const chartData = useMemo(() => {
    const counts = new Map<string, { source: string; leaked: number; partial: number; other: number }>()
    for (const f of findingsData?.items ?? []) {
      const key = f.source_label || "Unknown"
      const cur = counts.get(key) ?? { source: key, leaked: 0, partial: 0, other: 0 }
      if (f.password_status === "leaked") cur.leaked += 1
      else if (f.password_status === "partial") cur.partial += 1
      else cur.other += 1
      counts.set(key, cur)
    }
    return Array.from(counts.values()).sort((a, b) => b.leaked + b.partial + b.other - (a.leaked + a.partial + a.other)).slice(0, 8)
  }, [findingsData])

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <Title order={2} style={{ fontSize: 18 }}>
          Overview
        </Title>
        <Text size="xs" c="dimmed" className="dw-mono">
          Passive collection telemetry · Redacted by default
        </Text>
      </Group>

      <section aria-label="Findings summary">
        <Grid gutter="sm">
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Total Findings
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4}>
                {totalFindings.toLocaleString()}
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Unverified P1 Candidates
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4} style={{ color: "var(--dw-sev-p1-candidate)" }}>
                {unverifiedP1}
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Active / Failing Sources
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4}>
                {enabledSources} / <span style={{ color: failingRuns > 0 ? "var(--dw-danger)" : "inherit" }}>{failingRuns}</span>
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Unread Alerts
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4} style={{ color: "var(--dw-accent)" }}>
                {unreadAlerts}
              </Text>
            </Box>
          </Grid.Col>
        </Grid>
      </section>

      <Box className="dw-panel" p="md">
        <Text size="sm" fw={600} mb="sm">
          Findings by Source
        </Text>
        {chartData.length > 0 ? (
          <BarChart
            h={220}
            data={chartData}
            dataKey="source"
            type="stacked"
            series={[
              { name: "leaked", label: "Leaked", color: "cyan.6" },
              { name: "partial", label: "Partial", color: "yellow.6" },
              { name: "other", label: "No Password / Other", color: "gray.6" },
            ]}
          />
        ) : (
          <Text size="xs" c="dimmed">
            No findings sampled yet.
          </Text>
        )}
      </Box>

      <Box className="dw-table-wrap">
        <Group px="sm" py="xs" justify="space-between" style={{ borderBottom: "1px solid var(--dw-border)" }}>
          <Text size="sm" fw={600}>
            Recent Runs
          </Text>
          <Link to="/runs" style={{ fontSize: 12, color: "var(--dw-accent)", textDecoration: "none" }}>
            Pipeline history
          </Link>
        </Group>
        <table className="dw-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>Trigger</th>
              <th>Status</th>
              <th>New Rows</th>
              <th>Started</th>
            </tr>
          </thead>
          <tbody>
            {(runsData?.items ?? []).map((r) => (
              <tr key={r.id}>
                <td>
                  <Link to={`/runs/${r.id}`} style={{ color: "var(--dw-accent)", textDecoration: "none" }}>
                    {sourceMap.get(r.source_id) ?? r.source_id.slice(0, 8)}
                  </Link>
                </td>
                <td className="dw-mono">{r.trigger}</td>
                <td>
                  <StatusPill status={r.status} />
                </td>
                <td className="dw-mono">{String(r.metrics?.new_rows ?? 0)}</td>
                <td className="dw-mono">{r.started_at.slice(0, 19).replace("T", " ")}</td>
              </tr>
            ))}
            {(runsData?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={5} style={{ color: "var(--dw-text-muted)" }}>
                  No pipeline runs recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Box>
    </Stack>
  )
}
