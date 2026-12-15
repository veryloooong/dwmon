import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { BarChart } from "@mantine/charts"
import { Box, Grid, Group, Stack, Text, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { OverviewStatsOut, Paginated, PipelineRunOut, SourceOut } from "../api/types"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { StatusPill } from "../components/SeverityPill"

export function OverviewPage() {
  const {
    data: stats,
    isLoading: statsLoading,
    isError: statsError,
    error: statsErrorObj,
  } = useQuery({
    queryKey: ["overview", "stats"],
    queryFn: () => apiFetch<OverviewStatsOut>("/overview/stats"),
  })

  const { data: sourcesData } = useQuery({
    queryKey: ["overview", "sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const {
    data: runsData,
    isLoading: runsLoading,
    isError: runsError,
    error: runsErrorObj,
  } = useQuery({
    queryKey: ["overview", "runs"],
    queryFn: () => apiFetch<Paginated<PipelineRunOut>>("/runs?limit=10"),
  })

  const sourceMap = useMemo(() => {
    const map = new Map<string, string>()
    for (const s of sourcesData ?? []) map.set(s.id, s.name)
    return map
  }, [sourcesData])

  const byDay = stats?.findings_by_day ?? []
  const bySource = stats?.findings_by_source ?? []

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

      {statsError && <QueryErrorAlert error={statsErrorObj} label="Could not load overview telemetry" />}

      <section aria-label="Findings summary">
        <Grid gutter="sm">
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box component="section" aria-label="Total findings" className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Total findings
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4}>
                {(stats?.findings_total ?? 0).toLocaleString()}
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box component="section" aria-label="New findings in 24 hours" className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                New findings in 24 hours
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4} style={{ color: "var(--dw-accent)" }}>
                {(stats?.new_findings_24h ?? 0).toLocaleString()}
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box component="section" aria-label="New findings in 7 days" className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                New findings in 7 days
              </Text>
              <Text size="xl" fw={700} className="dw-mono" mt={4}>
                {(stats?.new_findings_7d ?? 0).toLocaleString()}
              </Text>
            </Box>
          </Grid.Col>
          <Grid.Col span={{ base: 12, sm: 6, lg: 3 }}>
            <Box component="section" aria-label="Quota alerts" className="dw-panel" p="md">
              <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
                Quota alerts
              </Text>
              <Text
                size="xl"
                fw={700}
                className="dw-mono"
                mt={4}
                style={{ color: (stats?.quota_alerts ?? 0) > 0 ? "var(--dw-danger)" : "inherit" }}
              >
                {(stats?.quota_alerts ?? 0).toLocaleString()}
              </Text>
            </Box>
          </Grid.Col>
        </Grid>
      </section>

      <Grid gutter="sm">
        <Grid.Col span={{ base: 12, lg: 6 }}>
          <Box component="section" aria-label="Findings by day" className="dw-panel" p="md">
            <Text size="sm" fw={600} mb="sm">
              Findings by day (UTC)
            </Text>
            {byDay.length > 0 ? (
              <>
                <BarChart
                  h={180}
                  data={byDay}
                  dataKey="date"
                  series={[{ name: "count", label: "Findings", color: "cyan.6" }]}
                />
                <div className="dw-table-wrap" style={{ marginTop: 10 }}>
                  <table className="dw-table">
                    <thead>
                      <tr>
                        <th>Date (UTC)</th>
                        <th>Count</th>
                      </tr>
                    </thead>
                    <tbody>
                      {byDay.map((row) => (
                        <tr key={row.date}>
                          <td className="dw-mono">{row.date}</td>
                          <td className="dw-mono">{row.count.toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : !statsLoading && !statsError ? (
              <Text size="xs" c="dimmed">
                No dated findings sampled yet.
              </Text>
            ) : null}
          </Box>
        </Grid.Col>

        <Grid.Col span={{ base: 12, lg: 6 }}>
          <Box component="section" aria-label="Findings by source" className="dw-panel" p="md">
            <Text size="sm" fw={600} mb="sm">
              Findings by source
            </Text>
            {bySource.length > 0 ? (
              <>
                <BarChart
                  h={180}
                  data={bySource}
                  dataKey="source_label"
                  series={[{ name: "count", label: "Findings", color: "teal.6" }]}
                />
                <div className="dw-table-wrap" style={{ marginTop: 10 }}>
                  <table className="dw-table">
                    <thead>
                      <tr>
                        <th>Source</th>
                        <th>Count</th>
                      </tr>
                    </thead>
                    <tbody>
                      {bySource.map((row) => (
                        <tr key={row.source_label}>
                          <td>{row.source_label}</td>
                          <td className="dw-mono">{row.count.toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : !statsLoading && !statsError ? (
              <Text size="xs" c="dimmed">
                No findings sampled yet.
              </Text>
            ) : null}
          </Box>
        </Grid.Col>
      </Grid>

      {runsError && <QueryErrorAlert error={runsErrorObj} label="Could not load recent runs" />}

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
            {!runsLoading && !runsError && (runsData?.items ?? []).length === 0 && (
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
