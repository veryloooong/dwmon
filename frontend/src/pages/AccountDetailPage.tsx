import { useQuery } from "@tanstack/react-query"
import { Box, Group, Stack, Text, Title } from "@mantine/core"
import { ArrowLeft } from "lucide-react"
import { Link, useParams } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { AccountDetailOut } from "../api/types"
import { SeverityPill, StatusPill } from "../components/SeverityPill"

export function AccountDetailPage() {
  const { accountId } = useParams<{ accountId: string }>()

  const { data, isLoading } = useQuery({
    queryKey: ["account", accountId],
    queryFn: () => apiFetch<AccountDetailOut>(`/accounts/${accountId}`),
    enabled: Boolean(accountId),
  })

  if (isLoading || !data) {
    return (
      <Text size="sm" c="dimmed">
        Loading account...
      </Text>
    )
  }

  const { account, findings } = data

  return (
    <Stack gap="md">
      <Group gap="sm">
        <Link to="/accounts" style={{ color: "var(--dw-text-muted)", display: "inline-flex", alignItems: "center", gap: 4, textDecoration: "none", fontSize: 12 }}>
          <ArrowLeft size={14} /> Accounts
        </Link>
      </Group>

      <Box className="dw-panel" p="md">
        <Group justify="space-between" wrap="wrap">
          <Stack gap={2}>
            <Title order={2} className="dw-mono" style={{ fontSize: 18 }}>
              {account.display_username}
            </Title>
            <Text size="xs" c="dimmed">
              {account.identity_class} · {account.finding_count} finding(s)
            </Text>
          </Stack>
          <SeverityPill severity={account.highest_severity} />
        </Group>
      </Box>

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Domain</th>
              <th>Password</th>
              <th>Status</th>
              <th>Source</th>
              <th>Retrieved</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr key={f.id}>
                <td>
                  <SeverityPill severity={f.severity} />
                </td>
                <td className="dw-mono">{f.domain}</td>
                <td className="dw-mono">{f.password_masked || "-"}</td>
                <td>
                  <StatusPill status={f.verification_status} />
                </td>
                <td>{f.source_label}</td>
                <td className="dw-mono">{f.retrieved_at.slice(0, 19).replace("T", " ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Stack>
  )
}
