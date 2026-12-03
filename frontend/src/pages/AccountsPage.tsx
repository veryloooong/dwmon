import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, Stack, Text, TextInput, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { AccountOut, Paginated } from "../api/types"
import { PaginationBar } from "../components/PaginationBar"
import { SeverityPill } from "../components/SeverityPill"

const PAGE_LIMIT = 50

export function AccountsPage() {
  const [search, setSearch] = useState("")
  const [offset, setOffset] = useState(0)

  const p = new URLSearchParams()
  p.set("limit", String(PAGE_LIMIT))
  p.set("offset", String(offset))
  if (search.trim()) p.set("search", search.trim())
  const qs = `?${p.toString()}`

  const { data, isLoading } = useQuery({
    queryKey: ["accounts", qs],
    queryFn: () => apiFetch<Paginated<AccountOut>>(`/accounts${qs}`),
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Accounts
          </Title>
          <Text size="xs" c="dimmed" className="dw-mono">
            {data ? `${data.total.toLocaleString()} accounts` : ""}
          </Text>
        </Group>
        <TextInput
          placeholder="Search account username..."
          size="xs"
          w={260}
          value={search}
          onChange={(e) => {
            setSearch(e.currentTarget.value)
            setOffset(0)
          }}
        />
      </Group>

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th>Username</th>
              <th>Domain</th>
              <th>Classification</th>
              <th>Highest Severity</th>
              <th>Findings</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items ?? []).map((acc) => (
              <tr key={acc.id}>
                <td>
                  <Link
                    to={`/accounts/${acc.id}`}
                    className="dw-mono"
                    style={{ color: "var(--dw-accent)", textDecoration: "none" }}
                  >
                    {acc.display_username}
                  </Link>
                </td>
                <td className="dw-mono">{acc.email_domain || "-"}</td>
                <td>{acc.identity_class}</td>
                <td>
                  <SeverityPill severity={acc.highest_severity} />
                </td>
                <td className="dw-mono">{acc.finding_count}</td>
                <td className="dw-mono">{acc.last_seen_at.slice(0, 19).replace("T", " ")}</td>
              </tr>
            ))}
            {!isLoading && (data?.items ?? []).length === 0 && (
              <tr>
                <td colSpan={6} style={{ color: "var(--dw-text-muted)" }}>
                  No accounts found.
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
