import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Group, NativeSelect, Stack, Text, TextInput, Title } from "@mantine/core"
import { Link } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { AccountOut, Paginated } from "../api/types"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { SeverityPill } from "../components/SeverityPill"

const PAGE_LIMIT = 50

const ACCOUNT_SORT_OPTIONS = [
  { value: "finding_count", label: "Finding count" },
  { value: "username", label: "Username" },
  { value: "email_domain", label: "Domain" },
  { value: "highest_severity", label: "Highest severity" },
  { value: "last_seen_at", label: "Last seen" },
]

const SORT_DIR_OPTIONS = [
  { value: "desc", label: "Descending" },
  { value: "asc", label: "Ascending" },
]

export function AccountsPage() {
  const [search, setSearch] = useState("")
  const [sortBy, setSortBy] = useState("finding_count")
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc")
  const [offset, setOffset] = useState(0)

  const p = new URLSearchParams()
  p.set("limit", String(PAGE_LIMIT))
  p.set("offset", String(offset))
  p.set("sort_by", sortBy)
  p.set("sort_dir", sortDir)
  if (search.trim()) p.set("search", search.trim())
  const qs = `?${p.toString()}`

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["accounts", qs],
    queryFn: () => apiFetch<Paginated<AccountOut>>(`/accounts${qs}`),
  })

  const toggleSort = (col: string) => {
    if (sortBy === col) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"))
    } else {
      setSortBy(col)
      setSortDir(col === "username" || col === "email_domain" ? "asc" : "desc")
    }
    setOffset(0)
  }

  const arrow = (col: string) => (sortBy === col ? (sortDir === "asc" ? " ↑" : " ↓") : "")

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
        <Group gap="xs" wrap="wrap">
          <NativeSelect
            aria-label="Sort accounts by"
            size="xs"
            w={150}
            value={sortBy}
            data={ACCOUNT_SORT_OPTIONS}
            onChange={(e) => {
              setSortBy(e.currentTarget.value)
              setOffset(0)
            }}
          />
          <NativeSelect
            aria-label="Account sort order"
            size="xs"
            w={120}
            value={sortDir}
            data={SORT_DIR_OPTIONS}
            onChange={(e) => {
              setSortDir(e.currentTarget.value as "asc" | "desc")
              setOffset(0)
            }}
          />
          <TextInput
            placeholder="Search account username..."
            size="xs"
            w={240}
            value={search}
            onChange={(e) => {
              setSearch(e.currentTarget.value)
              setOffset(0)
            }}
          />
        </Group>
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load accounts" />}

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              <th onClick={() => toggleSort("username")} style={{ cursor: "pointer" }}>
                Username{arrow("username")}
              </th>
              <th onClick={() => toggleSort("email_domain")} style={{ cursor: "pointer" }}>
                Domain{arrow("email_domain")}
              </th>
              <th>Classification</th>
              <th onClick={() => toggleSort("highest_severity")} style={{ cursor: "pointer" }}>
                Highest Severity{arrow("highest_severity")}
              </th>
              <th onClick={() => toggleSort("finding_count")} style={{ cursor: "pointer" }}>
                Findings{arrow("finding_count")}
              </th>
              <th onClick={() => toggleSort("last_seen_at")} style={{ cursor: "pointer" }}>
                Last Seen{arrow("last_seen_at")}
              </th>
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
            {!isLoading && !isError && (data?.items ?? []).length === 0 && (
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
