import { useCallback, useEffect } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Box, Group, Stack, Text, Title } from "@mantine/core"
import { ArrowLeft, ChevronRight } from "lucide-react"
import { Link, useParams, useSearchParams } from "react-router-dom"

import { apiFetch } from "../api/client"
import type { AccountDetailOut, RevealResponse } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { FindingDrawer } from "../components/FindingDrawer"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { SeverityPill, StatusPill } from "../components/SeverityPill"

export function AccountDetailPage() {
  const { accountId } = useParams<{ accountId: string }>()
  const [searchParams, setSearchParams] = useSearchParams()
  const { canReveal, canTriage } = useAuth()
  const queryClient = useQueryClient()

  const selectedId = searchParams.get("finding")

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["account", accountId],
    queryFn: () => apiFetch<AccountDetailOut>(`/accounts/${accountId}`),
    enabled: Boolean(accountId),
  })

  const openFinding = useCallback(
    (id: string | null) => {
      const next = new URLSearchParams(searchParams)
      if (id) next.set("finding", id)
      else next.delete("finding")
      setSearchParams(next, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  const items = data?.findings ?? []
  const selectedIndex = selectedId ? items.findIndex((f) => f.id === selectedId) : -1
  const selectedFinding = selectedIndex >= 0 ? items[selectedIndex] : null

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return
      if (items.length === 0) return
      if (e.key === "j") {
        e.preventDefault()
        const nextIdx = selectedIndex < 0 ? 0 : Math.min(items.length - 1, selectedIndex + 1)
        openFinding(items[nextIdx].id)
      } else if (e.key === "k") {
        e.preventDefault()
        const prevIdx = selectedIndex < 0 ? 0 : Math.max(0, selectedIndex - 1)
        openFinding(items[prevIdx].id)
      } else if (e.key === "Escape" && selectedId) {
        openFinding(null)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [items, openFinding, selectedId, selectedIndex])

  if (isError) {
    return <QueryErrorAlert error={error} label="Could not load account" />
  }

  if (isLoading || !data) {
    return (
      <Text size="sm" c="dimmed">
        Loading account...
      </Text>
    )
  }

  const { account, findings } = data

  const invalidateRelated = async () => {
    await queryClient.invalidateQueries({ queryKey: ["account", accountId] })
    await queryClient.invalidateQueries({ queryKey: ["findings"] })
  }

  return (
    <Stack gap="md">
      <Group gap="sm">
        <Link
          to="/accounts"
          style={{
            color: "var(--dw-text-muted)",
            display: "inline-flex",
            alignItems: "center",
            gap: 4,
            textDecoration: "none",
            fontSize: 12,
          }}
        >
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
              <th />
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr
                key={f.id}
                onClick={() => openFinding(f.id)}
                data-selected={f.id === selectedId}
                style={{ cursor: "pointer" }}
              >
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
                <td>
                  <button
                    type="button"
                    className="dw-btn"
                    aria-label={`Open finding ${f.domain}`}
                    onClick={(e) => {
                      e.stopPropagation()
                      openFinding(f.id)
                    }}
                    style={{ padding: "2px 6px" }}
                  >
                    <ChevronRight size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selectedFinding && (
        <FindingDrawer
          finding={selectedFinding}
          canReveal={canReveal}
          canTriage={canTriage}
          onClose={() => openFinding(null)}
          onPrev={selectedIndex > 0 ? () => openFinding(items[selectedIndex - 1].id) : undefined}
          onNext={selectedIndex < items.length - 1 ? () => openFinding(items[selectedIndex + 1].id) : undefined}
          onReveal={async (id) => {
            const resp = await apiFetch<RevealResponse>(`/findings/${id}/reveal`, { method: "POST" })
            return resp.password
          }}
          onUpdate={async (id, payload) => {
            await apiFetch(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(payload) })
            await invalidateRelated()
          }}
          onDelete={async (id, reason) => {
            await apiFetch(`/findings/${id}`, { method: "DELETE", body: JSON.stringify({ reason }) })
            await invalidateRelated()
          }}
          onRestore={async (id) => {
            await apiFetch(`/findings/${id}/restore`, { method: "POST" })
            await invalidateRelated()
          }}
        />
      )}
    </Stack>
  )
}
