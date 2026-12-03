import { useCallback, useEffect, useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Button, Combobox, Group, Input, InputBase, Menu, Stack, Text, TextInput, Title, useCombobox } from "@mantine/core"
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from "@tanstack/react-table"
import { ChevronRight, Download, Upload } from "lucide-react"
import { useNavigate, useSearchParams } from "react-router-dom"

import { apiFetch, downloadExport } from "../api/client"
import { SEVERITIES } from "../api/enums.generated"
import type { FindingOut, Paginated, RevealResponse } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { FindingDrawer } from "../components/FindingDrawer"
import { OathnetUploadModal } from "../components/OathnetUploadModal"
import { SeverityPill, StatusPill } from "../components/SeverityPill"

const col = createColumnHelper<FindingOut>()

const SEVERITY_LABELS: Record<string, string> = {
  p1_confirmed: "P1 Confirmed",
  p1_candidate: "P1 Candidate",
  p2: "P2",
  p3: "P3",
  info: "Info",
}

const SEVERITY_OPTIONS = SEVERITIES.map((value) => ({
  value,
  label: SEVERITY_LABELS[value] ?? value,
}))

export function FindingsPage() {
  const { canReveal, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()

  const severity = searchParams.get("severity") ?? ""
  const username = searchParams.get("username") ?? ""
  const domain = searchParams.get("domain") ?? ""
  const sourceLabel = searchParams.get("source_label") ?? ""
  const selectedId = searchParams.get("finding")

  const [uploadOpen, setUploadOpen] = useState(false)
  const severityCombobox = useCombobox({
    onDropdownClose: () => severityCombobox.resetSelectedOption(),
  })

  const updateParam = useCallback(
    (key: string, value: string | null) => {
      const next = new URLSearchParams(searchParams)
      if (value && value.trim()) next.set(key, value.trim())
      else next.delete(key)
      setSearchParams(next, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  const queryString = useMemo(() => {
    const p = new URLSearchParams()
    p.set("limit", "100")
    if (severity) p.set("severity", severity)
    if (username) p.set("username", username)
    if (domain) p.set("domain", domain)
    if (sourceLabel) p.set("source_label", sourceLabel)
    return p.toString()
  }, [severity, username, domain, sourceLabel])

  const { data, isLoading } = useQuery({
    queryKey: ["findings", queryString],
    queryFn: () => apiFetch<Paginated<FindingOut>>(`/findings?${queryString}`),
  })

  const items = useMemo(() => data?.items ?? [], [data])
  const selectedIndex = useMemo(
    () => (selectedId ? items.findIndex((f) => f.id === selectedId) : -1),
    [items, selectedId],
  )
  const selectedFinding = selectedIndex >= 0 ? items[selectedIndex] : null

  const openFinding = useCallback(
    (id: string | null) => {
      const next = new URLSearchParams(searchParams)
      if (id) next.set("finding", id)
      else next.delete("finding")
      setSearchParams(next, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  useEffect(() => {
    if (!selectedFinding) return
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.metaKey || e.ctrlKey || e.altKey) {
        return
      }
      if (e.key === "j") {
        e.preventDefault()
        if (selectedIndex < items.length - 1) openFinding(items[selectedIndex + 1].id)
      } else if (e.key === "k") {
        e.preventDefault()
        if (selectedIndex > 0) openFinding(items[selectedIndex - 1].id)
      } else if (e.key === "Escape") {
        e.preventDefault()
        openFinding(null)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [selectedFinding, selectedIndex, items, openFinding])

  const columns = useMemo(
    () => [
      col.accessor("severity", {
        header: "Severity",
        cell: (info) => <SeverityPill severity={info.getValue()} />,
      }),
      col.accessor("username", {
        header: "Username",
        cell: (info) => <span className="dw-mono">{info.getValue()}</span>,
      }),
      col.accessor("domain", {
        header: "Domain",
        cell: (info) => <span className="dw-mono">{info.getValue()}</span>,
      }),
      col.accessor("password_masked", {
        header: "Password",
        cell: (info) => <span className="dw-mono">{info.getValue() || "-"}</span>,
      }),
      col.accessor("verification_status", {
        header: "Status",
        cell: (info) => <StatusPill status={info.getValue()} />,
      }),
      col.accessor("source_label", {
        header: "Source",
        cell: (info) => info.getValue(),
      }),
      col.display({
        id: "open",
        header: "",
        cell: ({ row }) => (
          <button
            type="button"
            className="dw-btn"
            aria-label={`Open finding ${row.original.username}`}
            onClick={(e) => {
              e.stopPropagation()
              openFinding(row.original.id)
            }}
            style={{ padding: "2px 6px" }}
          >
            <ChevronRight size={13} />
          </button>
        ),
      }),
    ],
    [openFinding],
  )

  const table = useReactTable({
    data: items,
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Findings
          </Title>
          <Text size="xs" c="dimmed" className="dw-mono">
            {data ? `${data.total.toLocaleString()} total` : ""}
          </Text>
        </Group>

        {canTriage && (
          <Group gap="xs">
            <Button size="xs" variant="default" leftSection={<Upload size={13} />} onClick={() => setUploadOpen(true)}>
              Upload OathNet HTML
            </Button>
            <Menu position="bottom-end">
              <Menu.Target>
                <Button size="xs" variant="light" color="cyan" leftSection={<Download size={13} />}>
                  Export
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item onClick={() => void downloadExport("csv")}>CSV (canonical)</Menu.Item>
                <Menu.Item onClick={() => void downloadExport("xlsx")}>Full XLSX (4 sheets)</Menu.Item>
                <Menu.Item onClick={() => void downloadExport("xlsx-redacted")}>Redacted XLSX</Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        )}
      </Group>

      <Group gap="xs" align="flex-end" wrap="wrap" className="dw-panel" p="xs">
        <div style={{ display: "flex", flexDirection: "column", gap: 4, width: 160 }}>
          <label htmlFor="dw-severity-filter" style={{ fontSize: 12, fontWeight: 500 }}>
            Severity
          </label>
          <Combobox
            store={severityCombobox}
            onOptionSubmit={(val) => {
              updateParam("severity", val || null)
              severityCombobox.closeDropdown()
            }}
          >
            <Combobox.Target>
              <InputBase
                id="dw-severity-filter"
                component="button"
                type="button"
                size="xs"
                pointer
                rightSection={<Combobox.Chevron />}
                rightSectionPointerEvents="none"
                onClick={() => severityCombobox.toggleDropdown()}
              >
                {SEVERITY_OPTIONS.find((o) => o.value === severity)?.label || (
                  <Input.Placeholder>All severities</Input.Placeholder>
                )}
              </InputBase>
            </Combobox.Target>
            <Combobox.Dropdown>
              <Combobox.Options aria-label="Severity choices">
                <Combobox.Option value="">All severities</Combobox.Option>
                {SEVERITY_OPTIONS.map((opt) => (
                  <Combobox.Option key={opt.value} value={opt.value} active={severity === opt.value}>
                    {opt.label}
                  </Combobox.Option>
                ))}
              </Combobox.Options>
            </Combobox.Dropdown>
          </Combobox>
        </div>
        <TextInput
          label="Username"
          placeholder="Filter username..."
          size="xs"
          w={210}
          value={username}
          onChange={(e) => updateParam("username", e.currentTarget.value)}
        />
        <TextInput
          label="Domain"
          placeholder="Filter domain..."
          size="xs"
          w={190}
          value={domain}
          onChange={(e) => updateParam("domain", e.currentTarget.value)}
        />
      </Group>

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((header) => (
                  <th key={header.id}>
                    {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.map((row) => (
              <tr
                key={row.id}
                onClick={() => openFinding(row.original.id)}
                style={{
                  cursor: "pointer",
                  backgroundColor: selectedId === row.original.id ? "var(--dw-accent-subtle)" : undefined,
                }}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                ))}
              </tr>
            ))}
            {!isLoading && items.length === 0 && (
              <tr>
                <td colSpan={7} style={{ color: "var(--dw-text-muted)" }}>
                  No findings match the current filters.
                </td>
              </tr>
            )}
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
            await queryClient.invalidateQueries({ queryKey: ["findings"] })
          }}
          onDelete={async (id, reason) => {
            await apiFetch(`/findings/${id}`, { method: "DELETE", body: JSON.stringify({ reason }) })
            await queryClient.invalidateQueries({ queryKey: ["findings"] })
          }}
          onRestore={async (id) => {
            await apiFetch(`/findings/${id}/restore`, { method: "POST" })
            await queryClient.invalidateQueries({ queryKey: ["findings"] })
          }}
        />
      )}

      <OathnetUploadModal
        opened={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onUploaded={(runId) => {
          void queryClient.invalidateQueries({ queryKey: ["findings"] })
          navigate(`/runs/${runId}`)
        }}
      />
    </Stack>
  )
}
