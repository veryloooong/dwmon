import { useCallback, useEffect, useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Button,
  Checkbox,
  Combobox,
  Group,
  Input,
  InputBase,
  Menu,
  Modal,
  NativeSelect,
  Stack,
  Text,
  TextInput,
  Title,
  useCombobox,
} from "@mantine/core"
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from "@tanstack/react-table"
import { ChevronRight, Download, Plus, Upload } from "lucide-react"
import { useNavigate, useSearchParams } from "react-router-dom"

import { apiFetch, downloadExport } from "../api/client"
import { SEVERITIES, VERIFICATION_STATUSES } from "../api/enums.generated"
import type { FindingOut, OverviewStatsOut, Paginated, RevealResponse } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { FindingDrawer } from "../components/FindingDrawer"
import { ManualFindingModal } from "../components/ManualFindingModal"
import { OathnetUploadModal } from "../components/OathnetUploadModal"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { SeverityPill, StatusPill } from "../components/SeverityPill"

const col = createColumnHelper<FindingOut>()

const PAGE_LIMIT = 50

const SEVERITY_LABELS: Record<string, string> = {
  p1_confirmed: "P1 Confirmed",
  p1_candidate: "P1 Candidate",
  p2: "P2",
  p3: "P3",
  info: "Info",
}

const VERIFICATION_LABELS: Record<string, string> = {
  unverified: "Unverified",
  verified_valid: "Verified valid",
  verified_invalid: "Verified invalid",
  remediated: "Remediated",
  false_positive: "False positive",
}

const SEVERITY_OPTIONS = SEVERITIES.map((value) => ({
  value,
  label: SEVERITY_LABELS[value] ?? value,
}))

const IDENTITY_CLASS_OPTIONS = [
  { value: "", label: "All classes" },
  { value: "company_email", label: "Company email" },
  { value: "company_local", label: "Company local" },
  { value: "third_party", label: "Third party" },
  { value: "external_site", label: "External site" },
  { value: "tenant_variant", label: "Tenant variant" },
]

const PASSWORD_STATUS_OPTIONS = [
  { value: "", label: "All passwords" },
  { value: "leaked", label: "Leaked" },
  { value: "partial", label: "Partial" },
  { value: "none", label: "None" },
]

const VERIFICATION_OPTIONS = [
  { value: "", label: "All statuses" },
  ...VERIFICATION_STATUSES.map((value) => ({
    value,
    label: VERIFICATION_LABELS[value] ?? value,
  })),
]

const FINDING_SORT_OPTIONS = [
  { value: "retrieved_at", label: "Retrieved" },
  { value: "severity", label: "Severity" },
  { value: "username", label: "Username" },
  { value: "domain", label: "Domain" },
  { value: "verification_status", label: "Status" },
  { value: "source_label", label: "Source" },
]

const SORT_DIR_OPTIONS = [
  { value: "desc", label: "Descending" },
  { value: "asc", label: "Ascending" },
]

export function FindingsPage() {
  const { canReveal, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()

  const severity = searchParams.get("severity") ?? ""
  const username = searchParams.get("username") ?? ""
  const domain = searchParams.get("domain") ?? ""
  const identityClass = searchParams.get("identity_class") ?? ""
  const passwordStatus = searchParams.get("password_status") ?? ""
  const verificationStatus = searchParams.get("verification_status") ?? ""
  const sourceLabel = searchParams.get("source_label") ?? ""
  const runId = searchParams.get("run_id") ?? ""
  const sortBy = searchParams.get("sort_by") ?? "retrieved_at"
  const sortDir = (searchParams.get("sort_dir") === "asc" ? "asc" : "desc") as "asc" | "desc"
  const includeDeleted = canTriage && searchParams.get("include_deleted") === "true"
  const [includeDeletedChecked, setIncludeDeletedChecked] = useState(includeDeleted)
  useEffect(() => {
    setIncludeDeletedChecked(includeDeleted)
  }, [includeDeleted])
  const offset = Math.max(0, Number(searchParams.get("offset") ?? 0) || 0)
  const selectedId = searchParams.get("finding")

  const [uploadOpen, setUploadOpen] = useState(false)
  const [manualAddOpen, setManualAddOpen] = useState(false)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [bulkStatusOpen, setBulkStatusOpen] = useState(false)
  const [bulkStatusValue, setBulkStatusValue] = useState<string>("remediated")
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false)
  const [bulkDeleteReason, setBulkDeleteReason] = useState("")
  const [bulkSaving, setBulkSaving] = useState(false)
  const [bulkError, setBulkError] = useState<string | null>(null)

  const severityCombobox = useCombobox({
    onDropdownClose: () => severityCombobox.resetSelectedOption(),
  })

  const updateParam = useCallback(
    (key: string, value: string | null) => {
      const next = new URLSearchParams(searchParams)
      if (value && value.trim()) next.set(key, value.trim())
      else next.delete(key)
      if (key !== "offset" && key !== "finding") {
        next.delete("offset")
      }
      setSearchParams(next, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  const queryString = useMemo(() => {
    const p = new URLSearchParams()
    p.set("limit", String(PAGE_LIMIT))
    p.set("offset", String(offset))
    if (severity) p.set("severity", severity)
    if (username) p.set("username", username)
    if (domain) p.set("domain", domain)
    if (identityClass) p.set("identity_class", identityClass)
    if (passwordStatus) p.set("password_status", passwordStatus)
    if (verificationStatus) p.set("verification_status", verificationStatus)
    if (sourceLabel) p.set("source_label", sourceLabel)
    if (runId) p.set("run_id", runId)
    if (includeDeleted) p.set("include_deleted", "true")
    if (sortBy !== "retrieved_at") p.set("sort_by", sortBy)
    if (sortDir !== "desc") p.set("sort_dir", sortDir)
    return p.toString()
  }, [severity, username, domain, identityClass, passwordStatus, verificationStatus, sourceLabel, runId, includeDeleted, sortBy, sortDir, offset])

  useEffect(() => {
    setSelectedIds([])
  }, [queryString])

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["findings", queryString],
    queryFn: () => apiFetch<Paginated<FindingOut>>(`/findings?${queryString}`),
  })

  const { data: overviewStats } = useQuery({
    queryKey: ["overview", "stats"],
    queryFn: () => apiFetch<OverviewStatsOut>("/overview/stats"),
  })

  const sourceOptions = useMemo(() => {
    const seen = new Set<string>()
    const opts = [{ value: "", label: "All sources" }]
    for (const r of overviewStats?.findings_by_source ?? []) {
      if (r.source_label && !seen.has(r.source_label)) {
        seen.add(r.source_label)
        opts.push({ value: r.source_label, label: r.source_label })
      }
    }
    if (sourceLabel && !seen.has(sourceLabel)) {
      opts.push({ value: sourceLabel, label: sourceLabel })
    }
    return opts
  }, [overviewStats, sourceLabel])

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

  const toggleRowSelected = useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => (checked ? Array.from(new Set([...prev, id])) : prev.filter((x) => x !== id)))
  }, [])

  const visibleIds = useMemo(() => items.map((item) => item.id), [items])
  const allVisibleSelected = visibleIds.length > 0 && visibleIds.every((id) => selectedIds.includes(id))
  const someVisibleSelected = visibleIds.some((id) => selectedIds.includes(id))

  const toggleAllVisible = useCallback(
    (checked: boolean) => {
      if (checked) {
        setSelectedIds((prev) => Array.from(new Set([...prev, ...visibleIds])))
      } else {
        const visibleSet = new Set(visibleIds)
        setSelectedIds((prev) => prev.filter((id) => !visibleSet.has(id)))
      }
    },
    [visibleIds],
  )

  const toggleSort = useCallback(
    (colKey: string) => {
      const next = new URLSearchParams(searchParams)
      let nextDir: "asc" | "desc" = "desc"
      if (sortBy === colKey) {
        nextDir = sortDir === "asc" ? "desc" : "asc"
      } else if (colKey === "username" || colKey === "domain" || colKey === "source_label") {
        nextDir = "asc"
      }
      if (colKey === "retrieved_at") next.delete("sort_by")
      else next.set("sort_by", colKey)
      if (nextDir === "desc") next.delete("sort_dir")
      else next.set("sort_dir", nextDir)
      next.delete("offset")
      setSearchParams(next, { replace: true })
    },
    [searchParams, setSearchParams, sortBy, sortDir],
  )

  const sortHeader = useCallback(
    (label: string, colKey: string) => {
      const arrow = sortBy === colKey ? (sortDir === "asc" ? " ↑" : " ↓") : ""
      return (
        <button
          type="button"
          onClick={() => toggleSort(colKey)}
          style={{
            background: "none",
            border: "none",
            padding: 0,
            color: "inherit",
            font: "inherit",
            cursor: "pointer",
            display: "inline-flex",
            alignItems: "center",
          }}
        >
          {label}
          {arrow}
        </button>
      )
    },
    [sortBy, sortDir, toggleSort],
  )

  const columns = useMemo(
    () => [
      col.display({
        id: "select",
        header: () => (
          <input
            type="checkbox"
            aria-label="Select all findings"
            checked={allVisibleSelected}
            ref={(el) => {
              if (el) el.indeterminate = someVisibleSelected && !allVisibleSelected
            }}
            onChange={(e) => toggleAllVisible(e.currentTarget.checked)}
          />
        ),
        cell: ({ row }) => (
          <input
            type="checkbox"
            aria-label={`Select ${row.original.username}`}
            checked={selectedIds.includes(row.original.id)}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => toggleRowSelected(row.original.id, e.currentTarget.checked)}
          />
        ),
      }),
      col.accessor("severity", {
        header: () => sortHeader("Severity", "severity"),
        cell: (info) => <SeverityPill severity={info.getValue()} />,
      }),
      col.accessor("username", {
        header: () => sortHeader("Username", "username"),
        cell: (info) => <span className="dw-mono">{info.getValue()}</span>,
      }),
      col.accessor("domain", {
        header: () => sortHeader("Domain", "domain"),
        cell: (info) => <span className="dw-mono">{info.getValue()}</span>,
      }),
      col.accessor("password_masked", {
        header: "Password",
        cell: (info) => <span className="dw-mono">{info.getValue() || "-"}</span>,
      }),
      col.accessor("verification_status", {
        header: () => sortHeader("Status", "verification_status"),
        cell: (info) => <StatusPill status={info.getValue()} />,
      }),
      col.accessor("source_label", {
        header: () => sortHeader("Source", "source_label"),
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
    [allVisibleSelected, openFinding, selectedIds, someVisibleSelected, sortHeader, toggleAllVisible, toggleRowSelected],
  )

  const table = useReactTable({
    data: items,
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  const runBulkOperation = async (
    requestForId: (id: string) => Promise<unknown>,
    onAllSucceeded: () => void,
  ) => {
    if (selectedIds.length === 0) return
    setBulkSaving(true)
    setBulkError(null)
    try {
      const results = await Promise.allSettled(selectedIds.map((id) => requestForId(id)))
      const failedIds: string[] = []
      const errorMessages: string[] = []
      let succeededCount = 0
      results.forEach((result, idx) => {
        if (result.status === "fulfilled") {
          succeededCount += 1
        } else {
          failedIds.push(selectedIds[idx])
          errorMessages.push(result.reason instanceof Error ? result.reason.message : String(result.reason))
        }
      })
      if (succeededCount > 0) {
        await queryClient.invalidateQueries({ queryKey: ["findings"] })
      }
      if (failedIds.length > 0) {
        setSelectedIds(failedIds)
        setBulkError(errorMessages.join("; "))
      } else {
        setSelectedIds([])
        onAllSucceeded()
      }
    } finally {
      setBulkSaving(false)
    }
  }

  const applyBulkStatus = () =>
    runBulkOperation(
      (id) =>
        apiFetch(`/findings/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ verification_status: bulkStatusValue }),
        }),
      () => setBulkStatusOpen(false),
    )

  const applyBulkDelete = () => {
    const trimmed = bulkDeleteReason.trim()
    if (!trimmed) return Promise.resolve()
    return runBulkOperation(
      (id) =>
        apiFetch(`/findings/${id}`, {
          method: "DELETE",
          body: JSON.stringify({ reason: trimmed }),
        }),
      () => {
        setBulkDeleteReason("")
        setBulkDeleteOpen(false)
      },
    )
  }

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
          {runId && (
            <Group gap={6}>
              <Text size="xs" className="dw-mono" style={{ color: "var(--dw-sev-info)" }}>
                run:{runId.slice(0, 8)}
              </Text>
              <Button size="compact-xs" variant="subtle" color="gray" onClick={() => updateParam("run_id", null)}>
                Clear run
              </Button>
            </Group>
          )}
        </Group>

        {canTriage && (
          <Group gap="xs">
            <Button size="xs" variant="default" leftSection={<Plus size={13} />} onClick={() => setManualAddOpen(true)}>
              Add finding
            </Button>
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
        <div style={{ display: "flex", flexDirection: "column", gap: 4, width: 150 }}>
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

        <NativeSelect
          label="Identity class"
          size="xs"
          w={150}
          value={identityClass}
          data={IDENTITY_CLASS_OPTIONS}
          onChange={(e) => updateParam("identity_class", e.currentTarget.value)}
        />
        <NativeSelect
          label="Password status"
          size="xs"
          w={135}
          value={passwordStatus}
          data={PASSWORD_STATUS_OPTIONS}
          onChange={(e) => updateParam("password_status", e.currentTarget.value)}
        />
        <NativeSelect
          label="Verification status"
          size="xs"
          w={155}
          value={verificationStatus}
          data={VERIFICATION_OPTIONS}
          onChange={(e) => updateParam("verification_status", e.currentTarget.value)}
        />
        <NativeSelect
          label="Source"
          size="xs"
          w={180}
          value={sourceLabel}
          data={sourceOptions}
          onChange={(e) => updateParam("source_label", e.currentTarget.value)}
        />
        <TextInput
          label="Username"
          placeholder="Filter username..."
          size="xs"
          w={180}
          value={username}
          onChange={(e) => updateParam("username", e.currentTarget.value)}
        />
        <TextInput
          label="Domain"
          placeholder="Filter domain..."
          size="xs"
          w={160}
          value={domain}
          onChange={(e) => updateParam("domain", e.currentTarget.value)}
        />
        <NativeSelect
          label="Sort by"
          size="xs"
          w={130}
          value={sortBy}
          data={FINDING_SORT_OPTIONS}
          onChange={(e) => updateParam("sort_by", e.currentTarget.value === "retrieved_at" ? null : e.currentTarget.value)}
        />
        <NativeSelect
          label="Order"
          size="xs"
          w={115}
          value={sortDir}
          data={SORT_DIR_OPTIONS}
          onChange={(e) => updateParam("sort_dir", e.currentTarget.value === "desc" ? null : e.currentTarget.value)}
        />
        {canTriage && (
          <Checkbox
            label="Include deleted"
            size="xs"
            mb={6}
            checked={includeDeletedChecked}
            onChange={(e) => {
              const nextChecked = e.currentTarget.checked
              setIncludeDeletedChecked(nextChecked)
              updateParam("include_deleted", nextChecked ? "true" : null)
            }}
          />
        )}
      </Group>

      {canTriage && selectedIds.length > 0 && (
        <Group justify="space-between" className="dw-panel" px="sm" py="xs">
          <Text size="xs" fw={600} className="dw-mono">
            {selectedIds.length} selected
          </Text>
          <Group gap="xs">
            <Button
              size="compact-xs"
              variant="light"
              color="cyan"
              onClick={() => {
                setBulkError(null)
                setBulkStatusOpen(true)
              }}
            >
              Bulk update status
            </Button>
            <Button
              size="compact-xs"
              variant="light"
              color="red"
              onClick={() => {
                setBulkError(null)
                setBulkDeleteOpen(true)
              }}
            >
              Bulk soft-delete
            </Button>
          </Group>
        </Group>
      )}

      {isError && <QueryErrorAlert error={error} label="Could not load findings" />}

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
            {!isLoading && !isError && items.length === 0 && (
              <tr>
                <td colSpan={8} style={{ color: "var(--dw-text-muted)" }}>
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {data && (
          <PaginationBar
            total={data.total}
            limit={data.limit}
            offset={data.offset}
            onChange={(nextOffset) => updateParam("offset", nextOffset > 0 ? String(nextOffset) : null)}
          />
        )}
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

      <Modal
        opened={bulkStatusOpen}
        onClose={() => {
          setBulkError(null)
          setBulkStatusOpen(false)
        }}
        title="Bulk update status"
        size="sm"
      >
        <Stack gap="md">
          <NativeSelect
            label="Verification status"
            value={bulkStatusValue}
            data={VERIFICATION_STATUSES.map((v) => ({ value: v, label: VERIFICATION_LABELS[v] ?? v }))}
            onChange={(e) => setBulkStatusValue(e.currentTarget.value)}
          />
          {bulkError && (
            <Text role="alert" size="xs" c="red">
              {bulkError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                setBulkError(null)
                setBulkStatusOpen(false)
              }}
            >
              Cancel
            </Button>
            <Button color="cyan" loading={bulkSaving} onClick={() => void applyBulkStatus()}>
              Apply
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={bulkDeleteOpen}
        onClose={() => {
          setBulkError(null)
          setBulkDeleteOpen(false)
        }}
        title="Bulk soft-delete"
        size="sm"
      >
        <Stack gap="md">
          <TextInput
            label="Reason"
            placeholder="Reason for soft-deleting selected findings"
            value={bulkDeleteReason}
            onChange={(e) => setBulkDeleteReason(e.currentTarget.value)}
          />
          {bulkError && (
            <Text role="alert" size="xs" c="red">
              {bulkError}
            </Text>
          )}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                setBulkError(null)
                setBulkDeleteOpen(false)
              }}
            >
              Cancel
            </Button>
            <Button
              color="red"
              loading={bulkSaving}
              disabled={!bulkDeleteReason.trim()}
              onClick={() => void applyBulkDelete()}
            >
              Delete selected
            </Button>
          </Group>
        </Stack>
      </Modal>

      <ManualFindingModal
        opened={manualAddOpen}
        onClose={() => setManualAddOpen(false)}
        onCreated={() => {
          void queryClient.invalidateQueries({ queryKey: ["findings"] })
          void queryClient.invalidateQueries({ queryKey: ["overview-stats"] })
        }}
      />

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
