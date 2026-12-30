import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Checkbox,
  Group,
  Loader,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
  Tree,
  useMantineColorScheme,
  useTree,
  type TreeNodeData,
} from "@mantine/core"
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from "@tanstack/react-table"
import CodeMirror from "@uiw/react-codemirror"
import { html as htmlLang } from "@codemirror/lang-html"
import { json as jsonLang } from "@codemirror/lang-json"
import {
  ChevronDown,
  ChevronRight,
  Download,
  File as FileIcon,
  FileArchive,
  Folder,
  FolderOpen,
  Lock,
  Unlock,
  X,
} from "lucide-react"
import { Link, useSearchParams } from "react-router-dom"

import { apiFetch, downloadArchiveEntry, downloadArtifact } from "../api/client"
import type {
  ArchiveEntryOut,
  ArchiveListOut,
  ArtifactOut,
  ArtifactPreviewOut,
  Paginated,
} from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { PaginationBar } from "../components/PaginationBar"
import { QueryErrorAlert } from "../components/QueryErrorAlert"

const PAGE_LIMIT = 50
const col = createColumnHelper<ArtifactOut>()

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function isHtmlName(name: string): boolean {
  const low = name.toLowerCase()
  return low.endsWith(".html") || low.endsWith(".htm")
}

function telegramMsgIdFromFilename(filename: string): string | null {
  const m = /^failed-telegram-(\d+)/i.exec(filename)
  return m ? m[1] : null
}

function extensionsForFilename(name: string) {
  const low = name.toLowerCase()
  if (low.endsWith(".html") || low.endsWith(".htm")) return [htmlLang()]
  if (low.endsWith(".json")) return [jsonLang()]
  return []
}

interface ArchiveTreeMeta {
  isDir: boolean
  size: number
  encrypted: boolean
}

export function buildArchiveTree(entries: ArchiveEntryOut[]): TreeNodeData[] {
  interface MutableNode {
    label: string
    value: string
    children: Map<string, MutableNode>
    meta: ArchiveTreeMeta
  }
  const root = new Map<string, MutableNode>()

  for (const entry of entries) {
    const clean = entry.path.replace(/^\/+|\/+$/g, "")
    if (!clean) continue
    const parts = clean.split("/")
    let level = root
    let currentPath = ""
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i]
      currentPath = currentPath ? `${currentPath}/${part}` : part
      const isLeaf = i === parts.length - 1
      let node = level.get(part)
      if (!node) {
        node = {
          label: part,
          value: currentPath,
          children: new Map(),
          meta: {
            isDir: !isLeaf || entry.is_dir,
            size: isLeaf ? entry.size : 0,
            encrypted: isLeaf ? entry.encrypted : false,
          },
        }
        level.set(part, node)
      } else if (isLeaf) {
        node.meta = { isDir: entry.is_dir, size: entry.size, encrypted: entry.encrypted }
      }
      level = node.children
    }
  }

  const toTreeData = (map: Map<string, MutableNode>): TreeNodeData[] =>
    Array.from(map.values())
      .sort((a, b) => {
        if (a.meta.isDir !== b.meta.isDir) return a.meta.isDir ? -1 : 1
        return a.label.localeCompare(b.label)
      })
      .map((node) => ({
        label: node.label,
        value: node.value,
        nodeProps: {
          "data-is-dir": node.meta.isDir ? "1" : "0",
          "data-size": String(node.meta.size),
          "data-encrypted": node.meta.encrypted ? "1" : "0",
        },
        children: node.children.size > 0 ? toTreeData(node.children) : undefined,
      }))

  return toTreeData(root)
}

export function ArtifactsPage() {
  const { isAdmin } = useAuth()
  const { colorScheme } = useMantineColorScheme()
  const [searchParams, setSearchParams] = useSearchParams()

  const q = searchParams.get("q") ?? ""
  const runId = searchParams.get("run_id") ?? ""
  const includePurged = searchParams.get("include_purged") !== "false"
  const offset = Math.max(0, Number(searchParams.get("offset") ?? 0) || 0)
  const selectedId = searchParams.get("artifact")

  const [searchDraft, setSearchDraft] = useState(q)
  useEffect(() => setSearchDraft(q), [q])

  const updateParam = (key: string, value: string | null) => {
    const next = new URLSearchParams(searchParams)
    if (value === null || value === "") next.delete(key)
    else next.set(key, value)
    if (key !== "offset" && key !== "artifact") next.delete("offset")
    setSearchParams(next, { replace: true })
  }

  const queryString = useMemo(() => {
    const qs = new URLSearchParams({ limit: String(PAGE_LIMIT), offset: String(offset) })
    if (q) qs.set("q", q)
    if (runId) qs.set("run_id", runId)
    if (!includePurged) qs.set("include_purged", "false")
    return qs.toString()
  }, [q, runId, includePurged, offset])

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["artifacts", queryString],
    queryFn: () => apiFetch<Paginated<ArtifactOut>>(`/artifacts?${queryString}`),
  })

  const rows = useMemo(() => data?.items ?? [], [data?.items])
  const selected = useMemo(
    () => rows.find((item) => item.id === selectedId) ?? null,
    [rows, selectedId],
  )

  // Viewer state (resets whenever selected artifact changes)
  const [preview, setPreview] = useState<ArtifactPreviewOut | null>(null)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [htmlViewMode, setHtmlViewMode] = useState<"source" | "sandbox">("source")

  // Archive browser state (password kept in memory only, cleared on artifact switch)
  const [archivePassword, setArchivePassword] = useState("")
  const [archiveList, setArchiveList] = useState<ArchiveListOut | null>(null)
  const [archiveLoading, setArchiveLoading] = useState(false)
  const [selectedEntry, setSelectedEntry] = useState<string | null>(null)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const tree = useTree()

  const loadPlainPreview = async (artifactId: string) => {
    setPreviewLoading(true)
    setPreviewError(null)
    try {
      const res = await apiFetch<ArtifactPreviewOut>(`/artifacts/${artifactId}/preview`, {
        method: "POST",
      })
      setPreview(res)
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "Failed to load artifact preview")
    } finally {
      setPreviewLoading(false)
    }
  }

  const loadArchiveList = async (artifactId: string, password: string) => {
    setArchiveLoading(true)
    setPreviewError(null)
    try {
      const res = await apiFetch<ArchiveListOut>(`/artifacts/${artifactId}/archive/list`, {
        method: "POST",
        body: JSON.stringify({ password }),
      })
      setArchiveList(res)
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "Failed to list archive")
    } finally {
      setArchiveLoading(false)
    }
  }

  const loadArchiveEntry = async (artifactId: string, memberPath: string, password: string) => {
    setSelectedEntry(memberPath)
    setHtmlViewMode("source")
    setPreviewLoading(true)
    setPreviewError(null)
    try {
      const res = await apiFetch<ArtifactPreviewOut>(`/artifacts/${artifactId}/archive/entry`, {
        method: "POST",
        body: JSON.stringify({ member_path: memberPath, password }),
      })
      setPreview(res)
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "Failed to extract archive entry")
    } finally {
      setPreviewLoading(false)
    }
  }

  useEffect(() => {
    setPreview(null)
    setPreviewError(null)
    setHtmlViewMode("source")
    setArchivePassword("")
    setArchiveList(null)
    setSelectedEntry(null)
    setDownloadError(null)
    if (!selected || !selected.retained) return
    if (selected.is_archive) {
      void loadArchiveList(selected.id, "")
    } else {
      void loadPlainPreview(selected.id)
    }
  }, [selected?.id, selected?.retained, selected?.is_archive])

  const treeData = useMemo(
    () => buildArchiveTree(archiveList?.entries ?? []),
    [archiveList?.entries],
  )

  const columns = useMemo(() => {
    const filenameCol = col.accessor("filename", {
      header: "Filename",
      cell: (info) => {
        const row = info.row.original
        const msgId = telegramMsgIdFromFilename(row.filename)
        return (
          <Stack gap={1}>
            <Group gap={6} wrap="nowrap">
              {row.is_archive ? <FileArchive size={13} style={{ flexShrink: 0 }} /> : <FileIcon size={13} style={{ flexShrink: 0 }} />}
              <span className="dw-mono" style={{ overflowWrap: "anywhere" }}>{info.getValue()}</span>
            </Group>
            {selected && (row.source_name || msgId) && (
              <Text size="10px" c="dimmed" className="dw-mono">
                {[row.source_name, row.source_channel, msgId ? `msg #${msgId}` : null].filter(Boolean).join(" · ")}
              </Text>
            )}
          </Stack>
        )
      },
    })
    const sizeCol = col.accessor("size_bytes", {
      header: "Size",
      cell: (info) => <span className="dw-mono">{formatBytes(info.getValue())}</span>,
    })
    if (selected) {
      return [filenameCol, sizeCol]
    }
    return [
      filenameCol,
      col.accessor("source_name", {
        header: "Source",
        cell: (info) => {
          const row = info.row.original
          const msgId = telegramMsgIdFromFilename(row.filename)
          const label = [row.source_name, row.source_channel, msgId ? `msg #${msgId}` : null]
            .filter(Boolean)
            .join(" · ")
          return <span className="dw-mono">{label || "—"}</span>
        },
      }),
      sizeCol,
      col.accessor("retained", {
        header: "State",
        cell: (info) => (
          <Badge size="xs" variant="light" color={info.getValue() ? "teal" : "gray"}>
            {info.getValue() ? "Retained" : "Purged"}
          </Badge>
        ),
      }),
      col.accessor("run_id", {
        header: "Run",
        cell: (info) => {
          const val = info.getValue()
          if (!val) return <span className="dw-mono">—</span>
          return (
            <Link
              to={`/runs/${val}`}
              className="dw-mono"
              onClick={(e) => e.stopPropagation()}
              style={{ color: "var(--dw-accent)" }}
            >
              {val.slice(0, 8)}
            </Link>
          )
        },
      }),
      col.accessor("created_at", {
        header: "Created",
        cell: (info) => (
          <span className="dw-mono">{info.getValue().slice(0, 19).replace("T", " ")}</span>
        ),
      }),
    ]
  }, [selected])

  const table = useReactTable({
    data: rows,
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  const activeFilename = selectedEntry ?? selected?.filename ?? ""
  const canSandboxHtml = Boolean(preview && preview.status === "ok" && !preview.is_binary && isHtmlName(activeFilename))
  const needsPassword =
    archiveList?.status === "password_required" ||
    archiveList?.status === "wrong_password" ||
    preview?.status === "password_required" ||
    preview?.status === "wrong_password"

  const handleDownloadArtifact = async () => {
    if (!selected) return
    setDownloadError(null)
    try {
      await downloadArtifact(selected.id, selected.filename)
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : "Download failed")
    }
  }

  const handleDownloadEntry = async () => {
    if (!selected || !selectedEntry) return
    setDownloadError(null)
    try {
      await downloadArchiveEntry(selected.id, selectedEntry, archivePassword)
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : "Entry download failed")
    }
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="sm">
          <Title order={2} style={{ fontSize: 18 }}>
            Artifacts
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
      </Group>

      <Group gap="xs" align="flex-end" wrap="wrap" className="dw-panel" p="xs">
        <TextInput
          size="xs"
          label="Search filename"
          placeholder="e.g. failed-telegram or .html"
          value={searchDraft}
          onChange={(e) => setSearchDraft(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") updateParam("q", searchDraft.trim() || null)
          }}
          style={{ width: 260 }}
          classNames={{ input: "dw-mono" }}
        />
        <Button size="xs" variant="default" onClick={() => updateParam("q", searchDraft.trim() || null)}>
          Filter
        </Button>
        <Checkbox
          size="xs"
          mb={6}
          label="Include purged"
          checked={includePurged}
          onChange={(e) => updateParam("include_purged", e.currentTarget.checked ? null : "false")}
        />
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load artifacts" />}

      <Box
        data-testid="artifacts-layout"
        style={
          selected
            ? {
                display: "grid",
                gridTemplateColumns: "minmax(260px, 360px) 1fr",
                gap: 12,
                alignItems: "start",
              }
            : undefined
        }
      >
        <Stack gap="xs" style={selected ? { position: "sticky", top: 12 } : undefined}>
          <Box
            className="dw-table-wrap"
            style={selected ? { maxHeight: "calc(100vh - 210px)", overflow: "auto" } : undefined}
          >
            <table className="dw-table">
              <thead>
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => (
                      <th key={header.id}>
                        {flexRender(header.column.columnDef.header, header.getContext())}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody>
                {table.getRowModel().rows.map((row) => {
                  const active = row.original.id === selectedId
                  return (
                    <tr
                      key={row.id}
                      onClick={() => updateParam("artifact", row.original.id)}
                      style={{
                        cursor: "pointer",
                        backgroundColor: active ? "var(--dw-surface-elevated)" : undefined,
                      }}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                      ))}
                    </tr>
                  )
                })}
                {!isLoading && !isError && rows.length === 0 && (
                  <tr>
                    <td colSpan={selected ? 2 : 6} style={{ color: "var(--dw-text-muted)" }}>
                      No artifacts match the current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </Box>

          {data && data.total > PAGE_LIMIT && (
            <PaginationBar
              total={data.total}
              limit={PAGE_LIMIT}
              offset={offset}
              onChange={(nextOffset) => updateParam("offset", nextOffset > 0 ? String(nextOffset) : null)}
            />
          )}
        </Stack>

        {selected && (
          <Box className="dw-panel" p="sm" style={{ minWidth: 0 }}>
            <Stack gap="sm">
              <Group justify="space-between" wrap="wrap" align="flex-start">
                <Stack gap={2} style={{ minWidth: 0 }}>
                  <Group gap="xs" wrap="wrap">
                    <Text size="sm" fw={600} className="dw-mono" style={{ overflowWrap: "anywhere" }}>
                      {selected.filename}
                    </Text>
                    <Badge size="xs" variant="light" color={selected.is_archive ? "cyan" : "gray"}>
                      {selected.is_archive ? "Archive" : "File"}
                    </Badge>
                  </Group>
                  <Text size="xs" c="dimmed" className="dw-mono">
                    {[
                      formatBytes(selected.size_bytes),
                      selected.source_name,
                      selected.source_channel ? `ch:${selected.source_channel}` : null,
                      telegramMsgIdFromFilename(selected.filename)
                        ? `msg #${telegramMsgIdFromFilename(selected.filename)}`
                        : null,
                      `sha256:${selected.sha256.slice(0, 16)}…`,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </Text>
                </Stack>

                <Group gap="xs" wrap="nowrap">
                  {canSandboxHtml && (
                    <>
                      <Button
                        size="xs"
                        variant={htmlViewMode === "source" ? "light" : "default"}
                        onClick={() => setHtmlViewMode("source")}
                      >
                        Source
                      </Button>
                      <Button
                        size="xs"
                        variant={htmlViewMode === "sandbox" ? "light" : "default"}
                        onClick={() => setHtmlViewMode("sandbox")}
                      >
                        Sandboxed preview
                      </Button>
                    </>
                  )}
                  {isAdmin && selected.retained && (
                    <Button
                      size="xs"
                      variant="default"
                      leftSection={<Download size={13} />}
                      onClick={() => void handleDownloadArtifact()}
                    >
                      Download
                    </Button>
                  )}
                  <ActionIcon
                    variant="subtle"
                    color="gray"
                    aria-label="Close viewer"
                    onClick={() => updateParam("artifact", null)}
                  >
                    <X size={15} />
                  </ActionIcon>
                </Group>
              </Group>

            {downloadError && (
              <Alert color="red" variant="light" py="xs" role="alert">
                <Text size="xs">{downloadError}</Text>
              </Alert>
            )}

            {!selected.retained && (
              <Alert color="gray" variant="light" py="xs">
                <Text size="xs">This artifact has been purged from storage; only metadata remains.</Text>
              </Alert>
            )}

            {selected.retained && selected.is_archive && (
              <Stack gap="xs">
                <Group align="flex-end" gap="xs" wrap="wrap">
                  <PasswordInput
                    size="xs"
                    label="Archive password"
                    placeholder="Enter password if archive is encrypted"
                    value={archivePassword}
                    onChange={(e) => setArchivePassword(e.currentTarget.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void loadArchiveList(selected.id, archivePassword)
                        if (selectedEntry) void loadArchiveEntry(selected.id, selectedEntry, archivePassword)
                      }
                    }}
                    style={{ width: 280 }}
                  />
                  <Button
                    size="xs"
                    variant="light"
                    color="cyan"
                    leftSection={<Unlock size={13} />}
                    loading={archiveLoading}
                    onClick={() => {
                      void loadArchiveList(selected.id, archivePassword)
                      if (selectedEntry) void loadArchiveEntry(selected.id, selectedEntry, archivePassword)
                    }}
                  >
                    Unlock
                  </Button>
                </Group>

                {needsPassword && (
                  <Alert color="yellow" variant="light" py="xs" role="status">
                    <Text size="xs">
                      {archiveList?.status === "wrong_password" || preview?.status === "wrong_password"
                        ? "Wrong archive password. Try another password."
                        : "This archive is password-protected. Enter the password above and click Unlock."}
                    </Text>
                  </Alert>
                )}

                {archiveLoading && (
                  <Group gap="xs">
                    <Loader size="xs" />
                    <Text size="xs" c="dimmed">
                      Listing archive contents…
                    </Text>
                  </Group>
                )}

                {archiveList && archiveList.status === "ok" && (
                  <Box
                    style={{
                      display: "grid",
                      gridTemplateColumns: "minmax(240px, 320px) 1fr",
                      gap: 12,
                      alignItems: "start",
                    }}
                  >
                    <Box
                      p="xs"
                      style={{
                        border: "1px solid var(--dw-border)",
                        borderRadius: 6,
                        maxHeight: 460,
                        overflow: "auto",
                      }}
                    >
                      <Text size="xs" fw={600} mb="xs" c="dimmed">
                        Archive entries ({archiveList.entries.length}
                        {archiveList.truncated ? "+" : ""})
                      </Text>
                      <Tree
                        data={treeData}
                        tree={tree}
                        levelOffset={16}
                        renderNode={({ node, expanded, hasChildren, level, elementProps }) => {
                          const isDir = node.nodeProps?.["data-is-dir"] === "1" || hasChildren
                          const encrypted = node.nodeProps?.["data-encrypted"] === "1"
                          const isSelectedEntry = selectedEntry === node.value
                          return (
                            <Group
                              gap={6}
                              wrap="nowrap"
                              {...elementProps}
                              onClick={(e) => {
                                elementProps.onClick(e)
                                if (!isDir) {
                                  void loadArchiveEntry(selected.id, node.value, archivePassword)
                                }
                              }}
                              style={{
                                ...elementProps.style,
                                cursor: "pointer",
                                paddingTop: 2,
                                paddingBottom: 2,
                                paddingRight: 4,
                                paddingLeft: (level - 1) * 16 + 4,
                                borderRadius: 4,
                                backgroundColor: isSelectedEntry ? "var(--dw-surface-elevated)" : undefined,
                              }}
                            >
                              {isDir ? (
                                <>
                                  {expanded ? <ChevronDown size={12} style={{ flexShrink: 0 }} /> : <ChevronRight size={12} style={{ flexShrink: 0 }} />}
                                  {expanded ? <FolderOpen size={13} style={{ flexShrink: 0 }} /> : <Folder size={13} style={{ flexShrink: 0 }} />}
                                </>
                              ) : (
                                <FileIcon size={13} style={{ flexShrink: 0 }} />
                              )}
                              <Text size="xs" className="dw-mono" truncate>
                                {node.label}
                              </Text>
                              {encrypted && !isDir && <Lock size={11} style={{ flexShrink: 0 }} />}
                            </Group>
                          )
                        }}
                      />
                    </Box>

                    <Stack gap="xs">
                      {selectedEntry ? (
                        <>
                          <Group justify="space-between">
                            <Text size="xs" fw={600} className="dw-mono">
                              {selectedEntry}
                            </Text>
                            {isAdmin && (
                              <Button
                                size="compact-xs"
                                variant="default"
                                leftSection={<Download size={12} />}
                                onClick={() => void handleDownloadEntry()}
                              >
                                Download entry
                              </Button>
                            )}
                          </Group>
                          {renderViewer(preview, previewLoading, previewError, activeFilename, htmlViewMode, colorScheme)}
                        </>
                      ) : (
                        <Text size="xs" c="dimmed">
                          Select a file from the archive tree to preview its contents.
                        </Text>
                      )}
                    </Stack>
                  </Box>
                )}
              </Stack>
            )}

            {selected.retained && !selected.is_archive && (
              renderViewer(preview, previewLoading, previewError, activeFilename, htmlViewMode, colorScheme)
            )}
          </Stack>
        </Box>
      )}
      </Box>
    </Stack>
  )
}

function renderViewer(
  preview: ArtifactPreviewOut | null,
  loading: boolean,
  error: string | null,
  filename: string,
  htmlViewMode: "source" | "sandbox",
  colorScheme: string,
) {
  if (loading) {
    return (
      <Group gap="xs">
        <Loader size="xs" />
        <Text size="xs" c="dimmed">
          Loading preview…
        </Text>
      </Group>
    )
  }
  if (error) {
    return (
      <Alert color="red" variant="light" py="xs" role="alert">
        <Text size="xs">{error}</Text>
      </Alert>
    )
  }
  if (!preview) return null
  if (preview.status === "error") {
    return (
      <Alert color="red" variant="light" py="xs" role="alert">
        <Text size="xs">{preview.detail || "Preview failed"}</Text>
      </Alert>
    )
  }
  if (preview.status !== "ok") return null
  if (preview.is_binary) {
    return (
      <Alert color="gray" variant="light" py="xs">
        <Text size="xs">Binary file ({formatBytes(preview.byte_length)}) — inline text preview is disabled.</Text>
      </Alert>
    )
  }

  return (
    <Stack gap="xs">
      {preview.truncated && (
        <Alert color="yellow" variant="light" py="xs">
          <Text size="xs">
            Showing first {formatBytes(preview.byte_length)}
            {preview.total_size_bytes ? ` of ${formatBytes(preview.total_size_bytes)}` : ""}.
          </Text>
        </Alert>
      )}
      {htmlViewMode === "sandbox" && isHtmlName(filename) ? (
        <iframe
          title="Sandboxed HTML preview"
          sandbox=""
          srcDoc={preview.text}
          style={{
            width: "100%",
            height: 460,
            border: "1px solid var(--dw-border)",
            borderRadius: 6,
            backgroundColor: "#ffffff",
          }}
        />
      ) : (
        <Box style={{ border: "1px solid var(--dw-border)", borderRadius: 6, overflow: "hidden" }}>
          <CodeMirror
            value={preview.text}
            height="460px"
            readOnly
            editable={false}
            theme={colorScheme === "dark" ? "dark" : "light"}
            extensions={extensionsForFilename(filename)}
          />
        </Box>
      )}
    </Stack>
  )
}
