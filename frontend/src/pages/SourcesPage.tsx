import { useEffect, useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Box,
  Button,
  Checkbox,
  Group,
  Modal,
  NativeSelect,
  NumberInput,
  Select,
  Stack,
  Switch,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
  UnstyledButton,
} from "@mantine/core"
import { createColumnHelper, getCoreRowModel, getSortedRowModel, useReactTable } from "@tanstack/react-table"
import { ChevronDown, ChevronsUpDown, ChevronUp, Play, Plus, Upload } from "lucide-react"
import { useLocation, useNavigate, useSearchParams } from "react-router-dom"

import type { AssistantDraft } from "../api/assistant"
import { apiFetch } from "../api/client"
import { SOURCE_KINDS } from "../api/enums.generated"
import type { PipelineRunOut, RunStageOut, SourceOut, TelegramSessionOut } from "../api/types"
import { useAuth } from "../auth/AuthContext"
import { CollectorScriptsModal, useCollectorScripts } from "../components/CollectorScriptsModal"
import { OathnetUploadModal } from "../components/OathnetUploadModal"
import { QueryErrorAlert } from "../components/QueryErrorAlert"
import { StatusPill } from "../components/SeverityPill"
import { getNextCronRuns } from "../utils/cron"

interface SourceDraft {
  enabled: boolean
  cron_expr: string
  catch_up: boolean
  hibp_daily_limit?: number | null
  config: Record<string, unknown>
}

interface SampleRow {
  domain: string
  username: string
  password_masked: string
}

const SOURCE_KIND_LABELS: Record<string, string> = {
  telegram_channel: "Telegram channel",
  telegram_bot: "Telegram bot",
  web_bs4: "Web HTML",
  rest_api: "REST API",
  manual_upload: "Manual upload",
  scripted: "Scripted",
  secretline: "Secretline (retired)",
}
const CREATE_SOURCE_KINDS = SOURCE_KINDS.filter((kind) => kind !== "manual_upload")
const RUNNABLE_SOURCE_KINDS = new Set<string>(CREATE_SOURCE_KINDS)

const SOURCE_SORT_COLUMNS = [
  { id: "name", label: "Name", sortingFn: "alphanumeric" },
  { id: "kind", label: "Kind", sortingFn: "text" },
  { id: "cron_expr", label: "Schedule", sortingFn: "alphanumeric" },
  { id: "enabled", label: "Enabled", sortingFn: "basic" },
] as const
const sourceColumn = createColumnHelper<SourceOut>()
const sourceColumns = SOURCE_SORT_COLUMNS.map(({ id, sortingFn }) => sourceColumn.accessor(id, { sortingFn }))

const SOURCE_STATUS_OPTIONS = [
  { value: "", label: "All statuses" },
  { value: "enabled", label: "Enabled" },
  { value: "disabled", label: "Disabled" },
]

function objectValue(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function formatCollectionSchema(config: Record<string, unknown>) {
  return JSON.stringify({ records_path: config.records_path ?? "", fields: config.fields ?? {} }, null, 2)
}

function parseCollectionSchema(text: string): Record<string, unknown> {
  const schema = objectValue(JSON.parse(text))
  const fields = objectValue(schema?.fields)
  if (typeof schema?.records_path !== "string" || !schema.records_path.trim() ||
    typeof fields?.domain !== "string" || !fields.domain.trim() ||
    typeof fields.username !== "string" || !fields.username.trim()) {
    throw new Error("Enter a records path and map domain and username")
  }
  return { records_path: schema.records_path, fields }
}

const SCHEMA_REFERENCE_BY_KIND: Record<string, Array<{ key: string; type: string; def: string; desc: string }>> = {
  telegram_channel: [
    { key: "channel", type: "string", def: "@example_channel_1", desc: "Channel @username or numeric chat ID" },
    { key: "session_name", type: "string", def: "auto", desc: "Pin a specific Telegram session slug or omit for automatic pool selection across all sessions" },
    { key: "lookback_days", type: "number", def: "14", desc: "History lookback floor in days (1–365); messages are fetched in chunked batches" },
    { key: "max_gb", type: "number", def: "4", desc: "Skip attachments larger than this size (GB)" },
    { key: "max_run_minutes", type: "number", def: "0 (unlimited)", desc: "Soft fetch time budget in minutes; stops cleanly between batches/files to ingest findings and resumes next run" },
    { key: "download_connections", type: "number", def: "4", desc: "Parallel MTProto download connections per file >= 2 MB (1–4)" },
    { key: "exclude_filename_keywords", type: "string[]", def: "[]", desc: "Case-insensitive filename substrings to skip before download" },
    { key: "archive_passwords", type: "string[]", def: "[]", desc: "Optional fallback passwords tried alongside caption/entity/pinned/neighbor passwords (stored redacted)" },
    { key: "rg_pattern", type: "string", def: "example.com|...", desc: "ripgrep regex applied inside extracted archives" },
  ],
  web_bs4: [
    { key: "base_url", type: "string", def: "-", desc: "Target HTTP(S) page URL" },
    { key: "item_selector", type: "string", def: "-", desc: "CSS selector for each record container" },
    { key: "fields", type: "object", def: "-", desc: "CSS selectors or @attr for lines, domain, username, password, title, id, url" },
    { key: "pagination", type: "object", def: "{ param: \"page\", max_pages: 1 }", desc: "Query param name and max_pages cap (1–100)" },
    { key: "skip_if_regex", type: "string", def: "-", desc: "Bounded regex; skip cards whose title or text matches" },
    { key: "headers", type: "object", def: "{}", desc: "Optional custom HTTP request headers" },
    { key: "source_label", type: "string", def: "WebBS4: <base_url>", desc: "Override emitted finding source_label" },
  ],
  rest_api: [
    { key: "url", type: "string", def: "-", desc: "Target public HTTPS endpoint URL (HTTP allowed only with DWMON_DEBUG=1)" },
    { key: "records_path", type: "string", def: "-", desc: "Dotted path to the JSON records array" },
    { key: "fields", type: "object", def: "-", desc: "Dotted record paths for domain & username (required) plus password, login_host, source_url, breach_name, victim_hash, external_record_id, occurred_date, discovered_at" },
  ],
  scripted: [
    { key: "version_id", type: "uuid", def: "-", desc: "Approved collector script version ID from Collector scripts" },
  ],
  manual_upload: [
    { key: "(empty)", type: "object", def: "{}", desc: "Manual upload sources use an empty config object" },
  ],
}

const DEFAULT_SCHEMA_REFERENCE = [
  { key: "url", type: "string", def: "-", desc: "Target endpoint URL" },
  { key: "base_url", type: "string", def: "-", desc: "Upstream service base URL" },
]

export function SourcesPage() {
  const { isAdmin, canTriage } = useAuth()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()

  const { data: sources, isLoading, isError, error } = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourceOut[]>("/sources"),
  })

  const nameFilter = searchParams.get("name") ?? ""
  const kindFilter = searchParams.get("kind") ?? ""
  const status = searchParams.get("status")
  const statusFilter = status === "enabled" || status === "disabled" ? status : ""
  const hasFilters = Boolean(nameFilter || kindFilter || statusFilter)
  const sortKey = searchParams.get("sort_by")
  const sortBy = SOURCE_SORT_COLUMNS.find(({ id }) => id === sortKey)?.id ?? "name"
  const descending = searchParams.get("sort_dir") === "desc"
  const sorting = useMemo(() => [{ id: sortBy, desc: descending }], [sortBy, descending])

  const updateListParams = (changes: Record<string, string>) => {
    const next = new URLSearchParams(searchParams)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setSearchParams(next, { replace: true })
  }

  const kindOptions = useMemo(() => {
    const kinds = new Set((sources ?? []).map((source) => source.kind))
    if (kindFilter) kinds.add(kindFilter)
    const options = Array.from(kinds, (value) => ({
      value,
      label: Object.hasOwn(SOURCE_KIND_LABELS, value) ? SOURCE_KIND_LABELS[value] : value,
    }))
    options.sort((a, b) => a.label.localeCompare(b.label))
    return [{ value: "", label: "All kinds" }, ...options]
  }, [sources, kindFilter])

  const filteredSources = useMemo(() => {
    const name = nameFilter.trim().toLowerCase()
    return (sources ?? []).filter((source) =>
      source.name.toLowerCase().includes(name)
      && (!kindFilter || source.kind === kindFilter)
      && (!statusFilter || source.enabled === (statusFilter === "enabled")),
    )
  }, [sources, nameFilter, kindFilter, statusFilter])

  const sourceTable = useReactTable({
    data: filteredSources,
    columns: sourceColumns,
    state: { sorting },
    autoResetPageIndex: false,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const [uploadOpen, setUploadOpen] = useState(false)
  const [scriptsOpen, setScriptsOpen] = useState(false)
  const [newScriptVersion, setNewScriptVersion] = useState<string | null>(null)

  // New source modal state
  const [createOpen, setCreateOpen] = useState(false)
  const [newName, setNewName] = useState("")
  const [newKind, setNewKind] = useState("telegram_channel")
  const [newCron, setNewCron] = useState("0 5 * * *")
  const [newHibpLimit, setNewHibpLimit] = useState<number | null>(null)
  const [newChannel, setNewChannel] = useState("")
  const [newSessionName, setNewSessionName] = useState("")
  const [newBaseUrl, setNewBaseUrl] = useState("")
  const [newItemSelector, setNewItemSelector] = useState("")
  const [newLinesSelector, setNewLinesSelector] = useState("")
  const [newCollectionSchema, setNewCollectionSchema] = useState(() => formatCollectionSchema({}))
  const [createError, setCreateError] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)

  const location = useLocation()
  useEffect(() => {
    const proposal: AssistantDraft | undefined = location.state?.assistantDraft
    if (!proposal || !isAdmin) return
    const { config, name, kind } = proposal
    setNewName(name)
    setNewKind(kind)
    setNewChannel(String(config.channel ?? ""))
    setNewSessionName("")
    setNewBaseUrl(String(config.base_url ?? config.url ?? ""))
    setNewItemSelector(String(config.item_selector ?? ""))
    setNewLinesSelector(String(objectValue(config.fields)?.lines ?? ""))
    setNewCollectionSchema(formatCollectionSchema(config))
    setNewCron("0 5 * * *")
    setNewHibpLimit(null)
    setCreateError(null)
    setCreateOpen(true)
    navigate(location.pathname + location.search, { replace: true, state: null })
  }, [isAdmin, location, navigate])

  // Edit modal state
  const [editing, setEditing] = useState<SourceOut | null>(null)
  const [draft, setDraft] = useState<SourceDraft | null>(null)
  const [jsonText, setJsonText] = useState("")
  const [jsonError, setJsonError] = useState<string | null>(null)
  const [collectionSchema, setCollectionSchema] = useState("")
  const [collectionSchemaError, setCollectionSchemaError] = useState<string | null>(null)
  const [importError, setImportError] = useState<string | null>(null)
  const [editorTab, setEditorTab] = useState<string | null>("form")
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [excludeKeywordsText, setExcludeKeywordsText] = useState("")
  const [showSchemaRef, setShowSchemaRef] = useState(false)
  const [dryRunStages, setDryRunStages] = useState<RunStageOut[]>([])
  const [dryRunSamples, setDryRunSamples] = useState<SampleRow[]>([])
  const [showDryRunPreview, setShowDryRunPreview] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [clearLastRun, setClearLastRun] = useState(false)
  const [resettingCheckpoint, setResettingCheckpoint] = useState(false)
  const scriptVersions = useCollectorScripts(isAdmin && ((createOpen && newKind === "scripted") || editing?.kind === "scripted"))
  const approvedScripts = (scriptVersions.data ?? []).filter((item) => item.status === "approved").map((item) => ({
    value: item.id, label: `${item.name} · ${item.sha256.slice(0, 12)}`,
  }))
  const { data: tgSessions } = useQuery({
    queryKey: ["telegram-sessions"],
    queryFn: () => apiFetch<TelegramSessionOut[]>("/telegram-sessions"),
    enabled: isAdmin && ((createOpen && newKind === "telegram_channel") || editing?.kind === "telegram_channel"),
  })
  const tgSessionOptions = useMemo(() => {
    const names = new Set((tgSessions ?? []).map((s) => s.name))
    const current = typeof draft?.config?.session_name === "string" ? draft.config.session_name.trim() : ""
    if (current && current !== "auto") names.add(current)
    return [
      { value: "", label: "Auto (any free session)" },
      ...Array.from(names).map((name) => ({ value: name, label: name })),
    ]
  }, [tgSessions, draft?.config?.session_name])

  const openEditor = (src: SourceOut) => {
    const initial: SourceDraft = {
      enabled: src.enabled,
      cron_expr: src.cron_expr,
      catch_up: src.catch_up,
      hibp_daily_limit: src.hibp_daily_limit ?? undefined,
      config: src.config ?? {},
    }
    setEditing(src)
    setDraft(initial)
    setJsonText(JSON.stringify(initial, null, 2))
    setJsonError(null)
    setCollectionSchema(formatCollectionSchema(initial.config))
    setCollectionSchemaError(null)
    setImportError(null)
    setEditorTab("form")
    setStatusMsg(null)
    const rawKeywords = src.config?.exclude_filename_keywords
    setExcludeKeywordsText(Array.isArray(rawKeywords) ? rawKeywords.map(String).join(", ") : "")
    setShowSchemaRef(false)
    setDryRunStages([])
    setDryRunSamples([])
    setShowDryRunPreview(false)
    setClearLastRun(false)
    setResettingCheckpoint(false)
  }

  const updateDraft = (patch: Partial<SourceDraft>) => {
    if (!draft) return
    const next = { ...draft, ...patch }
    setDraft(next)
    setJsonText(JSON.stringify(next, null, 2))
    setJsonError(null)
  }

  const handleJsonChange = (val: string) => {
    setJsonText(val)
    if (!draft) return
    try {
      const parsed = JSON.parse(val) as Record<string, unknown>
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setJsonError("JSON root must be an object")
        return
      }
      const unknown = Object.keys(parsed).find((key) => !Object.hasOwn(draft, key))
      if (unknown !== undefined) {
        setJsonError(`Unknown source setting: ${unknown}`)
        return
      }
      const nextConfig =
        parsed.config && typeof parsed.config === "object" && !Array.isArray(parsed.config)
          ? (parsed.config as Record<string, unknown>)
          : draft.config
      if (
        nextConfig.exclude_filename_keywords !== undefined &&
        (!Array.isArray(nextConfig.exclude_filename_keywords) ||
          !nextConfig.exclude_filename_keywords.every((x) => typeof x === "string"))
      ) {
        setJsonError("config.exclude_filename_keywords must be an array of strings")
        return
      }
      const hibpLimit = parsed.hibp_daily_limit
      if (hibpLimit !== undefined && hibpLimit !== null &&
          (typeof hibpLimit !== "number" || !Number.isSafeInteger(hibpLimit) || hibpLimit < 1)) {
        setJsonError("hibp_daily_limit must be a positive integer or null")
        return
      }
      setDraft({
        enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : draft.enabled,
        cron_expr: typeof parsed.cron_expr === "string" ? parsed.cron_expr : draft.cron_expr,
        catch_up: typeof parsed.catch_up === "boolean" ? parsed.catch_up : draft.catch_up,
        hibp_daily_limit: hibpLimit === undefined ? draft.hibp_daily_limit : hibpLimit,
        config: nextConfig,
      })
      setCollectionSchema(formatCollectionSchema(nextConfig))
      setCollectionSchemaError(null)
      if (Array.isArray(nextConfig.exclude_filename_keywords)) {
        setExcludeKeywordsText(nextConfig.exclude_filename_keywords.map(String).join(", "))
      } else {
        setExcludeKeywordsText("")
      }
      setJsonError(null)
    } catch {
      setJsonError("Invalid JSON syntax")
    }
  }

  const updateCollectionSchema = (value: string) => {
    setCollectionSchema(value)
    if (!draft) return
    try {
      const schema = parseCollectionSchema(value)
      updateDraft({ config: { ...draft.config, ...schema } })
      setCollectionSchemaError(null)
    } catch (err) {
      setCollectionSchemaError(err instanceof SyntaxError ? "Invalid JSON syntax" : "Enter a records path and map domain and username")
    }
  }

  const importScraperConfig = async (file: File) => {
    setImportError(null)
    try {
      const config = objectValue(JSON.parse(await file.text()))
      const fields = objectValue(config?.fields)
      if (!config || typeof config.base_url !== "string" || !config.base_url.trim() ||
        typeof config.item_selector !== "string" || !config.item_selector.trim() || !fields ||
        Object.values(fields).some((selector) => typeof selector !== "string" || !selector.trim()) ||
        !(fields.lines || (fields.domain && fields.username))) {
        setImportError("Expected a Web HTML config with base_url, item_selector, and CSS field selectors")
        return
      }
      updateDraft({ config })
    } catch {
      setImportError("Could not read the scraper config as JSON")
    }
  }

  const nextCronRuns = useMemo(
    () => (draft ? getNextCronRuns(draft.cron_expr, 5, new Date()) : []),
    [draft],
  )
  const cooldown = editing?.quota_state?.circuit_open_until
  const cooldownUntil = typeof cooldown === "string" ? new Date(cooldown) : null

  const handleCreateSource = async () => {
    setCreating(true)
    setCreateError(null)
    try {
      let config: Record<string, unknown> = {}
      if (newKind === "telegram_channel") {
        config = {
          channel: newChannel.trim(),
          lookback_days: 14,
          max_gb: 4,
          max_run_minutes: 30,
          ...(newSessionName ? { session_name: newSessionName } : {}),
        }
      } else if (newKind === "web_bs4") {
        config = {
          base_url: newBaseUrl.trim(),
          item_selector: newItemSelector.trim(),
          fields: { lines: newLinesSelector.trim() },
        }
      } else if (newKind === "rest_api") {
        config = { url: newBaseUrl.trim(), ...parseCollectionSchema(newCollectionSchema) }
      } else if (newKind === "scripted") {
        config = { version_id: newScriptVersion }
      }
      await apiFetch<SourceOut>("/sources", {
        method: "POST",
        body: JSON.stringify({
          name: newName.trim(),
          kind: newKind,
          enabled: newKind !== "scripted",
          cron_expr: newCron.trim(),
          catch_up: true,
          hibp_daily_limit: newHibpLimit ?? undefined,
          config,
        }),
      })
      await queryClient.invalidateQueries({ queryKey: ["sources"] })
      setCreateOpen(false)
      setNewName("")
      setNewHibpLimit(null)
      setNewScriptVersion(null)
      setNewChannel("")
      setNewSessionName("")
      setNewBaseUrl("")
      setNewItemSelector("")
      setNewLinesSelector("")
      setNewCollectionSchema(formatCollectionSchema({}))
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Failed to create source")
    } finally {
      setCreating(false)
    }
  }

  const handleDryRun = async () => {
    if (!editing) return
    setTesting(true)
    setStatusMsg(null)
    try {
      const res = await apiFetch<PipelineRunOut>(`/sources/${editing.id}/test`, { method: "POST" })
      let stages: RunStageOut[] = []
      try {
        stages = await apiFetch<RunStageOut[]>(`/runs/${res.id}/stages`)
      } catch {
        stages = []
      }
      const rawSample = res.metrics?.sample
      const samples = Array.isArray(rawSample) ? (rawSample as SampleRow[]) : []
      setDryRunStages(stages)
      setDryRunSamples(samples)
      setShowDryRunPreview(true)
      setStatusMsg(`Dry run ${res.status} (${JSON.stringify(res.metrics ?? {})})`)
    } catch (err) {
      setStatusMsg(`Dry run failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setTesting(false)
    }
  }

  const handleSave = async () => {
    if (!editing || !draft || jsonError || collectionSchemaError) return
    setSaving(true)
    setStatusMsg(null)
    try {
      await apiFetch<SourceOut>(`/sources/${editing.id}`, {
        method: "PATCH",
        body: JSON.stringify(draft),
      })
      await queryClient.invalidateQueries({ queryKey: ["sources"] })
      setStatusMsg("Saved")
    } catch (err) {
      setStatusMsg(`Save failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setSaving(false)
    }
  }

  const handleResetCheckpoint = async () => {
    if (!editing) return
    setResettingCheckpoint(true)
    setStatusMsg(null)
    try {
      const updated = await apiFetch<SourceOut>(`/sources/${editing.id}/reset-checkpoint`, {
        method: "POST",
        body: JSON.stringify({ clear_last_run: clearLastRun }),
      })
      setEditing(updated)
      setClearLastRun(false)
      await queryClient.invalidateQueries({ queryKey: ["sources"] })
      setStatusMsg(clearLastRun ? "Checkpoint reset (seen items and last_run cleared)" : "Seen items cleared")
    } catch (err) {
      setStatusMsg(`Reset failed: ${err instanceof Error ? err.message : "error"}`)
    } finally {
      setResettingCheckpoint(false)
    }
  }

  const checkpoint = editing?.checkpoint
  const seenCount =
    (Array.isArray(checkpoint?.seen) ? checkpoint.seen.length : 0) +
    (Array.isArray(checkpoint?.seen_ids) ? checkpoint.seen_ids.length : 0)
  const lastRunText =
    typeof checkpoint?.last_run === "string" && checkpoint.last_run.trim() ? checkpoint.last_run : "—"

  const handleTriggerRun = async (id: string) => {
    const res = await apiFetch<PipelineRunOut>(`/sources/${id}/run`, { method: "POST" })
    await queryClient.invalidateQueries({ queryKey: ["runs"] })
    navigate(`/runs/${res.id}`)
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Title order={2} style={{ fontSize: 18 }}>
          Sources
        </Title>
        <Group gap="xs">
          {canTriage && (
            <Button size="xs" variant="default" leftSection={<Upload size={13} />} onClick={() => setUploadOpen(true)}>
              Upload OathNet HTML
            </Button>
          )}
          {isAdmin && (
            <>
              <Button size="xs" variant="default" onClick={() => setScriptsOpen(true)}>Collector scripts</Button>
              <Button size="xs" color="cyan" leftSection={<Plus size={13} />} onClick={() => setCreateOpen(true)}>
                New source
              </Button>
            </>
          )}
        </Group>
      </Group>

      <Group gap="xs" align="flex-end" wrap="wrap" className="dw-panel" p="xs">
        <TextInput
          label="Source name"
          placeholder="Filter by name"
          size="xs"
          w={200}
          value={nameFilter}
          onChange={(e) => updateListParams({ name: e.currentTarget.value })}
        />
        <NativeSelect
          label="Kind"
          size="xs"
          w={165}
          data={kindOptions}
          value={kindFilter}
          onChange={(e) => updateListParams({ kind: e.currentTarget.value })}
        />
        <NativeSelect
          label="Status"
          size="xs"
          w={125}
          data={SOURCE_STATUS_OPTIONS}
          value={statusFilter}
          onChange={(e) => updateListParams({ status: e.currentTarget.value })}
        />
        {hasFilters && (
          <Button size="xs" variant="subtle" onClick={() => updateListParams({ name: "", kind: "", status: "" })}>
            Clear filters
          </Button>
        )}
      </Group>

      {isError && <QueryErrorAlert error={error} label="Could not load sources" />}

      <div className="dw-table-wrap">
        <table className="dw-table">
          <thead>
            <tr>
              {SOURCE_SORT_COLUMNS.map(({ id, label }) => {
                const active = sortBy === id
                const SortIcon = active ? (descending ? ChevronDown : ChevronUp) : ChevronsUpDown
                return (
                  <th key={id} scope="col" aria-sort={active ? (descending ? "descending" : "ascending") : undefined}>
                    <UnstyledButton
                      type="button"
                      title={id === "cron_expr" ? "Sort by cron expression" : undefined}
                      style={{
                        display: "inline-flex", alignItems: "center", gap: 4,
                        font: "inherit", letterSpacing: "inherit", textTransform: "inherit",
                      }}
                      onClick={() => updateListParams({
                        sort_by: id === "name" ? "" : id,
                        sort_dir: active && !descending ? "desc" : "",
                      })}
                    >
                      {label}
                      <SortIcon size={12} aria-hidden="true" />
                    </UnstyledButton>
                  </th>
                )
              })}
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {sourceTable.getRowModel().rows.map(({ original: src }) => (
              <tr key={src.id}>
                <td className="dw-mono" style={{ fontWeight: 600 }}>
                  {src.name}
                </td>
                <td className="dw-mono">{src.kind === "secretline" ? "secretline (retired)" : src.kind}</td>
                <td className="dw-mono">{src.cron_expr}</td>
                <td>
                  <StatusPill status={src.enabled ? "enabled" : "disabled"} />
                </td>
                <td>
                  <Group gap="xs" wrap="nowrap">
                    {isAdmin && (
                      <>
                        <Button
                          size="compact-xs"
                          variant="default"
                          aria-label={`Edit ${src.name}`}
                          disabled={src.kind === "secretline"}
                          onClick={() => openEditor(src)}
                        >
                          Edit
                        </Button>
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          leftSection={<Play size={11} />}
                          disabled={!RUNNABLE_SOURCE_KINDS.has(src.kind)}
                          onClick={() => void handleTriggerRun(src.id)}
                        >
                          Run
                        </Button>
                      </>
                    )}
                  </Group>
                </td>
              </tr>
            ))}
            {!isLoading && !isError && filteredSources.length === 0 && (
              <tr>
                <td colSpan={5} style={{ color: "var(--dw-text-muted)" }}>
                  {hasFilters ? "No sources match your filters." : "No sources configured."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {isAdmin && <CollectorScriptsModal opened={scriptsOpen} onClose={() => setScriptsOpen(false)} />}
      <Modal opened={createOpen} onClose={() => setCreateOpen(false)} title="New source" size="md">
        <Stack gap="sm">
          <TextInput label="Name" value={newName} onChange={(e) => setNewName(e.currentTarget.value)} />
          <NativeSelect
            label="Source kind"
            value={newKind}
            data={CREATE_SOURCE_KINDS.map((k) => ({
              value: k,
              label: SOURCE_KIND_LABELS[k] ?? k,
            }))}
            onChange={(e) => setNewKind(e.currentTarget.value)}
          />

          {newKind === "telegram_channel" && (
            <>
              <TextInput
                label="Channel"
                placeholder="@channel_or_id"
                value={newChannel}
                onChange={(e) => setNewChannel(e.currentTarget.value)}
              />
              <NativeSelect
                label="Telegram session"
                value={newSessionName}
                data={tgSessionOptions}
                onChange={(e) => setNewSessionName(e.currentTarget.value)}
              />
            </>
          )}

          {newKind === "web_bs4" && (
            <>
              <TextInput
                label="Target URL"
                placeholder="https://example.invalid/source"
                value={newBaseUrl}
                onChange={(e) => setNewBaseUrl(e.currentTarget.value)}
              />
              <Group grow>
                <TextInput
                  label="Item selector"
                  placeholder=".record"
                  value={newItemSelector}
                  onChange={(e) => setNewItemSelector(e.currentTarget.value)}
                />
                <TextInput
                  label="Lines selector"
                  placeholder="pre"
                  value={newLinesSelector}
                  onChange={(e) => setNewLinesSelector(e.currentTarget.value)}
                />
              </Group>
            </>
          )}

          {newKind === "rest_api" && (
            <>
              <TextInput
                label="Target URL"
                placeholder="https://api.example.invalid"
                value={newBaseUrl}
                onChange={(e) => setNewBaseUrl(e.currentTarget.value)}
              />
              <Textarea
                label="Collection schema"
                value={newCollectionSchema}
                onChange={(e) => setNewCollectionSchema(e.currentTarget.value)}
                className="dw-mono"
                autosize
                minRows={5}
                maxRows={14}
              />
            </>
          )}
          {newKind === "scripted" && (
            <Select label="Approved script version" data={approvedScripts} value={newScriptVersion} onChange={setNewScriptVersion} />
          )}

          <TextInput
            label="Schedule (cron)"
            className="dw-mono"
            value={newCron}
            onChange={(e) => setNewCron(e.currentTarget.value)}
          />
          <NumberInput
            label="HIBP daily lookup limit"
            description="Leave blank for unlimited lookups. Resets at 00:00 UTC."
            min={1}
            max={Number.MAX_SAFE_INTEGER}
            clampBehavior="strict"
            allowDecimal={false}
            value={newHibpLimit ?? ""}
            onChange={(value) => setNewHibpLimit(typeof value === "number" ? value : null)}
          />

          {createError && (
            <Text size="xs" c="red" role="alert">
              {createError}
            </Text>
          )}

          <Group justify="flex-end">
            <Button variant="default" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button color="cyan" loading={creating} disabled={!newName.trim() || (newKind === "scripted" && !newScriptVersion)} onClick={() => void handleCreateSource()}>
              Create source
            </Button>
          </Group>
        </Stack>
      </Modal>

      <Modal
        opened={Boolean(editing && draft)}
        onClose={() => setEditing(null)}
        title={editing ? `Edit ${editing.name}` : "Edit source"}
        size="lg"
      >
        {editing && draft && (
          <Stack gap="md">
            <Tabs value={editorTab} onChange={setEditorTab} color="cyan">
              <Tabs.List>
                <Tabs.Tab value="form">Form</Tabs.Tab>
                <Tabs.Tab value="json">JSON</Tabs.Tab>
              </Tabs.List>

              <Tabs.Panel value="form" pt="sm">
                <Stack gap="sm">
                  <TextInput
                    label="Schedule (cron)"
                    className="dw-mono"
                    value={draft.cron_expr}
                    onChange={(e) => updateDraft({ cron_expr: e.currentTarget.value })}
                  />
                  <NumberInput
                    label="HIBP daily lookup limit"
                    description="Leave blank for unlimited lookups. Resets at 00:00 UTC."
                    min={1}
                    max={Number.MAX_SAFE_INTEGER}
                    clampBehavior="strict"
                    allowDecimal={false}
                    value={draft.hibp_daily_limit ?? ""}
                    onChange={(value) => updateDraft({ hibp_daily_limit: typeof value === "number" ? value : null })}
                  />
                  {cooldownUntil && cooldownUntil.getTime() > Date.now() && (
                    <Text size="xs" c="dimmed">HIBP paused until {cooldownUntil.toLocaleString()}.</Text>
                  )}
                  <Box component="section" aria-label="Next 5 runs" className="dw-panel" p="xs">
                    <Text size="xs" fw={600} mb={4}>
                      Next 5 runs (UTC)
                    </Text>
                    {nextCronRuns.length > 0 ? (
                      <Stack gap={2}>
                        {nextCronRuns.map((dt) => (
                          <time key={dt.toISOString()} dateTime={dt.toISOString()} className="dw-mono" style={{ fontSize: 11.5 }}>
                            {dt.toISOString()}
                          </time>
                        ))}
                      </Stack>
                    ) : (
                      <Text size="xs" c="dimmed">
                        Invalid cron expression
                      </Text>
                    )}
                  </Box>
                  {editing.kind === "scripted" && (
                    <Select
                      label="Approved script version"
                      placeholder="Select an approved script version"
                      data={approvedScripts}
                      value={typeof draft.config.version_id === "string" ? draft.config.version_id : null}
                      onChange={(value) => { if (value) updateDraft({ config: { version_id: value } }) }}
                    />
                  )}
                  {editing.kind === "telegram_channel" && (
                    <Group grow>
                      <TextInput
                        label="Channel"
                        className="dw-mono"
                        value={typeof draft.config.channel === "string" ? draft.config.channel : ""}
                        onChange={(e) =>
                          updateDraft({ config: { ...draft.config, channel: e.currentTarget.value } })
                        }
                      />
                      <NativeSelect
                        label="Telegram session"
                        value={
                          typeof draft.config.session_name === "string" && draft.config.session_name !== "auto"
                            ? draft.config.session_name
                            : ""
                        }
                        data={tgSessionOptions}
                        onChange={(e) => {
                          const val = e.currentTarget.value
                          const nextConfig = { ...draft.config }
                          if (val) {
                            nextConfig.session_name = val
                          } else {
                            delete nextConfig.session_name
                          }
                          updateDraft({ config: nextConfig })
                        }}
                      />
                    </Group>
                  )}
                  {(editing.kind === "web_bs4" || editing.kind === "rest_api") && (
                    <TextInput
                      label="Target URL"
                      value={String(draft.config[editing.kind === "rest_api" ? "url" : "base_url"] ?? "")}
                      onChange={(e) => updateDraft({ config: {
                        ...draft.config, [editing.kind === "rest_api" ? "url" : "base_url"]: e.currentTarget.value,
                      } })}
                    />
                  )}
                  {editing.kind === "telegram_channel" && (
                    <Group grow>
                      <TextInput
                        label="Lookback (days)"
                        type="number"
                        min={1}
                        max={365}
                        step="1"
                        placeholder="14"
                        value={
                          draft.config.lookback_days !== undefined && draft.config.lookback_days !== null
                            ? String(draft.config.lookback_days)
                            : ""
                        }
                        onChange={(e) => {
                          const raw = e.currentTarget.value.trim()
                          const nextConfig = { ...draft.config }
                          if (!raw) {
                            delete nextConfig.lookback_days
                          } else {
                            const num = Number(raw)
                            if (Number.isFinite(num) && num > 0 && num <= 365) {
                              nextConfig.lookback_days = num
                            }
                          }
                          updateDraft({ config: nextConfig })
                        }}
                      />
                      <NumberInput
                        label="Max file size (GB)"
                        min={0.1}
                        step={0.5}
                        decimalScale={2}
                        clampBehavior="blur"
                        value={
                          typeof draft.config.max_gb === "number" && Number.isFinite(draft.config.max_gb)
                            ? draft.config.max_gb
                            : ""
                        }
                        onChange={(value) => {
                          const nextConfig = { ...draft.config }
                          if (value === "") {
                            delete nextConfig.max_gb
                          } else if (typeof value === "number" && Number.isFinite(value) && value > 0) {
                            nextConfig.max_gb = value
                          }
                          updateDraft({ config: nextConfig })
                        }}
                      />
                      <TextInput
                        label="Max run minutes"
                        type="number"
                        min={0}
                        step="5"
                        placeholder="0 (unlimited)"
                        value={
                          draft.config.max_run_minutes !== undefined && draft.config.max_run_minutes !== null
                            ? String(draft.config.max_run_minutes)
                            : ""
                        }
                        onChange={(e) => {
                          const raw = e.currentTarget.value.trim()
                          const nextConfig = { ...draft.config }
                          if (!raw) {
                            delete nextConfig.max_run_minutes
                          } else {
                            const num = Number(raw)
                            if (Number.isFinite(num) && num >= 0) {
                              nextConfig.max_run_minutes = num
                            }
                          }
                          updateDraft({ config: nextConfig })
                        }}
                      />
                      <TextInput
                        label="Exclude filename keywords"
                        placeholder="cookies, token, cards"
                        value={excludeKeywordsText}
                        onChange={(e) => {
                          const raw = e.currentTarget.value
                          setExcludeKeywordsText(raw)
                          const keywords = raw
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean)
                          const nextConfig = { ...draft.config }
                          if (keywords.length > 0) {
                            nextConfig.exclude_filename_keywords = keywords
                          } else {
                            delete nextConfig.exclude_filename_keywords
                          }
                          updateDraft({ config: nextConfig })
                        }}
                      />
                    </Group>
                  )}
                  {editing.kind === "web_bs4" && (
                    <>
                      <Group grow>
                        <TextInput
                          label="Item selector"
                          value={String(draft.config.item_selector ?? "")}
                          onChange={(e) => updateDraft({ config: { ...draft.config, item_selector: e.currentTarget.value } })}
                        />
                        <TextInput
                          label="Lines selector"
                          value={String(objectValue(draft.config.fields)?.lines ?? "")}
                          onChange={(e) => updateDraft({ config: {
                            ...draft.config, fields: { ...objectValue(draft.config.fields), lines: e.currentTarget.value },
                          } })}
                        />
                      </Group>
                      <label>
                        <Text component="span" size="sm" fw={500} display="block">Import scraper config</Text>
                        <input
                          type="file"
                          accept=".json,application/json"
                          onChange={(e) => {
                            const file = e.currentTarget.files?.[0]
                            e.currentTarget.value = ""
                            if (file) void importScraperConfig(file)
                          }}
                        />
                      </label>
                      {importError && <Text size="xs" c="red" role="alert">{importError}</Text>}
                    </>
                  )}
                  {editing.kind === "rest_api" && (
                    <Textarea
                      label="Collection schema"
                      value={collectionSchema}
                      onChange={(e) => updateCollectionSchema(e.currentTarget.value)}
                      error={collectionSchemaError}
                      className="dw-mono"
                      autosize
                      minRows={5}
                      maxRows={14}
                    />
                  )}
                  <Group>
                    <Switch
                      label="Enabled"
                      checked={draft.enabled}
                      onChange={(e) => updateDraft({ enabled: e.currentTarget.checked })}
                    />
                    <Switch
                      label="Catch-up missed runs"
                      checked={draft.catch_up}
                      onChange={(e) => updateDraft({ catch_up: e.currentTarget.checked })}
                    />
                  </Group>
                  <Box className="dw-panel" p="xs">
                    <Stack gap={6}>
                      <Group justify="space-between" wrap="wrap">
                        <Text size="xs" fw={600}>
                          Checkpoint
                        </Text>
                        <Text size="xs" c="dimmed" className="dw-mono">
                          Seen items: {seenCount} · Last run: {lastRunText}
                        </Text>
                      </Group>
                      <Group justify="space-between" wrap="wrap" align="center">
                        <Checkbox
                          size="xs"
                          label="Also reset last_run"
                          checked={clearLastRun}
                          onChange={(e) => setClearLastRun(e.currentTarget.checked)}
                        />
                        <Button
                          size="compact-xs"
                          variant="default"
                          loading={resettingCheckpoint}
                          onClick={() => void handleResetCheckpoint()}
                        >
                          Reset seen
                        </Button>
                      </Group>
                    </Stack>
                  </Box>
                </Stack>
              </Tabs.Panel>

              <Tabs.Panel value="json" pt="sm">
                <Textarea
                  aria-label="Source JSON"
                  minRows={10}
                  autosize
                  styles={{ input: { fontFamily: "ui-monospace, monospace", fontSize: 12 } }}
                  value={jsonText}
                  onChange={(e) => handleJsonChange(e.currentTarget.value)}
                  error={jsonError}
                />
              </Tabs.Panel>
            </Tabs>

            {statusMsg && (
              <Box role="status" className="dw-panel" p="xs">
                <Text size="xs" className="dw-mono">
                  {statusMsg}
                </Text>
              </Box>
            )}

            {showDryRunPreview && (
              <Box component="section" aria-label="Dry-run preview" className="dw-panel" p="xs">
                <Stack gap="xs">
                  <Text size="xs" fw={600}>
                    Dry-run stages
                  </Text>
                  <table className="dw-table" aria-label="Dry-run stages">
                    <thead>
                      <tr>
                        <th>Stage</th>
                        <th>Status</th>
                        <th>Excerpt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dryRunStages.map((st) => (
                        <tr key={st.id}>
                          <td className="dw-mono">{st.stage}</td>
                          <td>
                            <StatusPill status={st.status} />
                          </td>
                          <td className="dw-mono">{st.log_excerpt ?? ""}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>

                  <Text size="xs" fw={600} mt={4}>
                    Redacted samples
                  </Text>
                  <table className="dw-table" aria-label="Redacted samples">
                    <thead>
                      <tr>
                        <th>Domain</th>
                        <th>Username</th>
                        <th>Password (masked)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dryRunSamples.map((s, idx) => (
                        <tr key={`${s.domain}-${s.username}-${idx}`}>
                          <td className="dw-mono">{s.domain}</td>
                          <td className="dw-mono">{s.username}</td>
                          <td className="dw-mono">{s.password_masked}</td>
                        </tr>
                      ))}
                      {dryRunSamples.length === 0 && (
                        <tr>
                          <td colSpan={3} style={{ color: "var(--dw-text-muted)" }}>
                            No sample rows emitted.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </Stack>
              </Box>
            )}

            {showSchemaRef && (
              <Box
                component="section"
                aria-label="Config schema reference"
                className="dw-panel"
                p="xs"
                style={{ overflowX: "auto" }}
              >
                <Text size="xs" fw={600} mb={6}>
                  Config schema ({SOURCE_KIND_LABELS[editing.kind] ?? editing.kind})
                </Text>
                <table className="dw-table" style={{ tableLayout: "fixed", width: "100%" }}>
                  <colgroup>
                    <col style={{ width: "30%" }} />
                    <col style={{ width: "14%" }} />
                    <col style={{ width: "16%" }} />
                    <col style={{ width: "40%" }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Key</th>
                      <th>Type</th>
                      <th>Default</th>
                      <th>Description</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(SCHEMA_REFERENCE_BY_KIND[editing.kind] ?? DEFAULT_SCHEMA_REFERENCE).map((row) => {
                      const wrapCell = {
                        whiteSpace: "normal" as const,
                        height: "auto",
                        padding: "6px 8px",
                        verticalAlign: "top" as const,
                        overflowWrap: "anywhere" as const,
                        maxWidth: "none",
                        lineHeight: 1.35,
                      }
                      return (
                        <tr key={row.key} style={{ height: "auto" }}>
                          <td className="dw-mono" style={wrapCell}>
                            {row.key}
                          </td>
                          <td className="dw-mono" style={wrapCell}>
                            {row.type}
                          </td>
                          <td className="dw-mono" style={wrapCell}>
                            {row.def}
                          </td>
                          <td style={wrapCell}>{row.desc}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </Box>
            )}

            <Group justify="space-between">
              <Group gap="xs">
                <Button
                  variant="default"
                  onClick={() => void handleDryRun()}
                  disabled={!RUNNABLE_SOURCE_KINDS.has(editing.kind)}
                  loading={testing}
                >
                  Dry run
                </Button>
                <Button variant="subtle" onClick={() => setShowSchemaRef((v) => !v)}>
                  Schema reference
                </Button>
              </Group>
              <Group gap="xs">
                <Button variant="subtle" onClick={() => setEditing(null)}>
                  Close
                </Button>
                <Button color="cyan" onClick={() => void handleSave()} loading={saving} disabled={Boolean(jsonError || collectionSchemaError)}>
                  Save
                </Button>
              </Group>
            </Group>
          </Stack>
        )}
      </Modal>

      <OathnetUploadModal
        opened={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onUploaded={(runId) => {
          void queryClient.invalidateQueries({ queryKey: ["sources"] })
          navigate(`/runs/${runId}`)
        }}
      />
    </Stack>
  )
}
