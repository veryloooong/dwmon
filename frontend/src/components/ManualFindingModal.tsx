import { useMemo, useState } from "react"
import {
  Alert,
  Button,
  Group,
  Modal,
  PasswordInput,
  Stack,
  Tabs,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core"

import { createManualFindings } from "../api/client"
import type { ManualFindingItemIn, ManualFindingsCreateOut } from "../api/types"

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/

function parseCsvRow(line: string, delimiter: "," | "\t"): string[] {
  if (delimiter === "\t") {
    return line.split("\t").map((cell) => cell.trim())
  }
  const fields: string[] = []
  let current = ""
  let inQuotes = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"'
        i += 1
      } else if (ch === '"') {
        inQuotes = false
      } else {
        current += ch
      }
    } else if (ch === '"') {
      inQuotes = true
    } else if (ch === ",") {
      fields.push(current.trim())
      current = ""
    } else {
      current += ch
    }
  }
  fields.push(current.trim())
  return fields
}

export function parseManualBulkLines(
  raw: string,
  defaultSourceLabel = "Manual entry",
): ManualFindingItemIn[] {
  const items: ManualFindingItemIn[] = []
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    const delimiter: "," | "\t" = line.includes("\t") ? "\t" : ","
    const cols = parseCsvRow(line, delimiter)
    const domain = cols[0] ?? ""
    const username = cols[1] ?? ""
    if (!domain || !username) continue
    if (
      items.length === 0 &&
      domain.toLowerCase() === "domain" &&
      username.toLowerCase() === "username"
    ) {
      continue
    }
    const password = cols[2] ?? ""
    const rawDate = (cols[3] ?? "").trim()
    const occurred_date = rawDate && DATE_RE.test(rawDate) ? rawDate : null
    const source_label = (cols[4] ?? "").trim() || defaultSourceLabel
    items.push({ domain, username, password, occurred_date, source_label })
  }
  return items
}

interface ManualFindingModalProps {
  opened: boolean
  onClose: () => void
  onCreated: () => void
  onSubmit?: (items: ManualFindingItemIn[]) => Promise<ManualFindingsCreateOut>
}

function formatSummary(res: ManualFindingsCreateOut): string {
  const parts = [`${res.created_count} created`]
  if (res.duplicate_count > 0) {
    parts.push(`${res.duplicate_count} duplicate${res.duplicate_count === 1 ? "" : "s"}`)
  }
  if (res.rejected_count > 0) {
    parts.push(`${res.rejected_count} rejected`)
  }
  return parts.join(", ")
}

export function ManualFindingModal({
  opened,
  onClose,
  onCreated,
  onSubmit = createManualFindings,
}: ManualFindingModalProps) {
  const [tab, setTab] = useState<string | null>("single")
  const [domain, setDomain] = useState("")
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [sourceLabel, setSourceLabel] = useState("Manual entry")
  const [occurredDate, setOccurredDate] = useState("")
  const [breachName, setBreachName] = useState("")
  const [adminNotes, setAdminNotes] = useState("")

  const [bulkText, setBulkText] = useState("")
  const [bulkSourceLabel, setBulkSourceLabel] = useState("Manual entry")

  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [summary, setSummary] = useState<string | null>(null)

  const parsedBulk = useMemo(
    () => parseManualBulkLines(bulkText, bulkSourceLabel.trim() || "Manual entry"),
    [bulkText, bulkSourceLabel],
  )

  const resetSingle = () => {
    setDomain("")
    setUsername("")
    setPassword("")
    setOccurredDate("")
    setBreachName("")
    setAdminNotes("")
  }

  const handleSingleSubmit = async (closeAfter: boolean) => {
    if (!domain.trim() || !username.trim()) return
    setSubmitting(true)
    setError(null)
    setSummary(null)
    try {
      const res = await onSubmit([
        {
          domain: domain.trim(),
          username: username.trim(),
          password,
          source_label: sourceLabel.trim() || "Manual entry",
          occurred_date: occurredDate.trim() || null,
          breach_name: breachName.trim() || null,
          admin_notes: adminNotes.trim() || null,
        },
      ])
      onCreated()
      resetSingle()
      if (closeAfter) {
        onClose()
      } else {
        setSummary(formatSummary(res))
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add finding")
    } finally {
      setSubmitting(false)
    }
  }

  const handleBulkSubmit = async () => {
    if (parsedBulk.length === 0) return
    setSubmitting(true)
    setError(null)
    setSummary(null)
    try {
      const res = await onSubmit(parsedBulk)
      onCreated()
      setBulkText("")
      setSummary(formatSummary(res))
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add findings")
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal opened={opened} onClose={onClose} title="Add finding manually" size="lg">
      <Stack gap="sm">
        <Text size="xs" c="dimmed">
          Auto-classifies identity/severity, encrypts passwords at rest, and runs HIBP k-anonymity lookup for plaintexts. No webhooks or external streams are triggered.
        </Text>

        {summary && (
          <Alert color="teal" variant="light" py="xs">
            <Text size="xs">{summary}</Text>
          </Alert>
        )}
        {error && (
          <Alert color="red" variant="light" py="xs" role="alert">
            <Text size="xs">{error}</Text>
          </Alert>
        )}

        <Tabs value={tab} onChange={setTab}>
          <Tabs.List mb="sm">
            <Tabs.Tab value="single">Single entry</Tabs.Tab>
            <Tabs.Tab value="bulk">Bulk paste</Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="single">
            <Stack gap="xs">
              <TextInput
                label="Domain / URL"
                placeholder="sso.example.com or https://sso.example.com/login"
                required
                value={domain}
                onChange={(e) => setDomain(e.currentTarget.value)}
                classNames={{ input: "dw-mono" }}
              />
              <TextInput
                label="Username"
                placeholder="user@company.com"
                required
                value={username}
                onChange={(e) => setUsername(e.currentTarget.value)}
                classNames={{ input: "dw-mono" }}
              />
              <PasswordInput
                label="Password"
                placeholder="Leave blank if no password"
                value={password}
                onChange={(e) => setPassword(e.currentTarget.value)}
                classNames={{ innerInput: "dw-mono" }}
              />
              <Group grow>
                <TextInput
                  label="Source label"
                  placeholder="Manual entry"
                  value={sourceLabel}
                  onChange={(e) => setSourceLabel(e.currentTarget.value)}
                />
                <TextInput
                  label="Occurred date"
                  type="date"
                  value={occurredDate}
                  onChange={(e) => setOccurredDate(e.currentTarget.value)}
                />
              </Group>
              <TextInput
                label="Breach name"
                placeholder="Optional (e.g. imgur.com)"
                value={breachName}
                onChange={(e) => setBreachName(e.currentTarget.value)}
              />
              <Textarea
                label="Analyst notes"
                placeholder="Optional triage or provenance note"
                minRows={2}
                value={adminNotes}
                onChange={(e) => setAdminNotes(e.currentTarget.value)}
              />
              <Group justify="flex-end" mt="xs">
                <Button variant="default" onClick={onClose}>
                  Cancel
                </Button>
                <Button
                  variant="light"
                  loading={submitting}
                  disabled={!domain.trim() || !username.trim()}
                  onClick={() => void handleSingleSubmit(false)}
                >
                  Save
                </Button>
                <Button
                  loading={submitting}
                  disabled={!domain.trim() || !username.trim()}
                  onClick={() => void handleSingleSubmit(true)}
                >
                  Save & close
                </Button>
              </Group>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="bulk">
            <Stack gap="xs">
              <TextInput
                label="Default source label"
                value={bulkSourceLabel}
                onChange={(e) => setBulkSourceLabel(e.currentTarget.value)}
              />
              <Textarea
                label="Rows (CSV or TSV)"
                description="Columns: domain,username,password,occurred_date,source_label (up to 200 rows)"
                placeholder={"imgur.com,user@company.com,Plaintext99,2013-09-01,OathNet: credential leak"}
                minRows={6}
                value={bulkText}
                onChange={(e) => setBulkText(e.currentTarget.value)}
                classNames={{ input: "dw-mono" }}
              />
              <Group justify="space-between" mt="xs">
                <Text size="xs" c="dimmed" className="dw-mono">
                  {parsedBulk.length} parsed row{parsedBulk.length === 1 ? "" : "s"}
                </Text>
                <Group gap="xs">
                  <Button variant="default" onClick={onClose}>
                    Close
                  </Button>
                  <Button
                    loading={submitting}
                    disabled={parsedBulk.length === 0 || parsedBulk.length > 200}
                    onClick={() => void handleBulkSubmit()}
                  >
                    Add {parsedBulk.length} row{parsedBulk.length === 1 ? "" : "s"}
                  </Button>
                </Group>
              </Group>
            </Stack>
          </Tabs.Panel>
        </Tabs>
      </Stack>
    </Modal>
  )
}
