import { useState } from "react"
import { Button, Code, Collapse, FileButton, Group, Modal, Select, Stack, Text, Textarea, TextInput } from "@mantine/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"

import { apiFetch } from "../api/client"
import type { components } from "../api/schema.generated"
import { useAuth } from "../auth/AuthContext"

type Version = components["schemas"]["Version"]
type VersionDetail = components["schemas"]["VersionDetail"]

const DEFAULT_POLICY = `{
  "pages": {
    "example.com": ["/", "/file"]
  },
  "downloads": {
    "files.example.com": ["/api/file"]
  },
  "session_hosts": [],
  "max_requests": 100,
  "max_download_mb": 2048,
  "timeout_seconds": 1800
}`

const FETCH_POLICY_SCHEMA_REF = `FetchPolicy JSON schema (HTTPS only, extra keys forbidden):
- pages            (required) { "host": ["/prefix", ...] }   1-16 hosts, 1-16 path prefixes each
- downloads        (required) { "host": ["/prefix", ...] }   0-16 hosts; cannot overlap pages on same host
- actions          (optional) { "host": ["/prefix", ...] }   body-less POST routes on session_hosts (default {})
- session_hosts    (optional) ["host", ...]                  subset of pages keys using broker cookies (default [])
- max_requests     (optional) integer 1 - 10,000             default 100
- max_download_mb  (optional) integer 1 - 102,400 (100 GiB)  default 2048 (legacy max_download_bytes also accepted)
- timeout_seconds  (optional) integer 1 - 21,600 (6 hours)   default 1800

Runtime limits: script <= 512 KiB · HTML page <= 4 MiB · items <= 1,000 · findings <= 250,000`

export function useCollectorScripts(enabled: boolean) {
  return useQuery({
    queryKey: ["collector-scripts"],
    queryFn: () => apiFetch<Version[]>("/collector-scripts"),
    enabled,
  })
}

export function CollectorScriptsModal({ opened, onClose }: { opened: boolean; onClose: () => void }) {
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const versions = useCollectorScripts(opened)
  const [selected, setSelected] = useState<string | null>(null)
  const [name, setName] = useState("")
  const [code, setCode] = useState("")
  const [policy, setPolicy] = useState(DEFAULT_POLICY)
  const [schemaOpen, setSchemaOpen] = useState(false)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  const version = useQuery({
    queryKey: ["collector-scripts", selected],
    queryFn: () => apiFetch<VersionDetail>(`/collector-scripts/${selected}`),
    enabled: opened && Boolean(selected),
  })

  const handleFileChange = async (picked: File | null) => {
    setError("")
    if (!picked) return
    if (picked.size > 512 * 1024) {
      setError("Choose a Python file up to 512 KiB")
      return
    }
    const text = await picked.text()
    setCode(text)
    if (!name.trim()) {
      setName(picked.name.replace(/\.py$/i, ""))
    }
  }

  const changeVersion = async (action: "upload" | "approve" | "revoke") => {
    setBusy(true)
    setError("")
    try {
      if (action === "upload") {
        const scriptBytes = new TextEncoder().encode(code).length
        if (!code.trim() || scriptBytes > 512 * 1024) throw new Error("Provide a Python script up to 512 KiB")
        const draft = await apiFetch<Version>("/collector-scripts", {
          method: "POST", body: JSON.stringify({ name, code, policy: JSON.parse(policy) }),
        })
        setSelected(draft.id)
        setCode("")
        setName("")
      } else if (version.data) {
        await apiFetch<Version>(`/collector-scripts/${version.data.id}/${action}`, {
          method: "POST",
          body: action === "approve" ? JSON.stringify({ sha256: version.data.sha256 }) : undefined,
        })
      }
      await queryClient.invalidateQueries({ queryKey: ["collector-scripts"] })
    } catch (err) {
      // Validation responses can include uploaded script text.
      setError(err instanceof SyntaxError ? "Enter a valid JSON fetch policy" : "Script action failed. Check the file, version, or approval eligibility.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal opened={opened} onClose={onClose} title="Collector scripts" size="xl">
      <Stack gap="sm">
        <TextInput label="Script name" value={name} onChange={(event) => setName(event.currentTarget.value)} />
        <Stack gap={4}>
          <Group justify="space-between" align="center">
            <Text size="sm" fw={500}>Python script</Text>
            <FileButton onChange={(picked) => void handleFileChange(picked)} accept=".py,text/x-python">
              {(props) => (
                <Button {...props} size="compact-xs" variant="subtle" color="cyan">
                  Upload script
                </Button>
              )}
            </FileButton>
          </Group>
          <Textarea
            aria-label="Python script"
            placeholder="Paste Python script here or upload a .py file"
            value={code}
            onChange={(event) => setCode(event.currentTarget.value)}
            autosize
            minRows={10}
            maxRows={20}
            styles={{ input: { fontFamily: "var(--dw-mono, monospace)", fontSize: 12 } }}
          />
        </Stack>
        <Stack gap={4}>
          <Group justify="space-between" align="center">
            <Text size="sm" fw={500}>Fetch policy</Text>
            <Button
              size="compact-xs"
              variant="subtle"
              color="cyan"
              onClick={() => setSchemaOpen((prev) => !prev)}
            >
              {schemaOpen ? "Hide schema reference" : "Schema reference"}
            </Button>
          </Group>
          <Collapse in={schemaOpen}>
            <Code block style={{ whiteSpace: "pre-wrap", fontSize: 11 }}>
              {FETCH_POLICY_SCHEMA_REF}
            </Code>
          </Collapse>
          <Textarea
            aria-label="Fetch policy"
            value={policy}
            onChange={(event) => setPolicy(event.currentTarget.value)}
            autosize
            minRows={10}
            maxRows={20}
            styles={{ input: { fontFamily: "var(--dw-mono, monospace)", fontSize: 12 } }}
          />
        </Stack>
        <Button loading={busy} disabled={!name.trim() || !code.trim()} onClick={() => void changeVersion("upload")}>Upload draft</Button>
        <Select label="Review version" value={selected} onChange={setSelected} data={(versions.data ?? []).map((item) => ({
          value: item.id, label: `${item.name} · ${item.status} · ${item.sha256.slice(0, 12)}`,
        }))} />
        {version.data && <>
          <Text size="sm">Version ID <Code>{version.data.id}</Code></Text>
          <Text size="sm">SHA-256 <Code>{version.data.sha256}</Code></Text>
          <Code block>{JSON.stringify(version.data.policy, null, 2)}</Code>
          <Code block style={{ maxHeight: 260, overflow: "auto" }}>{version.data.code}</Code>
          <Group>
            {version.data.status === "draft" && version.data.uploader_id !== user?.id && (
              <Button loading={busy} onClick={() => void changeVersion("approve")}>Approve reviewed version</Button>
            )}
            {version.data.status !== "revoked" && (
              <Button loading={busy} variant="default" onClick={() => void changeVersion("revoke")}>Revoke version</Button>
            )}
          </Group>
        </>}
        {(error || versions.isError || version.isError) && <Text c="red" role="alert">{error || "Could not load script versions"}</Text>}
      </Stack>
    </Modal>
  )
}
