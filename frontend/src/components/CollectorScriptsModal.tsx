import { useState } from "react"
import { Button, Code, FileInput, Group, Modal, Select, Stack, Text, Textarea, TextInput } from "@mantine/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"

import { apiFetch } from "../api/client"
import type { components } from "../api/schema.generated"
import { useAuth } from "../auth/AuthContext"

type Version = components["schemas"]["Version"]
type VersionDetail = components["schemas"]["VersionDetail"]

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
  const [file, setFile] = useState<File | null>(null)
  const [policy, setPolicy] = useState('{\n  "pages": {},\n  "downloads": {}\n}')
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  const version = useQuery({
    queryKey: ["collector-scripts", selected],
    queryFn: () => apiFetch<VersionDetail>(`/collector-scripts/${selected}`),
    enabled: opened && Boolean(selected),
  })

  const changeVersion = async (action: "upload" | "approve" | "revoke") => {
    setBusy(true)
    setError("")
    try {
      if (action === "upload") {
        if (!file || file.size > 128 * 1024) throw new Error("Choose a Python file up to 128 KiB")
        const code = await file.text()
        const draft = await apiFetch<Version>("/collector-scripts", {
          method: "POST", body: JSON.stringify({ name, code, policy: JSON.parse(policy) }),
        })
        setSelected(draft.id)
        setFile(null)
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
    <Modal opened={opened} onClose={onClose} title="Collector scripts" size="lg">
      <Stack gap="sm">
        <TextInput label="Script name" value={name} onChange={(event) => setName(event.currentTarget.value)} />
        <FileInput label="Python script" accept=".py,text/x-python" value={file} onChange={setFile} />
        <Textarea label="Fetch policy" value={policy} onChange={(event) => setPolicy(event.currentTarget.value)} minRows={4} />
        <Button loading={busy} disabled={!name.trim() || !file} onClick={() => void changeVersion("upload")}>Upload draft</Button>
        <Select label="Review version" value={selected} onChange={setSelected} data={(versions.data ?? []).map((item) => ({
          value: item.id, label: `${item.name} · ${item.status} · ${item.sha256.slice(0, 12)}`,
        }))} />
        {version.data && <>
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
