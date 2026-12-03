import { useState } from "react"
import { Button, FileInput, Group, Modal, Stack, Text } from "@mantine/core"
import { Upload } from "lucide-react"

import { uploadOathnetHtml } from "../api/client"

interface OathnetUploadModalProps {
  opened: boolean
  onClose: () => void
  onUploaded: (runId: string) => void
}

export function OathnetUploadModal({ opened, onClose, onUploaded }: OathnetUploadModalProps) {
  const [file, setFile] = useState<File | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async () => {
    if (!file) return
    setSubmitting(true)
    setError(null)
    try {
      const run = await uploadOathnetHtml(file)
      setFile(null)
      onUploaded(run.id)
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed")
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal opened={opened} onClose={onClose} title="Upload OathNet HTML" size="md">
      <Stack gap="md">
        <Text size="sm" c="dimmed">
          Upload a saved OathNet HTML page. Raw artifacts are encrypted at rest and ingested through the 4-stage pipeline.
        </Text>
        <FileInput
          label="Saved OathNet HTML file"
          placeholder="Select .html file"
          accept=".html,.htm,text/html"
          value={file}
          onChange={setFile}
          leftSection={<Upload size={14} />}
        />
        {error && (
          <Text size="sm" c="red" role="alert">
            {error}
          </Text>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={handleSubmit} loading={submitting} disabled={!file}>
            Upload and ingest
          </Button>
        </Group>
      </Stack>
    </Modal>
  )
}
