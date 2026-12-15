import { Alert } from "@mantine/core"

export function QueryErrorAlert({ error, label = "Could not load data" }: { error: unknown; label?: string }) {
  const detail = error instanceof Error && error.message ? error.message : "Request failed"
  return (
    <Alert color="red" role="alert" title={label}>
      {detail}
    </Alert>
  )
}
