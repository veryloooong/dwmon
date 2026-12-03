import { Button, Group, Text } from "@mantine/core"

interface PaginationBarProps {
  total: number
  limit: number
  offset: number
  onChange: (nextOffset: number) => void
}

export function PaginationBar({ total, limit, offset, onChange }: PaginationBarProps) {
  const start = total === 0 ? 0 : offset + 1
  const end = Math.min(offset + limit, total)
  const hasPrev = offset > 0
  const hasNext = offset + limit < total

  return (
    <Group justify="space-between" px="sm" py="xs" style={{ borderTop: "1px solid var(--dw-border)" }}>
      <Text size="xs" c="dimmed" className="dw-mono">
        Showing {start}–{end} of {total.toLocaleString()}
      </Text>
      <Group gap="xs">
        <Button
          size="compact-xs"
          variant="default"
          disabled={!hasPrev}
          onClick={() => onChange(Math.max(0, offset - limit))}
        >
          Previous page
        </Button>
        <Button
          size="compact-xs"
          variant="default"
          disabled={!hasNext}
          onClick={() => onChange(offset + limit)}
        >
          Next page
        </Button>
      </Group>
    </Group>
  )
}
