const SEVERITY_META: Record<string, { label: string; color: string }> = {
  p1_confirmed: { label: "P1 Confirmed", color: "var(--dw-sev-p1-confirmed)" },
  p1_candidate: { label: "P1 Candidate", color: "var(--dw-sev-p1-candidate)" },
  p2: { label: "P2", color: "var(--dw-sev-p2)" },
  p3: { label: "P3", color: "var(--dw-sev-p3)" },
  info: { label: "Info", color: "var(--dw-sev-info)" },
}

export function SeverityPill({ severity }: { severity: string }) {
  const meta = SEVERITY_META[severity] ?? { label: severity, color: "var(--dw-text-muted)" }
  return (
    <span className="dw-pill" style={{ borderColor: meta.color, color: meta.color }}>
      {meta.label}
    </span>
  )
}

const STATUS_COLORS: Record<string, string> = {
  succeeded: "var(--dw-success)",
  remediated: "var(--dw-success)",
  verified_invalid: "var(--dw-success)",
  enabled: "var(--dw-success)",
  active: "var(--dw-success)",
  failed: "var(--dw-danger)",
  error: "var(--dw-danger)",
  critical: "var(--dw-danger)",
  verified_valid: "var(--dw-danger)",
  warning: "var(--dw-sev-p2)",
  warn: "var(--dw-sev-p2)",
  partial: "var(--dw-sev-p2)",
  cancelled: "var(--dw-sev-p2)",
  running: "var(--dw-sev-info)",
  info: "var(--dw-sev-info)",
}

export function StatusPill({ status }: { status: string }) {
  const color = STATUS_COLORS[status.toLowerCase()] ?? "var(--dw-text-muted)"
  return (
    <span className="dw-pill" style={{ borderColor: color, color }}>
      {status}
    </span>
  )
}
