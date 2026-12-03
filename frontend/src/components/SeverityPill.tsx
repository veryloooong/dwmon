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

export function StatusPill({ status }: { status: string }) {
  const color =
    status === "succeeded" || status === "remediated" || status === "verified_invalid" || status === "enabled"
      ? "var(--dw-success)"
      : status === "failed" || status === "verified_valid"
        ? "var(--dw-danger)"
        : "var(--dw-text-muted)"
  return (
    <span className="dw-pill" style={{ borderColor: color, color }}>
      {status}
    </span>
  )
}
