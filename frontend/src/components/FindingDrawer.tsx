import { useEffect, useRef, useState } from "react"
import { Check, ChevronDown, ChevronUp, Copy, ExternalLink, Eye, EyeOff, RotateCcw, Trash2, X } from "lucide-react"
import { Link } from "react-router-dom"

import { SEVERITIES, VERIFICATION_STATUSES } from "../api/enums.generated"
import { SeverityPill, StatusPill } from "./SeverityPill"

export interface DrawerFinding {
  id: string
  account_id?: string
  username: string
  password_masked: string
  domain?: string
  login_host?: string | null
  source_url?: string | null
  email_domain?: string
  identity_class?: string
  password_status?: string
  password_length?: number
  hibp_pwned_count?: number | null
  occurred_date?: string | null
  retrieved_at?: string
  source_label?: string
  raw_source_file?: string | null
  breach_name?: string | null
  victim_hash?: string | null
  external_record_id?: string | null
  legacy_metadata?: Record<string, unknown>
  verification_status?: string
  severity?: string
  admin_notes?: string | null
  deleted_at?: string | null
  delete_reason?: string | null
}

export interface FindingDrawerProps {
  finding: DrawerFinding
  canReveal: boolean
  onReveal: (id: string) => Promise<string>
  onClose: () => void
  canTriage?: boolean
  onUpdate?: (
    id: string,
    payload: { verification_status: string; severity: string; admin_notes: string | null },
  ) => Promise<void>
  onDelete?: (id: string, reason: string) => Promise<void>
  onRestore?: (id: string) => Promise<void>
  onNext?: () => void
  onPrev?: () => void
}

const REVEAL_TIMEOUT_MS = 30_000

const SEVERITY_LABELS: Record<string, string> = {
  p1_confirmed: "P1 Confirmed",
  p1_candidate: "P1 Candidate",
  p2: "P2",
  p3: "P3",
  info: "Info",
}

export function FindingDrawer({
  finding,
  canReveal,
  onReveal,
  onClose,
  canTriage = false,
  onUpdate,
  onDelete,
  onRestore,
  onNext,
  onPrev,
}: FindingDrawerProps) {
  const [revealedForId, setRevealedForId] = useState<string | null>(null)
  const [revealedText, setRevealedText] = useState<string | null>(null)
  const [revealing, setRevealing] = useState(false)
  const [revealError, setRevealError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const [severity, setSeverity] = useState(finding.severity ?? "p2")
  const [verificationStatus, setVerificationStatus] = useState(finding.verification_status ?? "unverified")
  const [adminNotes, setAdminNotes] = useState(finding.admin_notes ?? "")
  const [deleteReason, setDeleteReason] = useState("")
  const [saving, setSaving] = useState(false)
  const [triageMessage, setTriageMessage] = useState<string | null>(null)
  const [triageError, setTriageError] = useState<string | null>(null)

  const activeIdRef = useRef(finding.id)
  const requestSeqRef = useRef(0)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const clearTimer = () => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }

  useEffect(() => {
    activeIdRef.current = finding.id
    requestSeqRef.current += 1
    clearTimer()
    setRevealedForId(null)
    setRevealedText(null)
    setRevealing(false)
    setRevealError(null)
    setCopied(false)
    setDeleteReason("")
    setTriageMessage(null)
    setTriageError(null)
    return () => {
      clearTimer()
    }
  }, [finding.id])

  useEffect(() => {
    setSeverity(finding.severity ?? "p2")
    setVerificationStatus(finding.verification_status ?? "unverified")
    setAdminNotes(finding.admin_notes ?? "")
  }, [finding.id, finding.severity, finding.verification_status, finding.admin_notes])

  const isRevealed = revealedForId === finding.id && revealedText !== null

  const handleRevealClick = async () => {
    if (!canReveal || revealing) return
    if (isRevealed) {
      clearTimer()
      setRevealedForId(null)
      setRevealedText(null)
      return
    }
    const targetId = finding.id
    const seq = ++requestSeqRef.current
    setRevealing(true)
    setRevealError(null)
    try {
      const plaintext = await onReveal(targetId)
      if (activeIdRef.current !== targetId || requestSeqRef.current !== seq) {
        return
      }
      setRevealedForId(targetId)
      setRevealedText(plaintext)
      clearTimer()
      timerRef.current = setTimeout(() => {
        setRevealedForId((cur) => (cur === targetId ? null : cur))
        setRevealedText(null)
      }, REVEAL_TIMEOUT_MS)
    } catch (err) {
      if (activeIdRef.current === targetId && requestSeqRef.current === seq) {
        setRevealError(err instanceof Error ? err.message : "Failed to reveal password")
      }
    } finally {
      if (activeIdRef.current === targetId && requestSeqRef.current === seq) {
        setRevealing(false)
      }
    }
  }

  const handleCopy = async () => {
    if (!isRevealed || !revealedText) return
    try {
      await navigator.clipboard.writeText(revealedText)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // ignore clipboard errors in headless environments
    }
  }

  const handleSaveTriage = async () => {
    if (!onUpdate || !canTriage) return
    setSaving(true)
    setTriageMessage(null)
    setTriageError(null)
    try {
      await onUpdate(finding.id, {
        severity,
        verification_status: verificationStatus,
        admin_notes: adminNotes.trim() ? adminNotes.trim() : null,
      })
      setTriageMessage("Saved")
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : "Failed to save changes")
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!onDelete || !canTriage || !deleteReason.trim()) return
    setSaving(true)
    setTriageMessage(null)
    setTriageError(null)
    try {
      await onDelete(finding.id, deleteReason.trim())
      onClose()
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : "Failed to delete finding")
    } finally {
      setSaving(false)
    }
  }

  const handleRestore = async () => {
    if (!onRestore || !canTriage) return
    setSaving(true)
    setTriageMessage(null)
    setTriageError(null)
    try {
      await onRestore(finding.id)
      setTriageMessage("Restored")
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : "Failed to restore finding")
    } finally {
      setSaving(false)
    }
  }

  const hasLegacyMeta = finding.legacy_metadata && Object.keys(finding.legacy_metadata).length > 0

  return (
    <aside className="dw-drawer" role="dialog" aria-label="Finding details">
      <div className="dw-drawer-header">
        <div>
          <div style={{ fontSize: 11, color: "var(--dw-text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>
            Finding Details
          </div>
          <div className="dw-mono" style={{ fontWeight: 600, fontSize: 14 }}>
            {finding.username}
          </div>
          {finding.account_id && (
            <Link
              to={`/accounts/${finding.account_id}`}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                fontSize: 11.5,
                color: "var(--dw-accent)",
                textDecoration: "none",
                marginTop: 2,
              }}
            >
              View account <ExternalLink size={11} />
            </Link>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {onPrev && (
            <button type="button" className="dw-btn" aria-label="Previous finding" onClick={onPrev} title="Previous (k)">
              <ChevronUp size={14} />
            </button>
          )}
          {onNext && (
            <button type="button" className="dw-btn" aria-label="Next finding" onClick={onNext} title="Next (j)">
              <ChevronDown size={14} />
            </button>
          )}
          <button type="button" className="dw-btn" aria-label="Close" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div className="dw-drawer-body">
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {finding.severity && <SeverityPill severity={finding.severity} />}
          {finding.verification_status && <StatusPill status={finding.verification_status} />}
          {finding.identity_class && <span className="dw-pill">{finding.identity_class}</span>}
          {finding.hibp_pwned_count !== null && finding.hibp_pwned_count !== undefined && (
            <span className="dw-pill">HIBP: {finding.hibp_pwned_count.toLocaleString()}</span>
          )}
        </div>

        <div className="dw-panel" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ fontSize: 11, color: "var(--dw-text-muted)", textTransform: "uppercase" }}>Credential</div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <code className="dw-mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
              {isRevealed ? revealedText : finding.password_masked || "(empty)"}
            </code>
            <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
              {canReveal && (
                <button
                  type="button"
                  className="dw-btn dw-btn-accent"
                  onClick={handleRevealClick}
                  disabled={revealing}
                >
                  {isRevealed ? <EyeOff size={13} /> : <Eye size={13} />}
                  {isRevealed ? "Hide password" : "Reveal password"}
                </button>
              )}
              {isRevealed && (
                <button type="button" className="dw-btn" aria-label="Copy password" onClick={handleCopy}>
                  {copied ? <Check size={13} /> : <Copy size={13} />}
                  {copied ? "Copied" : "Copy"}
                </button>
              )}
            </div>
          </div>
          {isRevealed && (
            <div style={{ fontSize: 11, color: "var(--dw-text-muted)" }}>
              Logged to audit trail · Auto-masks in 30s
            </div>
          )}
          {revealError && (
            <div style={{ fontSize: 12, color: "var(--dw-danger)" }} role="alert">
              {revealError}
            </div>
          )}
        </div>

        <div className="dw-panel" style={{ padding: 12, display: "grid", gridTemplateColumns: "115px 1fr", gap: "6px 10px", fontSize: 12 }}>
          <span style={{ color: "var(--dw-text-muted)" }}>Domain</span>
          <span className="dw-mono">{finding.domain ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Login host</span>
          <span className="dw-mono">{finding.login_host ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Source URL</span>
          <span className="dw-mono" style={{ wordBreak: "break-all" }}>{finding.source_url ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Source</span>
          <span>{finding.source_label ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Dump / File</span>
          <span className="dw-mono">{finding.raw_source_file ?? finding.breach_name ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Victim hash</span>
          <span className="dw-mono" style={{ wordBreak: "break-all" }}>{finding.victim_hash ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Record ID</span>
          <span className="dw-mono" style={{ wordBreak: "break-all" }}>{finding.external_record_id ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Occurred</span>
          <span className="dw-mono">{finding.occurred_date ?? "-"}</span>
          <span style={{ color: "var(--dw-text-muted)" }}>Retrieved</span>
          <span className="dw-mono">{finding.retrieved_at ? finding.retrieved_at.slice(0, 19).replace("T", " ") : "-"}</span>
          {hasLegacyMeta && (
            <>
              <span style={{ color: "var(--dw-text-muted)" }}>Metadata</span>
              <span className="dw-mono" style={{ wordBreak: "break-all" }}>
                {JSON.stringify(finding.legacy_metadata)}
              </span>
            </>
          )}
          {finding.deleted_at && (
            <>
              <span style={{ color: "var(--dw-danger)" }}>Delete reason</span>
              <span style={{ color: "var(--dw-danger)" }}>{finding.delete_reason ?? "-"}</span>
            </>
          )}
        </div>

        {canTriage && (
          <div className="dw-panel" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ fontSize: 11, color: "var(--dw-text-muted)", textTransform: "uppercase" }}>Analyst Triage</div>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              Severity
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                style={{
                  background: "var(--dw-bg)",
                  color: "var(--dw-text)",
                  border: "1px solid var(--dw-border)",
                  borderRadius: 4,
                  padding: "6px 8px",
                }}
              >
                {SEVERITIES.map((sev) => (
                  <option key={sev} value={sev}>
                    {SEVERITY_LABELS[sev] ?? sev}
                  </option>
                ))}
              </select>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              Verification Status
              <select
                value={verificationStatus}
                onChange={(e) => setVerificationStatus(e.target.value)}
                style={{
                  background: "var(--dw-bg)",
                  color: "var(--dw-text)",
                  border: "1px solid var(--dw-border)",
                  borderRadius: 4,
                  padding: "6px 8px",
                }}
              >
                {VERIFICATION_STATUSES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              Admin Notes (human analyst comments only)
              <textarea
                rows={3}
                value={adminNotes}
                onChange={(e) => setAdminNotes(e.target.value)}
                placeholder="IAM check / password reset confirmation..."
                style={{
                  background: "var(--dw-bg)",
                  color: "var(--dw-text)",
                  border: "1px solid var(--dw-border)",
                  borderRadius: 4,
                  padding: "6px 8px",
                  resize: "vertical",
                }}
              />
            </label>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <button type="button" className="dw-btn dw-btn-accent" onClick={handleSaveTriage} disabled={saving}>
                Save changes
              </button>
              {triageMessage && (
                <span role="status" style={{ fontSize: 12, color: "var(--dw-success)" }}>
                  {triageMessage}
                </span>
              )}
            </div>
            {triageError && (
              <div role="alert" style={{ fontSize: 12, color: "var(--dw-danger)" }}>
                {triageError}
              </div>
            )}

            {!finding.deleted_at ? (
              <div style={{ display: "flex", gap: 8, marginTop: 6, borderTop: "1px solid var(--dw-border)", paddingTop: 10 }}>
                <input
                  type="text"
                  value={deleteReason}
                  onChange={(e) => setDeleteReason(e.target.value)}
                  placeholder="Soft-delete reason"
                  style={{
                    flex: 1,
                    background: "var(--dw-bg)",
                    color: "var(--dw-text)",
                    border: "1px solid var(--dw-border)",
                    borderRadius: 4,
                    padding: "5px 8px",
                  }}
                />
                <button
                  type="button"
                  className="dw-btn dw-btn-danger"
                  onClick={handleDelete}
                  disabled={saving || !deleteReason.trim()}
                >
                  <Trash2 size={13} />
                  Delete finding
                </button>
              </div>
            ) : (
              <div style={{ marginTop: 6, borderTop: "1px solid var(--dw-border)", paddingTop: 10 }}>
                <button type="button" className="dw-btn" onClick={handleRestore} disabled={saving}>
                  <RotateCcw size={13} />
                  Restore finding
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  )
}
