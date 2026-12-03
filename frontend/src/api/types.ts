export type Role = "admin" | "analyst" | "read_only"

export type Severity = "p1_confirmed" | "p1_candidate" | "p2" | "p3" | "info"

export type VerificationStatus =
  | "unverified"
  | "active_confirmed"
  | "remediated"
  | "false_positive"

export interface UserOut {
  id: string
  username: string
  role: Role
  active: boolean
}

export interface TokenResponse {
  access_token: string
  token_type: string
}

export interface ApiKeyOut {
  id: string
  name: string
  scopes: string[]
  created_at: string
}

export interface ApiKeyCreatedOut {
  id: string
  name: string
  scopes: string[]
  api_key: string
}

export interface FindingOut {
  id: string
  account_id: string
  domain: string
  login_host: string | null
  source_url: string | null
  username: string
  email_domain: string
  identity_class: string
  password_status: string
  password_length: number
  password_masked: string
  hibp_pwned_count: number | null
  occurred_date: string | null
  discovered_at: string | null
  retrieved_at: string
  source_label: string
  raw_source_file: string | null
  breach_name: string | null
  victim_hash: string | null
  external_record_id: string | null
  legacy_metadata: Record<string, unknown>
  verification_status: VerificationStatus | string
  severity: Severity | string
  admin_notes: string | null
  deleted_at: string | null
  delete_reason: string | null
}

export interface Paginated<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface RevealResponse {
  id: string
  password: string
}

export interface AccountOut {
  id: string
  username_lower: string
  display_username: string
  email_domain: string
  identity_class: string
  finding_count: number
  highest_severity: string
  first_seen_at: string
  last_seen_at: string
}

export interface AccountDetailOut {
  account: AccountOut
  findings: FindingOut[]
}

export interface SourceOut {
  id: string
  name: string
  kind: string
  queue: string
  enabled: boolean
  cron_expr: string
  catch_up: boolean
  config: Record<string, unknown>
  checkpoint: Record<string, unknown>
  quota_state: Record<string, unknown>
  updated_at: string
}

export interface RunStageOut {
  id: string
  run_id: string
  stage: string
  status: string
  started_at: string | null
  finished_at: string | null
  metrics: Record<string, unknown>
  log_excerpt: string | null
}

export interface PipelineRunOut {
  id: string
  source_id: string
  trigger: string
  status: string
  started_at: string
  finished_at: string | null
  metrics: Record<string, unknown>
  error_summary: string | null
}

export interface NotificationOut {
  id: string
  level: string
  title: string
  body: string
  run_id: string | null
  finding_id: string | null
  read: boolean
  created_at: string
}

export interface ScopeSettingsOut {
  company_domains: string[]
  exclusion_patterns: string[]
  artifact_retention_max_mb: number
  artifact_retention_ttl_days: number
  output_settings: Record<string, unknown>
  updated_at: string
}

export interface AuditEventOut {
  id: string
  actor: string
  action: string
  target_type: string
  target_id: string | null
  diff: Record<string, unknown>
  created_at: string
}
