import type { components } from "./schema.generated"

type Schemas = components["schemas"]

export type Role = Schemas["Role"]
export type Severity = Schemas["Severity"]
export type VerificationStatus = Schemas["VerificationStatus"]
export type SourceKind = Schemas["SourceKind"]

export type UserOut = Schemas["UserOut"]
export type TokenResponse = Schemas["TokenResponse"]
export type ApiKeyOut = Schemas["ApiKeyOut"]
export type ApiKeyCreatedOut = Schemas["ApiKeyCreatedOut"]
export type FindingOut = Schemas["FindingOut"]
export type ManualFindingItemIn = Schemas["ManualFindingItemIn"]
export type ManualFindingsCreateOut = Schemas["ManualFindingsCreateOut"]
export type RevealResponse = Schemas["RevealResponse"]
export type FindingUpdateRequest = Schemas["FindingUpdateRequest"]
export type AccountOut = Schemas["AccountOut"]
export type AccountDetailOut = Schemas["AccountDetailOut"]
export type SourceOut = Schemas["SourceOut"]
export type RunStageOut = Schemas["RunStageOut"]
export type PipelineRunOut = Schemas["PipelineRunOut"]
export type NotificationOut = Schemas["NotificationOut"]
export type OverviewStatsOut = Schemas["OverviewStatsOut"]
export type ScopeSettingsOut = Schemas["ScopeSettingsOut"]
export type ScriptCookieOut = Schemas["ScriptCookieOut"]
export type TelegramSessionOut = Schemas["TelegramSessionOut"]
export type TelegramLoginStepOut = Schemas["TelegramLoginStepOut"]
export type AuditEventOut = Schemas["AuditEventOut"]
export type ArtifactOut = Schemas["ArtifactOut"]
export type ArchiveEntryOut = Schemas["ArchiveEntryOut"]
export type ArchiveListOut = Schemas["ArchiveListOut"]
export type ArtifactPreviewOut = Schemas["ArtifactPreviewOut"]

export interface Paginated<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}
