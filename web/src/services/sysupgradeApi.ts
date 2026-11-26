import { apiRequest, notifyApiError, parseApiError } from '../api'
import type { UpgradeStateCode } from '../v21SetupUpgradeLogic.mjs'

export interface UpgradeArtifactSpec {
  os: string
  arch: string
  url: string
  sha256: string
  size: number
}

export interface UpgradeManifest {
  schema_version: number
  version: string
  edition: 'ce' | 'ee' | (string & {})
  commit?: string
  min_from_version?: string
  requires_db_migration: boolean
  schema_version_target?: number
  changelog_zh?: string
  changelog_en?: string
  published_at?: string
  artifacts: Record<string, UpgradeArtifactSpec>
}

export interface VerificationCheck {
  gate: string
  passed: boolean
  code?: string
  message: string
}

export interface VerificationResult {
  passed: boolean
  target_version?: string
  target_edition?: string
  target_commit?: string
  artifact_sha256?: string
  binary_sha256?: string
  current_license_pubkey_fingerprint?: string
  staged_license_pubkey_fingerprint?: string
  pubkey_rotation_required?: boolean
  requires_db_migration: boolean
  schema_version_target?: number
  checks: VerificationCheck[]
}

export interface PreflightCheck {
  name: string
  passed: boolean
  message: string
}

export interface PreflightResult {
  passed: boolean
  available_disk_bytes: number
  required_disk_bytes: number
  db_driver: string
  is_ha_mode: boolean
  ha_warning?: string
  checks: PreflightCheck[]
}

export interface UpgradeStep {
  phase: string
  status: 'pending' | 'running' | 'succeeded' | 'failed' | 'rolled_back' | (string & {})
  started_at?: string
  finished_at?: string
  message?: string
}

export interface UpgradeState {
  upgrade_id: string
  state: UpgradeStateCode
  from_version?: string
  target_version?: string
  edition?: string
  source?: 'online' | 'offline' | (string & {})
  started_at?: string
  updated_at?: string
  completed_at?: string
  duration_ms?: number
  backup_dir?: string
  staged_binary_path?: string
  staged_agents_dir?: string
  target_binary_path?: string
  db_driver?: string
  db_schema_version_before?: number
  db_schema_version_after?: number
  ee_migrations_before?: Record<string, number>
  error_code?: string
  error?: string
  rollback_error?: string
  manual_recovery_commands?: string[]
  steps?: UpgradeStep[]
  logs?: string[]
}

export interface UpgradeHistoryEntry {
  upgrade_id: string
  state: UpgradeStateCode
  from_version: string
  target_version: string
  edition: string
  source: string
  db_driver: string
  started_at: string
  completed_at: string
  duration_ms: number
  error_code?: string
  error?: string
  rollback_error?: string
  backup_dir?: string
  manual_recovery_commands?: string[]
  logs?: string[]
}

export interface ReleaseCheckResult {
  checked_at: string
  update_available: boolean
  current_version: string
  latest_version?: string
  signature_verified: boolean
  requires_db_migration: boolean
  changelog_zh?: string
  changelog_en?: string
  manifest?: UpgradeManifest
  error?: string
}

export interface UpgradeStatusResponse {
  current_version: string
  current_commit: string
  edition: 'ce' | 'ee' | (string & {})
  os: string
  arch: string
  db_driver: string
  license_public_key_fingerprint: string
  check_updates_enabled: boolean
  is_ha_mode: boolean
  maintenance_mode: boolean
  has_update?: boolean
  state: UpgradeState
  latest_release?: ReleaseCheckResult
}

type UpgradeUpdateListener = (hasUpdate: boolean) => void
const upgradeUpdateListeners = new Set<UpgradeUpdateListener>()

export function notifyUpgradeStatusUpdated(hasUpdate: boolean): void {
  for (const listener of upgradeUpdateListeners) {
    listener(Boolean(hasUpdate))
  }
}

export function subscribeUpgradeStatusUpdated(listener: UpgradeUpdateListener): () => void {
  upgradeUpdateListeners.add(listener)
  return () => {
    upgradeUpdateListeners.delete(listener)
  }
}

export interface UpgradeUploadResult {
  staged_id: string
  manifest: UpgradeManifest
  verification: VerificationResult
  preflight: PreflightResult
}

export interface UpgradePreflightRequest {
  source?: 'online' | 'offline'
  staged_id?: string
  manifest_url?: string
  allow_pubkey_rotation?: boolean
  confirm_rotation_phrase?: string
}

export interface UpgradePreflightResponse {
  ready: boolean
  staged_id?: string
  manifest?: UpgradeManifest
  verification: VerificationResult
  preflight: PreflightResult
}

export interface UpgradeStartRequest {
  source?: 'online' | 'offline'
  staged_id?: string
  manifest_url?: string
  allow_pubkey_rotation?: boolean
  confirm_rotation_phrase?: string
}

export interface UpgradeResetHaltedRequest {
  confirm_phrase: string
  note?: string
}

export const sysupgradeApi = {
  status: (signal?: AbortSignal): Promise<UpgradeStatusResponse> =>
    apiRequest<UpgradeStatusResponse>('GET', '/api/system/upgrade/status', undefined, signal),

  history: (signal?: AbortSignal): Promise<{ history: UpgradeHistoryEntry[] }> =>
    apiRequest<{ history: UpgradeHistoryEntry[] }>('GET', '/api/system/upgrade/history', undefined, signal),

  check: (manifestURL?: string): Promise<ReleaseCheckResult> =>
    apiRequest<ReleaseCheckResult>(
      'POST',
      '/api/system/upgrade/check',
      manifestURL && manifestURL.trim() ? { manifest_url: manifestURL.trim() } : {},
    ),

  preflight: (req: UpgradePreflightRequest): Promise<UpgradePreflightResponse> =>
    apiRequest<UpgradePreflightResponse>('POST', '/api/system/upgrade/preflight', req),

  start: (req: UpgradeStartRequest): Promise<UpgradeState> =>
    apiRequest<UpgradeState>('POST', '/api/system/upgrade/start', req),

  resetHalted: (req: UpgradeResetHaltedRequest): Promise<UpgradeState> =>
    apiRequest<UpgradeState>('POST', '/api/system/upgrade/reset-halted', req),

  upload: async (formData: FormData): Promise<UpgradeUploadResult> => {
    const res = await fetch('/api/system/upgrade/upload', {
      method: 'POST',
      credentials: 'same-origin',
      body: formData,
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      if (res.status === 401) {
        window.location.assign('/login')
      }
      const err = parseApiError(res.status, data, res.statusText || '上传离线升级包失败')
      if (err.code !== 'UPGRADE_PUBKEY_MISMATCH') {
        notifyApiError(err)
      }
      throw err
    }
    return data as UpgradeUploadResult
  },
}
