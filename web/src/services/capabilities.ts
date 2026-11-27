import { ApiError } from '../api'
import { isSoDSelfApprovalPayload, isStaleRevisionConflict } from '../approvalEvents.mjs'

export type DefaultThemeSetting = 'dark' | 'light' | 'system'

export interface ExternalAuthProvider {
  id: string
  name: string
  protocol: 'oidc' | 'saml' | 'ldap' | (string & {})
  login_url: string
  icon?: string
}

export interface WhiteLabelFields {
  brand_name?: string
  logo_svg?: string
  login_title?: string
  login_slogan?: string
  login_footer?: string
  favicon_url?: string
  custom_css?: string
  hide_badge?: boolean
}

export interface PublicBootstrap {
  build_edition?: 'ce' | 'ee'
  brand_name: string
  edition: 'ce' | 'ee'
  default_theme: DefaultThemeSetting
  auth_providers: string[]
  external_auth_providers?: ExternalAuthProvider[]
  setup_required?: boolean
  supported_db_drivers?: string[]
  logo_svg?: string
  login_title?: string
  login_slogan?: string
  login_footer?: string
  favicon_url?: string
  custom_css?: string
  hide_badge?: boolean
}

export interface QuotaMetric {
  used: number
  /** CE default: managed_hosts=3, admin_seats=1; EE unlimited: -1 */
  limit: number
  soft_limited: boolean
  /** limit >= 0 && used > limit (drives gentle L3 banner; never locks existing hosts) */
  exceeded: boolean
  /** limit < 0 || used < limit (drives whether "+ Add" opens QuotaUpgradeModal) */
  can_add: boolean
}

/** All 16 enterprise feature gates driven by GET /api/system/capabilities (Phase 2+3 v2). */
export interface SystemFeatures {
  rbac_advanced: boolean
  org_isolation: boolean
  approval_gate: boolean
  terminal_record: boolean
  waf_tamper: boolean
  sso: boolean
  siem: boolean
  ha_cluster: boolean
  white_label: boolean
  batch_orchestration: boolean
  security_baseline: boolean
  cert_fleet_sync: boolean
  oncall_sla: boolean
  private_app_store: boolean
  observability_pro: boolean
  backup_dr: boolean
}

export type SystemFeatureKey = keyof SystemFeatures

export interface LicenseInfo {
  status: 'community' | 'active' | 'grace' | 'expired' | 'invalid'
  licensed_to: string | null
  issued_at: string | null
  expires_at: string | null
  grace_until: string | null
  days_remaining: number | null
  max_orgs?: number | null
  cluster_nodes?: number | null
}

export interface ActorCapabilities {
  org_id?: string
  role: string
  permissions: string[]
}

export interface ExtraNavItem {
  id?: string
  key?: string
  label: string
  path: string
  icon?: string
  group?: string
  badge?: string
  required_feature?: string
}

export interface SystemCapabilities {
  build_edition?: 'ce' | 'ee'
  edition: 'ce' | 'ee'
  version: string
  org_id: string
  quotas: {
    managed_hosts: QuotaMetric
    admin_seats: QuotaMetric
  }
  features: SystemFeatures
  license: LicenseInfo
  actor: ActorCapabilities
  ui: {
    default_theme: DefaultThemeSetting
    brand_name: string
    logo_svg?: string
    login_title?: string
    login_slogan?: string
    login_footer?: string
    favicon_url?: string
    custom_css?: string
    hide_badge?: boolean
    extra_nav_items: ExtraNavItem[]
  }
}

export interface CapabilitiesResult {
  capabilities: SystemCapabilities
  isFallback: boolean
}

export const DEFAULT_PUBLIC_BOOTSTRAP: PublicBootstrap = {
  build_edition: 'ce',
  brand_name: 'OpsHub',
  edition: 'ce',
  default_theme: 'dark',
  auth_providers: ['local'],
  external_auth_providers: [],
  setup_required: false,
  supported_db_drivers: ['sqlite', 'postgres'],
}

export const DEFAULT_CE_FEATURES: SystemFeatures = {
  rbac_advanced: false,
  org_isolation: false,
  approval_gate: false,
  terminal_record: false,
  waf_tamper: false,
  sso: false,
  siem: false,
  ha_cluster: false,
  white_label: false,
  batch_orchestration: false,
  security_baseline: false,
  cert_fleet_sync: false,
  oncall_sla: false,
  private_app_store: false,
  observability_pro: false,
  backup_dr: false,
}

export function isUnlimitedLimit(limit: number): boolean {
  return limit < 0
}

export function formatQuotaLimit(limit: number): string {
  return limit < 0 ? '不限' : String(limit)
}

export function makeQuotaMetric(used: number, limit: number, softLimited = true): QuotaMetric {
  const unlimited = limit < 0
  return {
    used,
    limit,
    soft_limited: softLimited && !unlimited,
    exceeded: !unlimited && used > limit,
    can_add: unlimited || used < limit,
  }
}

export function createFallbackCapabilities(hostCount = 0): SystemCapabilities {
  return {
    build_edition: 'ce',
    edition: 'ce',
    version: '2.0.0',
    org_id: 'default',
    quotas: {
      managed_hosts: makeQuotaMetric(hostCount, 3, true),
      admin_seats: makeQuotaMetric(1, 1, true),
    },
    features: { ...DEFAULT_CE_FEATURES },
    license: {
      status: 'community',
      licensed_to: null,
      issued_at: null,
      expires_at: null,
      grace_until: null,
      days_remaining: null,
      max_orgs: null,
      cluster_nodes: null,
    },
    actor: {
      org_id: 'default',
      role: 'owner',
      permissions: ['*'],
    },
    ui: {
      default_theme: 'dark',
      brand_name: 'OpsHub',
      extra_nav_items: [],
    },
  }
}

export function isQuotaExceededError(err: unknown): boolean {
  if (!err) return false
  if (err instanceof ApiError) {
    if (err.code === 'QUOTA_EXCEEDED') return true
    if ((err.status === 402 || err.status === 403 || err.status === 409) && /QUOTA_EXCEEDED|配额|上限/i.test(err.message)) {
      return true
    }
  }
  if (err instanceof Error) {
    return /QUOTA_EXCEEDED/i.test(err.message)
  }
  return false
}

export function isFeatureRequiresEEError(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'FEATURE_REQUIRES_EE'
}

export function isMfaRequiredError(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'MFA_REQUIRED'
}

export function isValidationError(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'VALIDATION_ERROR'
}

export function isApprovalRequiredError(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 202 || err.code === 'APPROVAL_REQUIRED')
}

export function isSoDSelfApprovalError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false
  return isSoDSelfApprovalPayload(err.status, err)
}

export function isConflictError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false
  return isStaleRevisionConflict(err.status, err)
}

export function isAgentReconnectingError(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 503 || err.code === 'AGENT_RECONNECTING')
}

export function isSetupRequiredError(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'SETUP_REQUIRED'
}

export function isSystemUpgradingError(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'SYSTEM_UPGRADING'
}

function isValidTheme(v: unknown): v is DefaultThemeSetting {
  return v === 'dark' || v === 'light' || v === 'system'
}

function isValidBootstrap(data: unknown): data is PublicBootstrap {
  if (!data || typeof data !== 'object') return false
  const d = data as Record<string, unknown>
  return (
    typeof d.brand_name === 'string' &&
    (d.build_edition === undefined || d.build_edition === 'ce' || d.build_edition === 'ee') &&
    (d.edition === 'ce' || d.edition === 'ee') &&
    isValidTheme(d.default_theme) &&
    Array.isArray(d.auth_providers)
  )
}

export async function fetchPublicBootstrap(signal?: AbortSignal): Promise<PublicBootstrap> {
  try {
    const res = await fetch('/api/public/bootstrap', {
      credentials: 'same-origin',
      cache: 'no-store',
      signal,
    })
    if (res.ok) {
      const data = await res.json().catch(() => null)
      if (isValidBootstrap(data)) return data
    }
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
  }
  return { ...DEFAULT_PUBLIC_BOOTSTRAP }
}

async function countAgentServers(signal?: AbortSignal): Promise<number> {
  try {
    const res = await fetch('/api/servers', { credentials: 'same-origin', cache: 'no-store', signal })
    if (!res.ok) return 0
    const list = await res.json().catch(() => [])
    if (!Array.isArray(list)) return 0
    return list.filter((item) => item && typeof item === 'object' && item.mode === 'agent').length
  } catch {
    return 0
  }
}

function isValidQuotaMetric(q: unknown): q is QuotaMetric {
  if (!q || typeof q !== 'object') return false
  const m = q as Record<string, unknown>
  return (
    typeof m.used === 'number' &&
    typeof m.limit === 'number' &&
    typeof m.soft_limited === 'boolean' &&
    typeof m.exceeded === 'boolean' &&
    typeof m.can_add === 'boolean'
  )
}

function isValidCapabilities(data: unknown): data is SystemCapabilities {
  if (!data || typeof data !== 'object') return false
  const d = data as Record<string, unknown>
  if (d.edition !== 'ce' && d.edition !== 'ee') return false
  if (d.build_edition !== undefined && d.build_edition !== 'ce' && d.build_edition !== 'ee') return false
  const quotas = d.quotas as Record<string, unknown> | undefined
  const features = d.features as Record<string, unknown> | undefined
  const license = d.license as Record<string, unknown> | undefined
  const actor = d.actor as Record<string, unknown> | undefined
  const ui = d.ui as Record<string, unknown> | undefined
  if (!quotas || !features || !license || !actor || !ui) return false
  return (
    typeof d.version === 'string' &&
    typeof d.org_id === 'string' &&
    isValidQuotaMetric(quotas.managed_hosts) &&
    isValidQuotaMetric(quotas.admin_seats) &&
    typeof license.status === 'string' &&
    typeof actor.role === 'string' &&
    Array.isArray(actor.permissions) &&
    typeof ui.brand_name === 'string' &&
    isValidTheme(ui.default_theme) &&
    Array.isArray(ui.extra_nav_items)
  )
}

export async function fetchSystemCapabilities(signal?: AbortSignal): Promise<CapabilitiesResult> {
  try {
    const res = await fetch('/api/system/capabilities', {
      credentials: 'same-origin',
      cache: 'no-store',
      signal,
    })
    if (res.ok) {
      const data = await res.json().catch(() => null)
      if (isValidCapabilities(data)) {
        return {
          capabilities: {
            ...data,
            features: {
              ...DEFAULT_CE_FEATURES,
              ...data.features,
            },
          },
          isFallback: false,
        }
      }
    }
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
  }

  const hostCount = await countAgentServers(signal)
  return {
    capabilities: createFallbackCapabilities(hostCount),
    isFallback: true,
  }
}
