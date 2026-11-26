import { ApiError, notifyApiError, parseApiError, type AuditEntry, type Server } from '../api'
import type { SystemCapabilities } from './capabilities'

async function req<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    signal,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const data = await res.json().catch(() => ({}))
  if (signal?.aborted) throw new DOMException('Request canceled', 'AbortError')
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.location.assign('/login')
    }
    const err = parseApiError(res.status, data, res.statusText)
    notifyApiError(err)
    throw err
  }
  return data as T
}

// ---- Wave 1B: Dashboard Overview & Node Groups ----

export interface DashboardAnomaly {
  type: string
  severity: 'critical' | 'warning' | string
  target_id: string
  target_name: string
  message: string
  action_path: string
}

export interface DashboardTopHost {
  server_id: string
  name: string
  value: number
  online: boolean
}

export interface DashboardOverview {
  hosts: {
    total: number
    online: number
    offline: number
    quota_used: number
    quota_limit: number
  }
  alerts: {
    active_total: number
    critical: number
    warning: number
  }
  workloads: {
    sites: number
    containers_running: number
    containers_total: number
    databases: number
  }
  health: {
    expiring_certs_7d: number
    failed_backups_24h: number
    total_certs?: number
    total_backups?: number
  }
  anomalies: DashboardAnomaly[]
  top_hosts: {
    cpu: DashboardTopHost[]
    memory: DashboardTopHost[]
    disk: DashboardTopHost[]
  }
  recent_audits: AuditEntry[]
}

export interface ServerGroup {
  id: string
  org_id: string
  name: string
  color: string
  description: string
  sort_order: number
  host_count: number
  created_at: number
  updated_at: number
}

export interface ServerFilterParams {
  group_id?: string
  tag?: string
  status?: 'online' | 'offline' | ''
  q?: string
}

export interface ServerMetadataPatch {
  name?: string
  group_id?: string | null
  tags?: string[]
  note?: string
}

// ---- Wave 1A: Identity, MFA, Sessions, Security & Audit ----

export interface PanelUser {
  id: number
  org_id: string
  username: string
  display_name: string
  email: string
  role: 'owner' | 'admin' | 'operator' | 'viewer' | string
  status: 'active' | 'disabled' | 'locked' | string
  is_admin_seat: boolean
  mfa_enabled: boolean
  last_login_at: number
  last_login_ip: string
  created_at: number
  updated_at: number
}

export interface CreatePanelUserInput {
  username: string
  display_name?: string
  email?: string
  password: string
  role: string
  status?: string
}

export interface UpdatePanelUserInput {
  display_name?: string
  email?: string
  role?: string
  status?: string
  password?: string
}

export interface MFASetupResult {
  secret: string
  otpauth_uri: string
  issuer: string
  account: string
}

export interface MFAVerifyResult {
  enabled: boolean
  recovery_codes: string[]
}

export interface UserSession {
  id: string
  org_id: string
  user_id: number
  client_ip: string
  user_agent: string
  mfa_verified: boolean
  created_at: number
  last_active_at: number
  expires_at: number
  is_current: boolean
}

export interface PanelSecuritySettings {
  ip_allowlist: string[]
  entry_path: string
  require_mfa: boolean
  session_ttl_seconds: number
  revision: number
  updated_at: number
}

export interface UpdateSecuritySettingsInput {
  ip_allowlist?: string[]
  entry_path?: string
  require_mfa?: boolean
  session_ttl_seconds?: number
}

export interface Wave1AuditEvent {
  id: string
  org_id: string
  actor_id: string
  username: string
  module: string
  action: string
  target: string
  client_ip: string
  request_id: string
  http_status: number
  outcome: 'pending' | 'legacy_recorded' | 'response_recorded' | 'interrupted' | string
  metadata?: Record<string, unknown>
  created_at: string
  finished_at?: string
}

export interface Wave1AuditFilter {
  actor?: string
  module?: string
  status?: 'success' | 'failed' | ''
  q?: string
  from?: number
  to?: number
  cursor?: string
  limit?: number
}

export interface Wave1AuditPage {
  entries: Wave1AuditEvent[]
  next_cursor?: string
}

// ---- Wave 1C: Site Live Config ----

export interface SiteLiveConfigResponse {
  site_id: number
  path: string
  exists: boolean
  config: string
  live_config: string
  rendered_config: string
}

function buildAuditParams(filter: Wave1AuditFilter): URLSearchParams {
  const qs = new URLSearchParams()
  if (filter.actor) qs.set('actor', filter.actor)
  if (filter.module) qs.set('module', filter.module)
  if (filter.status) qs.set('status', filter.status)
  if (filter.q) qs.set('q', filter.q)
  if (filter.from) qs.set('from', String(filter.from))
  if (filter.to) qs.set('to', String(filter.to))
  if (filter.cursor) qs.set('cursor', filter.cursor)
  if (filter.limit) qs.set('limit', String(filter.limit))
  return qs
}

export const wave1Api = {
  // Telemetry
  dashboardOverview: (signal?: AbortSignal) => req<DashboardOverview>('GET', '/api/dashboard/overview', undefined, signal),

  // Node groups & server metadata
  listServerGroups: (signal?: AbortSignal) => req<ServerGroup[]>('GET', '/api/server-groups', undefined, signal),
  createServerGroup: (payload: { name: string; color?: string; description?: string; sort_order?: number }) =>
    req<ServerGroup>('POST', '/api/server-groups', payload),
  updateServerGroup: (id: string, patch: { name?: string; color?: string; description?: string; sort_order?: number }) =>
    req<ServerGroup>('PATCH', `/api/server-groups/${encodeURIComponent(id)}`, patch),
  deleteServerGroup: (id: string) => req<{ ok: boolean }>('DELETE', `/api/server-groups/${encodeURIComponent(id)}`),
  listServersFiltered: async (filter: ServerFilterParams, signal?: AbortSignal): Promise<Server[]> => {
    const qs = new URLSearchParams()
    if (filter.group_id) qs.set('group_id', filter.group_id)
    if (filter.tag) qs.set('tag', filter.tag)
    if (filter.status) qs.set('status', filter.status)
    if (filter.q) qs.set('q', filter.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    const list = await req<Server[]>('GET', `/api/servers${suffix}`, undefined, signal)
    return Array.isArray(list) ? list.filter((s) => s && s.mode === 'agent') : []
  },
  updateServerMetadata: (id: string, patch: ServerMetadataPatch) =>
    req<{ ok: boolean }>('PATCH', `/api/servers/${encodeURIComponent(id)}`, patch),

  // Identity users
  listUsers: (signal?: AbortSignal) => req<{ users: PanelUser[] }>('GET', '/api/users', undefined, signal),
  createUser: (payload: CreatePanelUserInput) => req<PanelUser>('POST', '/api/users', payload),
  updateUser: (id: number, patch: UpdatePanelUserInput) => req<PanelUser>('PATCH', `/api/users/${id}`, patch),
  deleteUser: (id: number) => req<{ ok: boolean }>('DELETE', `/api/users/${id}`),

  // TOTP MFA
  mfaSetup: () => req<MFASetupResult>('POST', '/api/auth/mfa/setup', {}),
  mfaVerify: (code: string) => req<MFAVerifyResult>('POST', '/api/auth/mfa/verify', { code }),
  mfaDisable: (password: string, code: string) =>
    req<{ ok: boolean; enabled: boolean }>('POST', '/api/auth/mfa/disable', { password, code }),

  // Online sessions
  listSessions: (signal?: AbortSignal) => req<{ sessions: UserSession[] }>('GET', '/api/auth/sessions', undefined, signal),
  revokeSession: (id: string) => req<{ ok: boolean }>('DELETE', `/api/auth/sessions/${encodeURIComponent(id)}`),

  // Panel security settings
  getSecuritySettings: (signal?: AbortSignal) => req<PanelSecuritySettings>('GET', '/api/system/security', undefined, signal),
  updateSecuritySettings: (patch: UpdateSecuritySettingsInput) =>
    req<PanelSecuritySettings>('PUT', '/api/system/security', patch),

  // License management
  installLicense: (license: string) => req<SystemCapabilities>('POST', '/api/system/license', { license }),
  deleteLicense: () => req<SystemCapabilities>('DELETE', '/api/system/license'),

  // Multi-dimensional audit query & export
  queryAudit: (filter: Wave1AuditFilter, signal?: AbortSignal) => {
    const qs = buildAuditParams(filter)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return req<Wave1AuditPage>('GET', `/api/audit${suffix}`, undefined, signal)
  },
  auditExportUrl: (format: 'csv' | 'json', filter: Wave1AuditFilter) => {
    const qs = buildAuditParams({ ...filter, cursor: undefined, limit: undefined })
    qs.set('format', format)
    return `/api/audit/export?${qs.toString()}`
  },

  // Site live config
  siteLiveConfig: (siteId: number, signal?: AbortSignal) =>
    req<SiteLiveConfigResponse>('GET', `/api/sites/${siteId}/config/live`, undefined, signal),
}

export function extractNginxValidationDetails(err: unknown): {
  message: string
  line?: number
  output?: string
  diskRestored?: boolean
} {
  if (err instanceof ApiError) {
    const d = err.details && typeof err.details === 'object' ? (err.details as Record<string, unknown>) : null
    const line = typeof d?.line === 'number' && d.line > 0 ? d.line : undefined
    const output = typeof d?.output === 'string' && d.output.trim() ? d.output.trim() : undefined
    const diskRestored = typeof d?.disk_restored === 'boolean' ? d.disk_restored : undefined
    return { message: err.message, line, output, diskRestored }
  }
  return { message: err instanceof Error ? err.message : String(err) }
}
