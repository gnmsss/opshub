import { readAuditPage } from './auditRequest.mjs'
import { readWebEnvironment } from './webDetection.mjs'
import { readMetricHistory } from './metricValidity.mjs'
import type { HostAddressFields, PublicIPSource } from './serverIp.mjs'
import {
  extractApprovalRequired,
  type ApprovalRequiredEvent,
} from './approvalEvents.mjs'

export type { ApprovalRequiredEvent }

export type ApiErrorCode =
  | 'QUOTA_EXCEEDED'
  | 'FEATURE_REQUIRES_EE'
  | 'SOD_SELF_APPROVAL_FORBIDDEN'
  | 'APPROVAL_REQUIRED'
  | 'CONFLICT'
  | 'AGENT_RECONNECTING'
  | 'VALIDATION_ERROR'
  | 'MFA_REQUIRED'
  | 'SETUP_REQUIRED'
  | 'SETUP_TOKEN_INVALID'
  | 'SETUP_ALREADY_COMPLETED'
  | 'SETUP_DB_NOT_EMPTY'
  | 'SECRET_KEY_MISMATCH'
  | 'SYSTEM_UPGRADING'
  | 'UPGRADE_SIGNATURE_INVALID'
  | 'UPGRADE_EDITION_MISMATCH'
  | 'UPGRADE_PUBKEY_MISMATCH'
  | 'UPGRADE_PREFLIGHT_FAILED'
  | 'UPGRADE_IN_PROGRESS'
  | (string & {})

export interface StructuredApiErrorPayload {
  code?: ApiErrorCode
  message?: string
  resource?: string
  used?: number
  limit?: number
  edition?: 'ce' | 'ee'
  upgrade_required?: boolean
  request_id?: string
  details?: unknown
}

type ApiErrorListener = (err: ApiError) => void
const apiErrorListeners = new Set<ApiErrorListener>()

export function subscribeApiError(listener: ApiErrorListener): () => void {
  apiErrorListeners.add(listener)
  return () => {
    apiErrorListeners.delete(listener)
  }
}

export function notifyApiError(err: ApiError): void {
  apiErrorListeners.forEach((fn) => {
    try {
      fn(err)
    } catch {
      /* ignore listener failures */
    }
  })
}

type ApprovalRequiredListener = (ev: ApprovalRequiredEvent) => void
const approvalRequiredListeners = new Set<ApprovalRequiredListener>()

export function subscribeApprovalRequired(listener: ApprovalRequiredListener): () => void {
  approvalRequiredListeners.add(listener)
  return () => {
    approvalRequiredListeners.delete(listener)
  }
}

export function notifyApprovalRequired(ev: ApprovalRequiredEvent): void {
  approvalRequiredListeners.forEach((fn) => {
    try {
      fn(ev)
    } catch {
      /* ignore listener failures */
    }
  })
}

let activeOrgId = ''

export function setActiveOrgId(orgId: string): void {
  activeOrgId = orgId.trim()
}

export function getActiveOrgId(): string {
  return activeOrgId
}

export class ApiError extends Error {
  public code?: ApiErrorCode
  public resource?: string
  public used?: number
  public limit?: number
  public edition?: 'ce' | 'ee'
  public upgradeRequired?: boolean
  public requestId?: string
  public details?: unknown

  constructor(
    public status: number,
    message: string,
    envelope?: StructuredApiErrorPayload,
  ) {
    super(message)
    this.name = 'ApiError'
    if (envelope) {
      this.code = envelope.code
      this.resource = envelope.resource
      this.used = envelope.used
      this.limit = envelope.limit
      this.edition = envelope.edition
      this.upgradeRequired = envelope.upgrade_required
      this.requestId = envelope.request_id
      this.details = envelope.details
    }
  }
}

export function parseApiError(status: number, data: unknown, fallbackMessage: string): ApiError {
  const obj = data && typeof data === 'object' ? (data as Record<string, unknown>) : {}
  const rawErr = obj.error
  if (rawErr && typeof rawErr === 'object') {
    const env = rawErr as StructuredApiErrorPayload
    return new ApiError(status, env.message || fallbackMessage, env)
  }
  if (typeof obj.code === 'string' && obj.code) {
    return new ApiError(status, typeof obj.message === 'string' && obj.message ? obj.message : fallbackMessage, {
      code: obj.code,
      message: typeof obj.message === 'string' ? obj.message : fallbackMessage,
      details: obj.details,
      request_id: typeof obj.request_id === 'string' ? obj.request_id : undefined,
    })
  }
  const msg = typeof rawErr === 'string' && rawErr ? rawErr : fallbackMessage
  return new ApiError(status, msg)
}

export async function apiRequest<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  extraHeaders?: Record<string, string>,
): Promise<T> {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }
  if (activeOrgId) {
    headers['X-OpsHub-Org-Id'] = activeOrgId
  }
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    signal,
    headers: Object.keys(headers).length > 0 ? headers : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const data = await res.json().catch(() => ({}))
  if (signal?.aborted) throw new DOMException('Request canceled', 'AbortError')

  const approvalEv = extractApprovalRequired(res.status, data)
  if (approvalEv) {
    notifyApprovalRequired(approvalEv)
    const err = new ApiError(202, approvalEv.message, {
      code: 'APPROVAL_REQUIRED',
      message: approvalEv.message,
      request_id: approvalEv.request_id,
      details: {
        proposal_id: approvalEv.proposal_id,
        status: approvalEv.status,
        execution_mode: approvalEv.execution_mode,
        approvers_required: approvalEv.approvers_required,
      },
    })
    notifyApiError(err)
    throw err
  }

  if (!res.ok) {
    const err = parseApiError(res.status, data, res.statusText)
    if (res.status === 503 && err.code === 'SETUP_REQUIRED') {
      if (typeof window !== 'undefined' && window.location.pathname !== '/setup') {
        window.location.assign('/setup')
      }
      notifyApiError(err)
      throw err
    }
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.location.assign('/login')
    }
    notifyApiError(err)
    throw err
  }
  return data as T
}

const request = apiRequest

export interface User {
  id: number
  username: string
  org_id?: string
  display_name?: string
  email?: string
  role?: string
  status?: string
  is_admin_seat?: boolean
  mfa_enabled?: boolean
  totp_enabled?: boolean
}

export interface AuditEntry {
  id: number
  created_at: number
  actor_id: number
  username: string
  action: string
  target: string
  http_status: number
  outcome: 'pending' | 'legacy_recorded' | 'response_recorded' | 'interrupted'
  finished_at: number
}

export interface AuditPage {
  entries: AuditEntry[]
  next_before?: number
  health: { degraded: boolean; start_failures: number; finish_failures: number; last_failure_at: number }
}

export interface HostInfo extends HostAddressFields {
  hostname: string
  os: string
  platform: string
  platform_version: string
  kernel_version: string
  arch: string
  cpu_cores: number
  mem_total: number
  ip_addrs: string[] | null
  agent_version: string
  boot_time: number
}

export interface Metrics {
  cpu_status?: 'valid' | 'unavailable' | 'unknown'
  memory_status?: 'valid' | 'unavailable' | 'unknown'
  disk_status?: 'valid' | 'unavailable' | 'unknown'
  cpu_percent: number
  mem_used: number
  mem_total: number
  disk_used: number
  disk_total: number
  load1: number
  load5: number
  load15: number
  uptime: number
  network_status?: 'valid' | 'unavailable' | 'unknown'
  net_rx_bytes: number
  net_tx_bytes: number
  net_rx_rate: number
  net_tx_rate: number
  at: number
}

export interface Server {
  mode: 'agent' | 'ssh'
  id: string
  name: string
  group?: string
  group_id?: string
  group_name?: string
  tags?: string[]
  note?: string
  mtls_enabled?: boolean
  capabilities?: string[]
  host: HostInfo
  created_at: number
  last_seen_at: number | null
  online: boolean
  agent_control_tunnel_attached?: boolean
  connected_at?: number
  remote_addr?: string
  transport_peer?: string
  public_ip?: string
  lan_ip?: string
  public_ip_source?: PublicIPSource | ''
  metrics?: Metrics
}

export interface EnrollToken {
  token: string
  expires_at: number
  command: string
}

export interface FileEntry {
  name: string
  path: string
  size: number
  mode: string
  mode_string: string
  mod_time: number
  is_dir: boolean
  is_symlink: boolean
  link_target?: string
  owner: string
  group: string
}

export interface MetricPoint {
  network_status?: 'valid' | 'unavailable' | 'unknown'
  cpu_status?: 'valid' | 'unavailable' | 'unknown'
  memory_status?: 'valid' | 'unavailable' | 'unknown'
  disk_status?: 'valid' | 'unavailable' | 'unknown'
  ts: number
  cpu: number
  mem_used: number
  mem_total: number
  disk_used: number
  disk_total: number
  load1: number
  load5: number
  load15: number
  net_rx_rate: number
  net_tx_rate: number
}

export type MetricRange = '1h' | '6h' | '24h' | '7d' | '30d'

const q = (path: string) => encodeURIComponent(path)

export const api = {
  login: (username: string, password: string, totp_code?: string) =>
    request<User>('POST', '/api/auth/login', totp_code ? { username, password, totp_code } : { username, password }),
  logout: () => request<{ ok: boolean }>('POST', '/api/auth/logout'),
  me: () => request<User>('GET', '/api/auth/me'),
  changePassword: (old_password: string, new_password: string) =>
    request<{ ok: boolean }>('POST', '/api/auth/password', { old_password, new_password }),
  auditLogs: (before: number, signal?: AbortSignal) => readAuditPage(before, signal),
  // Existing consumers invoke Agent-only capabilities. SSH configuration has
  // its own endpoint and must never enter these operation selectors/counts.
  listServers: async () => {
    const list = await request<Server[]>('GET', '/api/servers')
    if (!Array.isArray(list) || list.some((server) => !server || !['agent', 'ssh'].includes(server.mode))) throw new Error('服务器类型无法核验')
    return list.filter((server) => server.mode === 'agent')
  },
  renameServer: (id: string, name: string) => request<{ ok: boolean }>('PATCH', `/api/servers/${id}`, { name }),
  deleteServer: (id: string) => request<{ ok: boolean }>('DELETE', `/api/servers/${id}`),
  createEnrollToken: () => request<EnrollToken>('POST', '/api/enroll-tokens'),
  metrics: (id: string, range: MetricRange, signal?: AbortSignal) => readMetricHistory(id, range, signal),

  listFiles: (id: string, path: string) =>
    request<{ path: string; entries: FileEntry[] }>('GET', `/api/servers/${id}/files?path=${q(path)}`),
  readFile: (id: string, path: string) =>
    request<{ info: FileEntry; content: string }>('GET', `/api/servers/${id}/files/content?path=${q(path)}`),
  writeFile: (id: string, path: string, content: string, create = false) =>
    request<FileEntry>('PUT', `/api/servers/${id}/files/content`, { path, content, create }),
  mkdir: (id: string, path: string) => request<{ ok: boolean }>('POST', `/api/servers/${id}/files/mkdir`, { path }),
  rename: (id: string, from: string, to: string) =>
    request<{ ok: boolean }>('POST', `/api/servers/${id}/files/rename`, { from, to }),
  remove: (id: string, paths: string[]) => request<{ ok: boolean }>('POST', `/api/servers/${id}/files/delete`, { paths }),
  chmod: (id: string, path: string, mode: string, recursive: boolean) =>
    request<{ ok: boolean }>('POST', `/api/servers/${id}/files/chmod`, { path, mode, recursive }),
  downloadUrl: (id: string, path: string) => `/api/servers/${id}/files/download?path=${q(path)}`,
}

/** Uploads a file with progress. Rejects with ApiError (status 409 = exists). */
export function uploadFile(
  id: string,
  path: string,
  file: File,
  overwrite: boolean,
  onProgress: (percent: number) => void,
): Promise<FileEntry> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', `/api/servers/${id}/files/upload?path=${q(path)}${overwrite ? '&overwrite=1' : ''}`)
    xhr.setRequestHeader('X-OpsHub-Upload', '1')
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(Math.round((e.loaded / e.total) * 100))
    xhr.onload = () => {
      let data: { error?: string } = {}
      try {
        data = JSON.parse(xhr.responseText)
      } catch {
        /* ignore */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data as FileEntry)
      else reject(new ApiError(xhr.status, data.error ?? xhr.statusText))
    }
    xhr.onerror = () => reject(new ApiError(0, '网络错误'))
    xhr.send(file)
  })
}

export function joinPath(dir: string, name: string): string {
  if (name.startsWith('/')) return name
  return (dir.endsWith('/') ? dir : dir + '/') + name
}

export function parentPath(p: string): string {
  if (p === '/' || !p) return '/'
  const i = p.replace(/\/+$/, '').lastIndexOf('/')
  return i <= 0 ? '/' : p.slice(0, i)
}

export function formatBytes(n: number): string {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1)
  return `${(n / 1024 ** i).toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d} 天 ${h} 小时`
  if (h > 0) return `${h} 小时 ${m} 分`
  return `${m} 分钟`
}

// ---- Docker ----

export interface DockerPort {
  ip?: string
  private_port: number
  public_port?: number
  type: string
}

export interface Container {
  id: string
  name: string
  image: string
  image_id: string
  command: string
  created: number
  state: string
  status: string
  ports: DockerPort[]
  labels: Record<string, string>
  project?: string
  service?: string
  server_id: string
  server_name: string
}

export interface ServerDocker {
  id: string
  name: string
  online: boolean
  docker: boolean
  error?: string
}

export interface ComposeProjectOverview {
  id?: string
  server_id: string
  server_name: string
  name: string
  work_dir: string
  compose_file: string
  managed: boolean
  status: 'running' | 'partial' | 'stopped'
  total: number
  running: number
  revision: number
  updated_at?: number
}

export interface ContainerStats {
  cpu_percent: number
  mem_usage: number
  mem_limit: number
  net_rx: number
  net_tx: number
}

export interface DockerImage {
  id: string
  tags: string[]
  size: number
  created: number
  in_use: number
  dangling: boolean
}

export interface DockerInfo {
  server_version: string
  api_version: string
  operating_system: string
  containers: number
  containers_running: number
  images: number
  docker_root_dir: string
  registry_mirrors: string[] | null
}

export interface AppParam {
  key: string
  label: string
  type: 'port' | 'password' | 'string'
  default: string
}

export interface AppTemplate {
  id: string
  name: string
  category: string
  description: string
  website: string
  web_port?: string
  params: AppParam[]
  compose: string
}

export type ContainerAction = 'start' | 'stop' | 'restart' | 'pause' | 'unpause' | 'kill'

const sp = (id: string) => `/api/servers/${id}/docker`

export const dockerApi = {
  overview: (serverId?: string, signal?: AbortSignal) =>
    request<{ servers: ServerDocker[]; containers: Container[]; compose_projects?: ComposeProjectOverview[] }>(
      'GET',
      `/api/docker/containers${serverId !== undefined ? `?server_id=${encodeURIComponent(serverId)}` : ''}`,
      undefined,
      signal,
    ),
  info: (id: string) => request<DockerInfo>('GET', `${sp(id)}/info`),
  stats: (id: string) => request<Record<string, ContainerStats>>('GET', `${sp(id)}/stats`),
  inspect: (id: string, cid: string) => request<Record<string, unknown>>('GET', `${sp(id)}/containers/${cid}`),
  action: (id: string, cid: string, action: ContainerAction) =>
    request<{ ok: boolean }>('POST', `${sp(id)}/containers/${cid}/${action}`),
  remove: (id: string, cid: string, volumes: boolean) =>
    request<{ ok: boolean }>('DELETE', `${sp(id)}/containers/${cid}?force=1${volumes ? '&volumes=1' : ''}`),
  batch: (action: ContainerAction | 'remove', targets: { server_id: string; container_id: string }[]) =>
    request<{ server_id: string; container_id: string; ok: boolean; error?: string }[]>(
      'POST',
      '/api/docker/containers/batch',
      { action, targets },
    ),
  images: (id: string) => request<DockerImage[]>('GET', `${sp(id)}/images`),
  removeImage: (id: string, iid: string, force: boolean) =>
    request<{ ok: boolean }>('DELETE', `${sp(id)}/images/${encodeURIComponent(iid)}${force ? '?force=1' : ''}`),
  pruneImages: (id: string) => request<{ reclaimed: number }>('POST', `${sp(id)}/images/prune`),
  apps: () => request<{ apps_dir: string; apps: AppTemplate[] }>('GET', '/api/apps'),
}

export type StreamEvent =
  | { type: 'log'; server_id: string; data: string }
  | { type: 'done'; server_id: string; ok: boolean; error: string; setup_diagnostic?: unknown }
  | { type: 'params'; params: Record<string, string>; dir: string }
  | { type: 'end' }

/** POSTs JSON and reads an NDJSON event stream (long-running operations). */
export async function streamEvents(path: string, body: unknown, onEvent: (e: StreamEvent) => void, extraHeaders?: Record<string, string>, signal?: AbortSignal) {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    signal,
    headers: { ...extraHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify(body ?? {}),
  })
  if (!res.ok || !res.body) {
    const data = await res.json().catch(() => ({}))
    throw new ApiError(res.status, data.error ?? res.statusText)
  }
  const reader = res.body.getReader()
  const dec = new TextDecoder()
  let buf = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (value) buf += dec.decode(value, { stream: true })
    let i
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim()
      buf = buf.slice(i + 1)
      if (line) onEvent(JSON.parse(line) as StreamEvent)
    }
    if (done) break
  }
}

export const streams = {
  pull: (image: string, server_ids: string[], on: (e: StreamEvent) => void) =>
    streamEvents('/api/docker/images/pull', { image, server_ids }, on),
  compose: (id: string, project: string, action: string, on: (e: StreamEvent) => void, actor: string, signal?: AbortSignal) =>
    streamEvents(`${sp(id)}/compose/${encodeURIComponent(project)}/${action}`, {}, on, { 'X-OpsHub-Compose-Actor': actor }, signal),
  installDocker: (id: string, mirror: string, on: (e: StreamEvent) => void) =>
    streamEvents(`${sp(id)}/install`, { mirror }, on),
  deployApp: (
    body: { app: string; name: string; server_ids: string[]; params: Record<string, string> },
    on: (e: StreamEvent) => void,
  ) => streamEvents('/api/apps/deploy', body, on),
}

// ---- Websites ----

export interface WebEnv {
  nginx_bin?: string
  nginx_conf_dir?: string
  server_id: string
  mode: 'docker' | 'native'
  base_dir: string
  http_port: number
  https_port: number
  nginx_version: string
  created_at: number
}

export interface WebDetection {
  native_nginx_bin?: string
  native_nginx_conf?: string
  native_conf_dir?: string
  native_candidates?: {path: string; status: string}[]
  config_candidates?: {path: string; status: string}[]
  external_containers_status?: string
  external_web_containers?: {name:string; image:string; ports:{ip?:string; private_port:number; public_port?:number; type:string}[]; network_mode?:string; uses_web_ports:boolean}[]
  docker_status?: 'verified' | 'unknown' | 'not_checked'
  native_status?: 'verified' | 'path_missing' | 'unknown' | 'not_checked'
  config_status?: 'include_verified' | 'include_missing' | 'file_missing' | 'unknown' | 'not_checked'
  docker: boolean
  native_nginx: boolean
  native_version?: string
  conf_d_included: boolean
}

export interface ServerWebEnv {
  server_id: string
  server_name: string
  online: boolean
  env: WebEnv | null
}

export interface SiteRateLimitConfig {
  enabled: boolean
  requests_per_second: number
  burst: number
  nodelay?: boolean
}

export interface SiteHotlinkConfig {
  enabled: boolean
  extensions?: string[]
  allowed_referers?: string[]
  allow_empty_referer: boolean
}

export interface SiteConfig {
  root?: string
  spa?: boolean
  upstream?: string
  preserve_host: boolean
  redirect_url?: string
  redirect_code?: number
  keep_path?: boolean
  max_body_mb: number
  gzip: boolean
  force_https: boolean
  hsts: boolean
  extra?: string
  app_instance_id?: string
  rewrite_preset?: string
  default_docs?: string[]
  rate_limit?: SiteRateLimitConfig
  hotlink_protection?: SiteHotlinkConfig
}

export type SiteType = 'static' | 'proxy' | 'redirect' | 'php' | 'app'

export interface Site {
  id: number
  server_id: string
  server_name: string
  online: boolean
  http_port: number
  https_port: number
  name: string
  domains: string[]
  type: SiteType
  config: SiteConfig
  app_instance_id?: string
  rewrite_preset?: string
  default_docs?: string[]
  rate_limit?: SiteRateLimitConfig
  hotlink_protection?: SiteHotlinkConfig
  cert_issuer: '' | 'letsencrypt' | 'letsencrypt_dns01' | 'custom'
  cert_domains: string[]
  cert_not_after: number
  cert_auto_renew: boolean
  cert_error: string
  cert_challenge_type?: 'http-01' | 'dns-01' | ''
  cert_dns_credential_id?: string
  created_at: number
  updated_at: number
}

export interface SiteInput {
  server_id: string
  domains: string[]
  type: SiteType
  config: SiteConfig
}

export interface NginxDiscoverySource {
  path: string
  canonical_path?: string
  line?: number
  end_line?: number
}

export interface NginxDiscoveryCertificate {
  path: string
  status: string
  not_after_unix?: number
  dns_names?: string[]
  common_name?: string
  issuer?: string
  fingerprint_sha256?: string
}

export interface NginxDiscoveryEntry {
  id: string
  protocol: 'http' | 'stream'
  names?: string[]
  kinds?: string[]
  sources?: NginxDiscoverySource[]
  listeners?: { address?: string; port?: number; transport?: string; ssl?: boolean; http2?: boolean; http3?: boolean; proxy_protocol?: boolean; default_server?: boolean }[]
  routes?: { location?: string; kind: string; target?: string; upstream_members?: string[]; sni?: string; source?: NginxDiscoverySource }[]
  certificates?: NginxDiscoveryCertificate[]
  http_redirect_to_https?: boolean
  preview?: string
  tls_passthrough?: boolean
  conflict?: boolean
}

export interface NginxDiscovery {
  server_id: string
  server_name: string
  status: 'pending' | 'ready' | 'partial' | 'not_detected' | 'permission_denied' | 'unsupported' | 'offline' | 'unavailable'
  discovery_mode?: 'static_fallback' | 'nginx_t'
  truncated?: boolean
  warnings?: string[]
  observed_at?: number
  refreshing: boolean
  stale?: boolean
  entries: NginxDiscoveryEntry[]
}

export const webApi = {
  envs: () => request<ServerWebEnv[]>('GET', '/api/web/envs'),
  env: (id: string, signal?: AbortSignal) => readWebEnvironment(id, signal),
  sites: () => request<Site[]>('GET', '/api/sites'),
  nginxDiscovery: (scope: string, refresh: boolean, signal?: AbortSignal) =>
    request<NginxDiscovery[]>('GET', `/api/sites/discovered?refresh=${refresh ? '1' : '0'}${scope === 'all' ? '' : `&server_id=${q(scope)}`}`, undefined, signal),
  createSite: (input: SiteInput) => request<Site>('POST', '/api/sites', input),
  updateSite: (id: number, input: SiteInput) => request<Site>('PUT', `/api/sites/${id}`, input),
  deleteSite: (id: number, removeRoot: boolean) =>
    request<{ ok: boolean }>('DELETE', `/api/sites/${id}${removeRoot ? '?remove_root=1' : ''}`),
  config: (id: number) => request<{ config: string }>('GET', `/api/sites/${id}/config`),
  logs: (id: number, kind: 'access' | 'error', lines = 300) =>
    request<{ log: string }>('GET', `/api/sites/${id}/logs?kind=${kind}&lines=${lines}`),
  uploadCert: (id: number, cert: string, key: string) =>
    request<{ missing: string[]; tls_observation?: 'not_observed' | 'local_observation_unverified' | 'agent_loopback_expected_leaf_observed' }>('POST', `/api/sites/${id}/cert/upload`, { cert, key }),
  removeCert: (id: number) => request<{ ok: boolean }>('DELETE', `/api/sites/${id}/cert`),
  setAutoRenew: (id: number, auto_renew: boolean) =>
    request<{ ok: boolean }>('PATCH', `/api/sites/${id}/cert`, { auto_renew }),
  acmeEmail: () => request<{ email: string }>('GET', '/api/settings/acme'),
}

export const webStreams = {
  setupEnv: (
    id: string,
    body: { mode: string; base_dir: string; http_port: number; https_port: number },
    on: (e: StreamEvent) => void,
  ) => streamEvents(`/api/servers/${id}/web/env`, body, on),
  issueCert: (
    siteId: number,
    email: string,
    on: (e: StreamEvent) => void,
    opts?: { challenge_type?: 'http-01' | 'dns-01'; dns_credential_id?: string },
  ) =>
    streamEvents(
      `/api/sites/${siteId}/cert/issue`,
      {
        email,
        ...(opts?.challenge_type ? { challenge_type: opts.challenge_type } : {}),
        ...(opts?.dns_credential_id ? { dns_credential_id: opts.dns_credential_id } : {}),
      },
      on,
    ),
}

/** Public URL of a site (first domain, scheme by certificate, non-default ports). */
export function siteUrl(s: Site) {
  const https = s.cert_issuer !== ''
  const port = https ? s.https_port : s.http_port
  const def = https ? 443 : 80
  return `${https ? 'https' : 'http'}://${s.domains[0]}${port === def ? '' : `:${port}`}`
}

// ---- Databases ----

export type DBType = 'mysql' | 'postgres' | 'redis' | 'mongodb'

export interface DBInstance {
  id: number
  server_id: string
  server_name: string
  online: boolean
  name: string
  type: DBType
  mode: 'container' | 'host'
  container?: string
  host?: string
  port?: number
  username: string
  auth_source?: string
  version: string
  created_at: number
}

export interface DBCandidate {
  container: string
  image: string
  type: DBType
  state: string
  username: string
  has_password: boolean
  managed: boolean
}

export interface DBDatabase {
  name: string
  size: number
  keys?: number
  system: boolean
}

export interface DBUser {
  name: string
  host?: string
  system: boolean
}

export interface DBInstanceInput {
  server_id?: string
  name?: string
  type?: DBType
  mode?: 'container' | 'host'
  container?: string
  host?: string
  port?: number
  username?: string
  password?: string
  auth_source?: string
  from_container?: boolean
}

const di = (id: number) => `/api/db/instances/${id}`

export const dbApi = {
  instances: () => request<DBInstance[]>('GET', '/api/db/instances'),
  discover: (serverId: string) => request<DBCandidate[]>('GET', `/api/db/discover?server_id=${serverId}`),
  create: (input: DBInstanceInput) => request<DBInstance>('POST', '/api/db/instances', input),
  update: (id: number, input: DBInstanceInput) => request<DBInstance>('PUT', di(id), input),
  remove: (id: number) => request<{ ok: boolean }>('DELETE', di(id)),
  info: (id: number) => request<Record<string, string>>('GET', `${di(id)}/info`),
  databases: (id: number) => request<DBDatabase[]>('GET', `${di(id)}/databases`),
  createDatabase: (id: number, name: string, user: string, password: string) =>
    request<{ ok: boolean }>('POST', `${di(id)}/databases`, { name, user, password }),
  dropDatabase: (id: number, name: string) => request<{ ok: boolean }>('DELETE', `${di(id)}/databases/${name}`),
  users: (id: number) => request<DBUser[]>('GET', `${di(id)}/users`),
  setPassword: (id: number, user: string, host: string, password: string) =>
    request<{ ok: boolean }>('POST', `${di(id)}/users/password`, { user, host, password }),
  dropUser: (id: number, user: string, host?: string) =>
    request<{ ok: boolean }>('DELETE', `${di(id)}/users/${user}${host ? `?host=${encodeURIComponent(host)}` : ''}`),
  backup: (id: number, database: string, storage_id: number) =>
    request<BackupRecord>('POST', `${di(id)}/backup`, { database, storage_id }),
}

/** Uploads a .sql / .sql.gz file into a database, with progress. */
export function importSQL(id: number, db: string, file: File, onProgress: (p: number) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', `${di(id)}/databases/${db}/import?filename=${encodeURIComponent(file.name)}`)
    xhr.setRequestHeader('X-OpsHub-Upload', '1')
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(Math.round((e.loaded / e.total) * 100))
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) return resolve()
      let msg = xhr.statusText
      try {
        msg = JSON.parse(xhr.responseText).error ?? msg
      } catch {
        /* ignore */
      }
      reject(new ApiError(xhr.status, msg))
    }
    xhr.onerror = () => reject(new ApiError(0, '网络错误'))
    xhr.send(file)
  })
}

// ---- Backups ----

export interface StorageConfig {
  dir?: string
  endpoint?: string
  region?: string
  bucket?: string
  access_key?: string
  secret_key?: string
  prefix?: string
  insecure?: boolean
  path_style?: boolean
}

export interface BackupStorage {
  id: number
  name: string
  type: 'server' | 's3'
  config: StorageConfig
  secret_key_set: boolean
  created_at: number
}

export type BackupKind = 'mysql' | 'postgres' | 'redis' | 'dir'

export interface BackupSource {
  instance_id?: number
  database?: string
  path?: string
}

export interface Schedule {
  kind: 'hourly' | 'daily' | 'weekly'
  every?: number
  hour: number
  minute: number
  weekday?: number
}

export interface BackupRecord {
  id: number
  job_id: number | null
  server_id: string
  server_name?: string
  kind: BackupKind | 'mongodb' | 'site'
  source: BackupSource
  label: string
  storage_id: number
  storage_name?: string
  location: string
  size: number
  status: 'running' | 'success' | 'failed'
  error: string
  started_at: number
  finished_at: number
  sha256?: string
  verify_outcome?: string
  artifact_sha256?: string
  storage_revision?: number
}

export interface BackupJob {
  id: number
  name: string
  server_id: string
  server_name: string
  kind: BackupKind
  source: BackupSource
  label: string
  storage_id: number
  schedule: Schedule
  cron_expr?: string
  keep: number
  enabled: boolean
  next_run_at: number
  last_run_at: number
  last_record: BackupRecord | null
}

export interface BackupJobInput {
  name: string
  server_id: string
  kind: BackupKind
  source: BackupSource
  storage_id: number
  schedule: Schedule
  cron_expr?: string
  keep: number
  enabled: boolean
}

export const backupApi = {
  storages: () => request<BackupStorage[]>('GET', '/api/backup/storages'),
  createStorage: (s: Partial<BackupStorage>) => request<BackupStorage>('POST', '/api/backup/storages', s),
  updateStorage: (id: number, s: Partial<BackupStorage>) => request<BackupStorage>('PUT', `/api/backup/storages/${id}`, s),
  deleteStorage: (id: number) => request<{ ok: boolean }>('DELETE', `/api/backup/storages/${id}`),
  jobs: () => request<BackupJob[]>('GET', '/api/backup/jobs'),
  createJob: (j: BackupJobInput) => request<BackupJob>('POST', '/api/backup/jobs', j),
  updateJob: (id: number, j: BackupJobInput) => request<BackupJob>('PUT', `/api/backup/jobs/${id}`, j),
  deleteJob: (id: number) => request<{ ok: boolean }>('DELETE', `/api/backup/jobs/${id}`),
  runJob: (id: number) => request<BackupRecord>('POST', `/api/backup/jobs/${id}/run`),
  runOnce: (j: Omit<BackupJobInput, 'name' | 'schedule' | 'keep' | 'enabled'>) =>
    request<BackupRecord>('POST', '/api/backup/run', j),
  records: (jobId?: number) => request<BackupRecord[]>('GET', `/api/backup/records${jobId ? `?job_id=${jobId}` : ''}`),
  restore: (id: number, body?: { confirm_target: string; require_confirm?: boolean }) =>
    request<{ ok: boolean }>('POST', `/api/backup/records/${id}/restore`, body),
  deleteRecord: (id: number) => request<{ ok: boolean }>('DELETE', `/api/backup/records/${id}`),
  downloadUrl: (id: number) => `/api/backup/records/${id}/download`,
}

const WEEKDAYS = ['周日', '周一', '周二', '周三', '周四', '周五', '周六']
const pad = (n: number) => String(n).padStart(2, '0')

export function describeSchedule(s: Schedule) {
  const t = `${pad(s.hour)}:${pad(s.minute)}`
  if (s.kind === 'hourly') return `每 ${s.every} 小时（第 ${pad(s.minute)} 分）`
  if (s.kind === 'weekly') return `每${WEEKDAYS[s.weekday ?? 0]} ${t}`
  return `每天 ${t}`
}
