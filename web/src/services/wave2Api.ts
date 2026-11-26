import { ApiError, notifyApiError, parseApiError } from '../api'

async function w2Request<T>(
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  body?: unknown,
  opts?: { signal?: AbortSignal; suppressGlobalError?: boolean },
): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    signal: opts?.signal,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = parseApiError(res.status, data, res.statusText)
    if (!opts?.suppressGlobalError) notifyApiError(err)
    throw err
  }
  return data as T
}

export interface ComposeStreamEvent {
  type: 'log' | 'done' | 'end'
  data?: string
  ok?: boolean
  error?: string
  project?: ComposeProjectSummary
}

async function streamNDJSON(
  method: 'POST' | 'PUT',
  path: string,
  body: unknown,
  onEvent: (event: ComposeStreamEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    const err = parseApiError(res.status, data, res.statusText)
    notifyApiError(err)
    throw err
  }
  const ct = res.headers.get('content-type') || ''
  if (!ct.includes('ndjson') || !res.body) {
    const json = await res.json().catch(() => ({}))
    onEvent({ type: 'done', ok: true, project: json as ComposeProjectSummary })
    return
  }
  const reader = res.body.getReader()
  const dec = new TextDecoder()
  let buf = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (value) buf += dec.decode(value, { stream: true })
    let idx: number
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim()
      buf = buf.slice(idx + 1)
      if (!line) continue
      try {
        onEvent(JSON.parse(line) as ComposeStreamEvent)
      } catch {
        onEvent({ type: 'log', data: line })
      }
    }
    if (done) break
  }
}

// ============================================================================
// 1. Multi-Language Runtime Hosting
// ============================================================================

export type RuntimeLanguage = 'php' | 'node' | 'python' | 'java'
export type RuntimeMode = 'docker' | 'native'

export interface RuntimeVersionOption {
  version: string
  lts?: boolean
  docker_image: string
  native_hint: string
  default_port?: number
}

export interface RuntimeLanguageSpec {
  language: RuntimeLanguage
  display_name: string
  modes: RuntimeMode[]
  versions: RuntimeVersionOption[]
  default_extensions?: string[]
  supports_php_ini?: boolean
}

export interface RuntimeCatalogResponse {
  compilation_free: boolean
  default_php_extensions: string[]
  languages: RuntimeLanguageSpec[]
}

export interface PHPINIConfig {
  memory_limit: string
  upload_max_filesize: string
  post_max_size: string
  max_execution_time: number
}

export interface RuntimeMeta {
  docker_image?: string
  extensions?: string[]
  php_ini?: PHPINIConfig
  fpm_port?: number
  fpm_socket?: string
  systemd_unit?: string
  detected_from?: string
  error_message?: string
}

export interface RuntimeInstallation {
  id: string
  org_id: string
  server_id: string
  language: RuntimeLanguage
  version: string
  mode: RuntimeMode
  install_path: string
  status: 'installing' | 'installed' | 'failed' | 'removing'
  meta: RuntimeMeta
  created_at: number
  updated_at: number
}

export interface AppInstance {
  id: string
  org_id: string
  server_id: string
  name: string
  language: RuntimeLanguage
  runtime_version: string
  mode: RuntimeMode
  root_dir: string
  start_argv: string[]
  port: number
  env_keys?: string[]
  run_as_user: string
  auto_restart: boolean
  status: 'running' | 'stopped' | 'starting' | 'error'
  pid_or_container_id?: string
  upstream_target?: string
  revision: number
  key_version: number
  created_at: number
  updated_at: number
}

export interface CreateAppInstanceInput {
  server_id: string
  name: string
  language: RuntimeLanguage
  runtime_version: string
  mode: RuntimeMode
  root_dir: string
  start_argv: string[]
  port: number
  env?: Record<string, string>
  run_as_user?: string
  auto_restart?: boolean
}

export interface UpdateAppInstanceInput {
  name?: string
  runtime_version?: string
  mode?: RuntimeMode
  root_dir?: string
  start_argv?: string[]
  port?: number
  env?: Record<string, string>
  clear_env?: boolean
  run_as_user?: string
  auto_restart?: boolean
}

// ============================================================================
// 2. Site Rewrite Presets, Revisions & DNS-01 Credentials
// ============================================================================

export interface RewritePreset {
  id: string
  name: string
  description: string
  snippet: string
}

export interface SiteConfigRevision {
  id: string
  org_id: string
  site_id: number
  config_text: string
  comment: string
  actor: string
  created_at: number
}

export interface SiteRevisionRollbackResponse {
  ok: boolean
  rolled_back_to: string
  recorded_revision?: SiteConfigRevision
  restored_config_len: number
}

export type DNSProviderType = 'aliyun' | 'dnspod' | 'cloudflare'

export interface DNSCredential {
  id: string
  org_id: string
  name: string
  provider: DNSProviderType
  credential_hint: string
  configured_fields: string[]
  revision: number
  key_version: number
  created_at: number
  updated_at: number
}

export interface DNSCredentialSecrets {
  access_key_id?: string
  access_key_secret?: string
  secret_id?: string
  secret_key?: string
  api_token?: string
  endpoint?: string
}

// ============================================================================
// 3. HostOps: Systemd Services, Processes, Ports, Firewall, File Tools & Trash
// ============================================================================

export interface SystemdUnitItem {
  name: string
  description: string
  load_state: string
  active_state: string
  sub_state: string
  unit_file_state: string
  enabled: boolean
  main_pid?: number
  memory_bytes?: number
  active_enter_ts?: number
}

export interface ListServicesResponse {
  systemd_available: boolean
  units: SystemdUnitItem[]
}

export interface ServiceLogsResponse {
  unit: string
  lines: number
  truncated: boolean
  entries: { line: string; truncated?: boolean }[]
}

export interface ProcessItem {
  pid: number
  ppid: number
  user: string
  cpu_percent: number
  mem_percent: number
  rss_bytes: number
  stat: string
  command: string
}

export interface ListeningPortItem {
  protocol: string
  local_addr: string
  port: number
  pid?: number
  process?: string
  state?: string
}

export interface ListProcessesResponse {
  processes: ProcessItem[]
  ports?: ListeningPortItem[]
}

export interface ListPortsResponse {
  ports: ListeningPortItem[]
}

export interface FirewallRuleItem {
  id: string
  direction: 'in' | 'out' | string
  action: 'allow' | 'deny' | 'reject'
  protocol: 'tcp' | 'udp' | 'both' | 'any'
  port_spec: string
  source_cidr: string
  zone?: string
  comment?: string
  protects_ssh: boolean
  raw_spec?: string
}

export interface FirewallStatusResponse {
  backend: 'ufw' | 'firewalld' | 'iptables' | 'none'
  enabled: boolean
  default_incoming: string
  default_outgoing: string
  ruleset_hash: string
  detected_ssh_ports: number[]
  detected_panel_ports: number[]
  protected_ports: number[]
  rules: FirewallRuleItem[]
}

export interface LockoutConfirmDetails {
  confirm_token: string
  expires_at: number
  affected_ports: number[]
  warning: string
  action_summary: string
  ruleset_hash: string
}

export function extractLockoutConfirmDetails(err: unknown): LockoutConfirmDetails | null {
  if (!(err instanceof ApiError)) return null
  if (err.status !== 409) return null
  const code = String(err.code || '')
  const details = err.details as Record<string, unknown> | undefined
  if (code !== 'LOCKOUT_CONFIRM_REQUIRED' && !details?.confirm_token) return null
  if (!details || typeof details.confirm_token !== 'string') return null
  return {
    confirm_token: details.confirm_token,
    expires_at: typeof details.expires_at === 'number' ? details.expires_at : 0,
    affected_ports: Array.isArray(details.affected_ports)
      ? details.affected_ports.filter((n): n is number => typeof n === 'number')
      : [],
    warning: typeof details.warning === 'string' ? details.warning : err.message,
    action_summary: typeof details.action_summary === 'string' ? details.action_summary : '',
    ruleset_hash: typeof details.ruleset_hash === 'string' ? details.ruleset_hash : '',
  }
}

export interface FileSearchHit {
  name: string
  path: string
  size: number
  is_dir: boolean
  mod_time: number
  line_number?: number
  line_preview?: string
}

export interface FileSearchResponse {
  root_dir: string
  hits: FileSearchHit[]
  truncated: boolean
}

export interface FileTrashRecord {
  id: string
  org_id?: string
  server_id?: string
  original_path: string
  trash_path: string
  is_dir: boolean
  size_bytes: number
  deleted_by: string
  deleted_at: number
  expires_at: number
  restored_at?: number
}

// ============================================================================
// 4. Host Scheduled Tasks (Cron)
// ============================================================================

export type CronTaskType = 'shell' | 'url' | 'log_rotate' | 'backup_trigger'

export interface CronPreviewResponse {
  valid: boolean
  cron_expr: string
  timezone: string
  description: string
  next_runs: string[]
}

export interface CronShellPayload {
  script: string
  work_dir?: string
}

export interface CronURLPayload {
  url: string
  method?: string
  headers?: Record<string, string>
  body?: string
  expected_status?: number
}

export interface CronLogRotatePayload {
  path: string
  keep?: number
  compress?: boolean
  truncate?: boolean
}

export interface CronBackupTriggerPayload {
  backup_job_id: number
}

export type CronPayload =
  | CronShellPayload
  | CronURLPayload
  | CronLogRotatePayload
  | CronBackupTriggerPayload

export interface CronJobRecord {
  id: string
  org_id: string
  server_id: string
  name: string
  task_type: CronTaskType
  cron_expr: string
  description?: string
  timezone: string
  payload: Record<string, unknown>
  enabled: boolean
  timeout_seconds: number
  last_run_at: number
  last_status: string
  next_run_at: number
  created_at: number
  updated_at: number
}

export interface CronExecutionRecord {
  id: string
  org_id: string
  job_id: string
  server_id: string
  trigger: string
  started_at: number
  finished_at: number
  duration_ms: number
  exit_code: number
  status: 'running' | 'succeeded' | 'failed'
  output_text: string
}

// ============================================================================
// 5. Compose Online Editor
// ============================================================================

export interface ComposeProjectSummary {
  name: string
  server_id: string
  work_dir: string
  compose_file: string
  revision: number
  managed: boolean
  updated_at: number
}

export interface ComposeProjectFiles {
  project: string
  server_id: string
  work_dir: string
  compose_file: string
  compose_yaml: string
  env_content: string
  env_masked: boolean
  env_keys?: string[]
  revision: number
  managed: boolean
  updated_at: number
}

// ============================================================================
// 6. Automated Alerting & 7-Channel 1-Click Test
// ============================================================================

export type AlertMetricType =
  | 'cpu'
  | 'memory'
  | 'disk'
  | 'load'
  | 'host_offline'
  | 'container_exit'
  | 'backup_failed'
  | 'ssl_expiring'

export type AlertOperator = 'gt' | 'gte' | 'lt' | 'lte' | 'eq'
export type AlertSeverity = 'critical' | 'warning' | 'info'

export interface AlertRuleScope {
  server_ids?: string[]
  group_ids?: string[]
}

export interface AlertRuleRecord {
  id: string
  org_id: string
  name: string
  metric_type: AlertMetricType
  operator: AlertOperator
  threshold: number
  duration_seconds: number
  silence_seconds: number
  severity: AlertSeverity
  notify_on_recovery: boolean
  channel_ids: string[]
  scope: AlertRuleScope
  enabled: boolean
  builtin: boolean
  created_at: number
  updated_at: number
}

export interface AlertEventRecord {
  id: string
  org_id: string
  rule_id: string
  rule_name: string
  server_id: string
  server_name: string
  target_ref: string
  severity: AlertSeverity
  state: 'firing' | 'resolved'
  current_value: number
  threshold_value: number
  message: string
  fired_at: number
  resolved_at: number
  last_notified_at: number
  delivery_status: 'sent' | 'failed' | 'no_channel' | string
  delivery_error: string
}

export interface AlertEventsSummary {
  active_total: number
  critical: number
  warning: number
  info: number
}

export interface AlertEventsResponse {
  events: AlertEventRecord[]
  summary: AlertEventsSummary
}

export interface NotificationChannelSummary {
  id: string
  name: string
  provider: string
  schema_version: number
  revision: number
  enabled: boolean
  configured: boolean
  created_at: number
  updated_at: number
  last_test_at?: number
  last_test_status?: 'ok' | 'failed' | ''
  last_test_error?: string
}

export interface ChannelDirectTestResponse {
  ok: boolean
  code?: string
  error?: string
  channel?: NotificationChannelSummary
  last_test_at?: number
  last_test_status?: 'ok' | 'failed' | ''
  last_test_error?: string
}

// ============================================================================
// 7. Unified System Settings
// ============================================================================

export interface SystemSettingsRecord {
  panel_name: string
  timezone: string
  language: string
  default_theme: 'dark' | 'light' | 'system'
  metrics_retention_days: number
  audit_retention_days: number
  check_updates_enabled: boolean
  revision: number
  updated_at: number
}

export interface SystemSettingsInput {
  panel_name?: string
  timezone?: string
  language?: string
  default_theme?: 'dark' | 'light' | 'system'
  metrics_retention_days?: number
  audit_retention_days?: number
  check_updates_enabled?: boolean
}

// ============================================================================
// API Methods (All 63 Wave 2 Routes)
// ============================================================================

const enc = encodeURIComponent

export const wave2Api = {
  // ---- 1. Runtimes ----
  runtimeCatalog: (signal?: AbortSignal) =>
    w2Request<RuntimeCatalogResponse>('GET', '/api/runtimes/catalog', undefined, { signal }),
  listServerRuntimes: (serverId: string, signal?: AbortSignal) =>
    w2Request<RuntimeInstallation[]>('GET', `/api/servers/${enc(serverId)}/runtimes`, undefined, { signal }),
  installServerRuntime: (serverId: string, body: { language: RuntimeLanguage; version: string; mode: RuntimeMode }) =>
    w2Request<RuntimeInstallation>('POST', `/api/servers/${enc(serverId)}/runtimes/install`, body),
  uninstallServerRuntime: (serverId: string, rid: string) =>
    w2Request<{ ok: boolean }>('DELETE', `/api/servers/${enc(serverId)}/runtimes/${enc(rid)}`),
  detectServerRuntimes: (serverId: string) =>
    w2Request<RuntimeInstallation[]>('POST', `/api/servers/${enc(serverId)}/runtimes/detect`, {}),
  getPHPINI: (serverId: string, rid: string) =>
    w2Request<{ path: string; config: PHPINIConfig }>('GET', `/api/servers/${enc(serverId)}/runtimes/${enc(rid)}/php-ini`),
  updatePHPINI: (serverId: string, rid: string, config: PHPINIConfig) =>
    w2Request<{ path: string; config: PHPINIConfig }>('PUT', `/api/servers/${enc(serverId)}/runtimes/${enc(rid)}/php-ini`, config),
  listAppInstances: (params?: { server_id?: string; language?: string }, signal?: AbortSignal) => {
    const qs = new URLSearchParams()
    if (params?.server_id) qs.set('server_id', params.server_id)
    if (params?.language) qs.set('language', params.language)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return w2Request<AppInstance[]>('GET', `/api/runtimes/instances${suffix}`, undefined, { signal })
  },
  createAppInstance: (body: CreateAppInstanceInput) =>
    w2Request<AppInstance>('POST', '/api/runtimes/instances', body),
  updateAppInstance: (iid: string, body: UpdateAppInstanceInput) =>
    w2Request<AppInstance>('PATCH', `/api/runtimes/instances/${enc(iid)}`, body),
  deleteAppInstance: (iid: string) =>
    w2Request<{ ok: boolean }>('DELETE', `/api/runtimes/instances/${enc(iid)}`),
  controlAppInstance: (iid: string, action: 'start' | 'stop' | 'restart') =>
    w2Request<AppInstance>('POST', `/api/runtimes/instances/${enc(iid)}/${action}`, {}),
  appInstanceLogs: (iid: string, lines = 200) =>
    w2Request<{ log: string }>('GET', `/api/runtimes/instances/${enc(iid)}/logs?lines=${lines}`),

  // ---- 2. Sites & DNS Credentials ----
  rewritePresets: (signal?: AbortSignal) =>
    w2Request<RewritePreset[]>('GET', '/api/sites/rewrite-presets', undefined, { signal }),
  siteRevisions: (siteId: number, signal?: AbortSignal) =>
    w2Request<SiteConfigRevision[]>('GET', `/api/sites/${siteId}/revisions`, undefined, { signal }),
  rollbackSiteRevision: (siteId: number, revId: string) =>
    w2Request<SiteRevisionRollbackResponse>('POST', `/api/sites/${siteId}/revisions/${enc(revId)}/rollback`, {}),
  listDNSCredentials: (signal?: AbortSignal) =>
    w2Request<DNSCredential[]>('GET', '/api/dns-credentials', undefined, { signal }),
  createDNSCredential: (body: { name: string; provider: DNSProviderType; credentials: DNSCredentialSecrets }) =>
    w2Request<DNSCredential>('POST', '/api/dns-credentials', body),
  updateDNSCredential: (id: string, body: { name?: string; credentials?: DNSCredentialSecrets }) =>
    w2Request<DNSCredential>('PATCH', `/api/dns-credentials/${enc(id)}`, body),
  deleteDNSCredential: (id: string) =>
    w2Request<{ ok: boolean }>('DELETE', `/api/dns-credentials/${enc(id)}`),

  // ---- 3. HostOps ----
  listServices: (serverId: string, params?: { status?: string; q?: string }, signal?: AbortSignal) => {
    const qs = new URLSearchParams()
    if (params?.status) qs.set('status', params.status)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return w2Request<ListServicesResponse>('GET', `/api/servers/${enc(serverId)}/services${suffix}`, undefined, { signal })
  },
  serviceAction: (
    serverId: string,
    unit: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'enable' | 'disable',
  ) => w2Request<{ ok: boolean; unit: string }>('POST', `/api/servers/${enc(serverId)}/services/${enc(unit)}/${action}`, {}),
  serviceLogs: (serverId: string, unit: string, lines = 200, since?: string) => {
    const qs = new URLSearchParams({ lines: String(lines) })
    if (since) qs.set('since', since)
    return w2Request<ServiceLogsResponse>(
      'GET',
      `/api/servers/${enc(serverId)}/services/${enc(unit)}/logs?${qs.toString()}`,
    )
  },
  listProcesses: (serverId: string, includePorts = false, signal?: AbortSignal) =>
    w2Request<ListProcessesResponse>(
      'GET',
      `/api/servers/${enc(serverId)}/processes${includePorts ? '?ports=true' : ''}`,
      undefined,
      { signal },
    ),
  killProcess: (serverId: string, pid: number, signalName: 'TERM' | 'KILL' | 'HUP' | 'INT' = 'TERM') =>
    w2Request<{ ok: boolean; pid: number }>('POST', `/api/servers/${enc(serverId)}/processes/${pid}/kill`, {
      signal: signalName,
    }),
  listPorts: (serverId: string, signal?: AbortSignal) =>
    w2Request<ListPortsResponse>('GET', `/api/servers/${enc(serverId)}/ports`, undefined, { signal }),

  getFirewall: (serverId: string, signal?: AbortSignal) =>
    w2Request<FirewallStatusResponse>('GET', `/api/servers/${enc(serverId)}/firewall`, undefined, { signal }),
  toggleFirewall: (
    serverId: string,
    body: {
      enabled: boolean
      ensure_ssh_allowed?: boolean
      expected_ruleset_hash?: string
      confirm_token?: string
      confirm_target?: string
    },
  ) =>
    w2Request<FirewallStatusResponse>('POST', `/api/servers/${enc(serverId)}/firewall/toggle`, body, {
      suppressGlobalError: true,
    }),
  addFirewallRule: (
    serverId: string,
    body: {
      direction?: 'in' | 'out'
      action: 'allow' | 'deny' | 'reject'
      protocol: 'tcp' | 'udp' | 'both' | 'any'
      port_spec: string
      source_cidr?: string
      zone?: string
      comment?: string
      expected_ruleset_hash?: string
      confirm_token?: string
      confirm_target?: string
    },
  ) =>
    w2Request<FirewallStatusResponse>('POST', `/api/servers/${enc(serverId)}/firewall/rules`, body, {
      suppressGlobalError: true,
    }),
  deleteFirewallRule: (
    serverId: string,
    ruleId: string,
    body?: { expected_ruleset_hash?: string; confirm_token?: string; confirm_target?: string },
  ) =>
    w2Request<FirewallStatusResponse>(
      'DELETE',
      `/api/servers/${enc(serverId)}/firewall/rules/${enc(ruleId)}`,
      body ?? {},
      { suppressGlobalError: true },
    ),

  compressFiles: (
    serverId: string,
    body: { source_paths: string[]; destination_path: string; format: 'zip' | 'tar.gz' },
  ) =>
    w2Request<{ destination_path: string; format: string; bytes_written: number; entries_count: number }>(
      'POST',
      `/api/servers/${enc(serverId)}/files/compress`,
      body,
    ),
  extractFile: (
    serverId: string,
    body: { archive_path: string; destination_dir: string; overwrite?: boolean },
  ) =>
    w2Request<{ destination_dir: string; entries_count: number; expanded_bytes: number }>(
      'POST',
      `/api/servers/${enc(serverId)}/files/extract`,
      body,
    ),
  copyFile: (serverId: string, body: { from: string; to: string; overwrite?: boolean }) =>
    w2Request<{ from: string; to: string }>('POST', `/api/servers/${enc(serverId)}/files/copy`, body),
  moveFile: (serverId: string, body: { from: string; to: string; overwrite?: boolean }) =>
    w2Request<{ from: string; to: string }>('POST', `/api/servers/${enc(serverId)}/files/move`, body),
  searchFiles: (
    serverId: string,
    body: {
      root_dir: string
      name_pattern?: string
      content_query?: string
      is_regex?: boolean
      case_sensitive?: boolean
      max_depth?: number
      max_results?: number
    },
  ) => w2Request<FileSearchResponse>('POST', `/api/servers/${enc(serverId)}/files/search`, body),
  downloadURLToServer: (
    serverId: string,
    body: { url: string; destination_path: string; overwrite?: boolean; expected_sha256?: string },
  ) =>
    w2Request<{ destination_path: string; bytes_written: number; sha256: string; final_url: string }>(
      'POST',
      `/api/servers/${enc(serverId)}/files/download-url`,
      body,
    ),
  trashFiles: (serverId: string, body: { paths: string[]; ttl_days?: number }) =>
    w2Request<{ items: FileTrashRecord[] }>('POST', `/api/servers/${enc(serverId)}/files/trash`, body),
  listTrash: (serverId: string, signal?: AbortSignal) =>
    w2Request<{ items: FileTrashRecord[]; total_bytes: number }>(
      'GET',
      `/api/servers/${enc(serverId)}/files/trash`,
      undefined,
      { signal },
    ),
  restoreTrashItem: (serverId: string, tid: string, overwrite = false) =>
    w2Request<{ id: string; restored_path: string; restored_at: number }>(
      'POST',
      `/api/servers/${enc(serverId)}/files/trash/${enc(tid)}/restore`,
      { overwrite },
    ),
  deleteTrashItem: (serverId: string, tid: string) =>
    w2Request<{ ok: boolean }>('DELETE', `/api/servers/${enc(serverId)}/files/trash/${enc(tid)}`),
  emptyTrash: (serverId: string, expiredOnly = false) =>
    w2Request<{ removed_count: number; freed_bytes: number }>(
      'POST',
      `/api/servers/${enc(serverId)}/files/trash/empty`,
      { expired_only: expiredOnly },
    ),

  // ---- 4. Cron ----
  previewCron: (cron_expr: string, timezone = 'Asia/Shanghai', count = 5, signal?: AbortSignal) =>
    w2Request<CronPreviewResponse>(
      'POST',
      '/api/cron/preview',
      { cron_expr, timezone, count },
      { signal, suppressGlobalError: true },
    ),
  listCronJobs: (
    params?: { server_id?: string; task_type?: string; enabled?: boolean; q?: string },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params?.server_id) qs.set('server_id', params.server_id)
    if (params?.task_type) qs.set('task_type', params.task_type)
    if (params?.enabled !== undefined) qs.set('enabled', String(params.enabled))
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return w2Request<{ items: CronJobRecord[] }>('GET', `/api/cron/jobs${suffix}`, undefined, { signal })
  },
  createCronJob: (body: {
    server_id: string
    name: string
    task_type: CronTaskType
    cron_expr: string
    description?: string
    timezone?: string
    payload: CronPayload
    enabled?: boolean
    timeout_seconds?: number
  }) => w2Request<CronJobRecord>('POST', '/api/cron/jobs', body),
  updateCronJob: (
    id: string,
    body: Partial<{
      name: string
      task_type: CronTaskType
      cron_expr: string
      description: string
      timezone: string
      payload: CronPayload
      enabled: boolean
      timeout_seconds: number
    }>,
  ) => w2Request<CronJobRecord>('PATCH', `/api/cron/jobs/${enc(id)}`, body),
  deleteCronJob: (id: string) => w2Request<{ ok: boolean }>('DELETE', `/api/cron/jobs/${enc(id)}`),
  toggleCronJob: (id: string, enabled?: boolean) =>
    w2Request<CronJobRecord>('POST', `/api/cron/jobs/${enc(id)}/toggle`, enabled === undefined ? {} : { enabled }),
  runCronJobNow: (id: string) => w2Request<CronExecutionRecord>('POST', `/api/cron/jobs/${enc(id)}/run`, {}),
  listCronExecutions: (id: string, page = 1, pageSize = 20) =>
    w2Request<{ items: CronExecutionRecord[]; total: number; page: number; page_size: number }>(
      'GET',
      `/api/cron/jobs/${enc(id)}/executions?page=${page}&page_size=${pageSize}`,
    ),

  // ---- 5. Compose Online Editor ----
  createComposeProject: (
    serverId: string,
    body: { name: string; work_dir: string; compose_file?: string; compose_yaml: string; env_content?: string; deploy: boolean },
    onEvent: (ev: ComposeStreamEvent) => void,
    signal?: AbortSignal,
  ) => streamNDJSON('POST', `/api/servers/${enc(serverId)}/docker/compose/projects`, body, onEvent, signal),
  getComposeFiles: (serverId: string, project: string, signal?: AbortSignal) =>
    w2Request<ComposeProjectFiles>(
      'GET',
      `/api/servers/${enc(serverId)}/docker/compose/${enc(project)}/files`,
      undefined,
      { signal },
    ),
  saveComposeFiles: (
    serverId: string,
    project: string,
    body: { compose_yaml: string; env_content?: string; revision: number; redeploy: boolean },
    onEvent: (ev: ComposeStreamEvent) => void,
    signal?: AbortSignal,
  ) =>
    streamNDJSON(
      'PUT',
      `/api/servers/${enc(serverId)}/docker/compose/${enc(project)}/files`,
      body,
      onEvent,
      signal,
    ),
  deleteComposeProject: (serverId: string, project: string) =>
    w2Request<{ ok: boolean }>(
      'DELETE',
      `/api/servers/${enc(serverId)}/docker/compose/projects/${enc(project)}`,
    ),

  // ---- 6. Alerts & 7-Channel 1-Click Test ----
  listAlertEvents: (
    params?: { state?: string; severity?: string; server_id?: string; q?: string; limit?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params?.state) qs.set('state', params.state)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.server_id) qs.set('server_id', params.server_id)
    if (params?.q) qs.set('q', params.q)
    if (params?.limit) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return w2Request<AlertEventsResponse>('GET', `/api/alerts/events${suffix}`, undefined, { signal })
  },
  ackAlertEvent: (id: string) =>
    w2Request<{ ok: boolean; event: AlertEventRecord }>('POST', `/api/alerts/events/${enc(id)}/ack`, {}),
  listAlertRules: (signal?: AbortSignal) =>
    w2Request<{ rules: AlertRuleRecord[] }>('GET', '/api/alerts/rules', undefined, { signal }),
  createAlertRule: (body: {
    name: string
    metric_type: AlertMetricType
    operator: AlertOperator
    threshold: number
    duration_seconds: number
    silence_seconds: number
    severity: AlertSeverity
    notify_on_recovery: boolean
    channel_ids: string[]
    scope?: AlertRuleScope
    enabled?: boolean
  }) => w2Request<{ rule: AlertRuleRecord }>('POST', '/api/alerts/rules', body),
  updateAlertRule: (
    id: string,
    body: Partial<{
      name: string
      metric_type: AlertMetricType
      operator: AlertOperator
      threshold: number
      duration_seconds: number
      silence_seconds: number
      severity: AlertSeverity
      notify_on_recovery: boolean
      channel_ids: string[]
      scope: AlertRuleScope
      enabled: boolean
    }>,
  ) => w2Request<{ rule: AlertRuleRecord }>('PATCH', `/api/alerts/rules/${enc(id)}`, body),
  deleteAlertRule: (id: string) => w2Request<{ ok: boolean }>('DELETE', `/api/alerts/rules/${enc(id)}`),
  toggleAlertRule: (id: string, enabled?: boolean) =>
    w2Request<{ rule: AlertRuleRecord }>('POST', `/api/alerts/rules/${enc(id)}/toggle`, enabled === undefined ? {} : { enabled }),

  listNotificationChannelSummaries: (signal?: AbortSignal) =>
    w2Request<{ channels: NotificationChannelSummary[] }>('GET', '/api/notifications/channels', undefined, { signal }),
  sendDirectChannelTest: async (
    id: string,
    body?: { recipient?: string; message?: string },
  ): Promise<ChannelDirectTestResponse> => {
    const res = await fetch(`/api/notifications/channels/${enc(id)}/test`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    })
    const data = (await res.json().catch(() => ({}))) as ChannelDirectTestResponse
    if (!res.ok && res.status !== 502) {
      const err = parseApiError(res.status, data, res.statusText)
      notifyApiError(err)
      throw err
    }
    return data
  },

  // ---- 7. Unified System Settings ----
  getSystemSettings: (signal?: AbortSignal) =>
    w2Request<SystemSettingsRecord>('GET', '/api/system/settings', undefined, { signal }),
  updateSystemSettings: (body: SystemSettingsInput) =>
    w2Request<SystemSettingsRecord>('PUT', '/api/system/settings', body),
}
