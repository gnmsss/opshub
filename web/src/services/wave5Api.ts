import { apiRequest, getActiveOrgId, parseApiError } from '../api'

// ---- Wave 5A: Docker CE Workloads ----

export interface PortMapping {
  host_ip?: string
  host_port: number
  container_port: number
  protocol?: 'tcp' | 'udp'
}

export interface CreateContainerRequest {
  image: string
  name?: string
  ports?: PortMapping[]
  env?: string[]
  binds?: string[]
  network?: string
  restart_policy?: string
  cpu_limit?: number
  memory_limit_mb?: number
  cmd?: string[]
  labels?: Record<string, string>
  auto_start?: boolean
  pull_image?: boolean
  registry_id?: string
}

export interface CreateContainerResult {
  id: string
  name?: string
  started: boolean
  warnings?: string[]
}

export interface RecreateContainerRequest {
  image?: string
  env?: string[]
  ports?: PortMapping[]
  binds?: string[]
  network?: string
  restart_policy?: string
  cpu_limit?: number
  memory_limit_mb?: number
  cmd?: string[]
  labels?: Record<string, string>
  pull_image?: boolean
  registry_id?: string
}

export interface RecreateContainerResult {
  old_id: string
  new_id: string
  name: string
  image: string
  rolled_back: boolean
}

export interface DockerNetwork {
  id: string
  name: string
  driver: string
  scope: string
  internal: boolean
  attachable: boolean
  enable_ipv6: boolean
  subnet?: string
  gateway?: string
  created?: string
  containers: string[]
  labels: Record<string, string>
}

export interface CreateNetworkRequest {
  name: string
  driver?: string
  subnet?: string
  gateway?: string
  internal?: boolean
  attachable?: boolean
  enable_ipv6?: boolean
}

export interface DockerVolume {
  name: string
  driver: string
  mountpoint: string
  scope: string
  created_at?: string
  labels: Record<string, string>
  usage_size?: number
  ref_count: number
  in_use: boolean
}

export interface CreateVolumeRequest {
  name: string
  driver?: string
  driver_opts?: Record<string, string>
  labels?: Record<string, string>
}

export interface PruneVolumesResult {
  volumes_deleted: string[]
  space_reclaimed: number
}

export interface DockerRegistry {
  id: string
  org_id: string
  name: string
  server_url: string
  username: string
  has_password: boolean
  email?: string
  is_default: boolean
  revision: number
  key_version: number
  created_at: number
  updated_at: number
}

export interface CreateDockerRegistryInput {
  name: string
  server_url: string
  username?: string
  password?: string
  email?: string
  is_default?: boolean
}

// ---- Wave 5A: App Store Ledger & Online Catalog Sync ----

export interface InstalledApp {
  id: string
  org_id: string
  server_id: string
  app_key: string
  name: string
  version: string
  compose_project: string
  work_dir: string
  status: string
  revision: number
  key_version: number
  created_at: number
  updated_at: number
}

export interface SyncCatalogResult {
  url: string
  fetched: number
  added: number
  updated: number
  total: number
}

// ---- Wave 5A: Database CE Workloads ----

export interface SQLQueryResult {
  columns: string[]
  rows: string[][]
  row_count: number
  truncated: boolean
  duration_ms: number
  effective_sql: string
  read_only: boolean
}

export interface TableInfo {
  name: string
  rows: number
  size: number
  engine?: string
}

export interface ColumnInfo {
  name: string
  type: string
  nullable: boolean
  key?: string
  default?: string
  extra?: string
}

export interface RedisKeyEntry {
  key: string
  type: string
  ttl: number
}

export interface RedisScanResult {
  db: number
  cursor: string
  next_cursor: string
  pattern: string
  count: number
  keys: RedisKeyEntry[]
}

export interface RedisKeyDetail {
  db: number
  key: string
  type: string
  ttl: number
  length: number
  value: unknown
}

export interface RedisSetKeyRequest {
  db: number
  key: string
  type: 'string' | 'hash' | 'list' | 'set' | 'zset'
  value?: string
  hash?: Record<string, string>
  items?: string[]
  zmembers?: { score: number; member: string }[]
  ttl?: number
  ttl_only?: boolean
}

export interface DBInstanceMetrics {
  type: string
  uptime_seconds: number
  connections: number
  max_connections?: number
  qps: number
  buffer_pool_hit_ratio?: number
  memory_used_bytes?: number
  memory_human?: string
  table_locks_waited?: number
  collected_at: number
}

export interface SlowLogEntry {
  id?: string
  timestamp?: number
  duration_ms: number
  database?: string
  user?: string
  query: string
  count?: number
}

// ---- Wave 5A: Site Live Logs & Full-Site Backup ----

export interface LogRotateConfig {
  frequency?: string
  rotate?: number
  max_size?: string
  compress?: boolean
}

export interface SiteBackupResult {
  record: {
    id: number
    location: string
    size: number
    status: string
    sha256?: string
  }
  manifest?: Record<string, unknown>
}

// ---- Wave 5B: Host Ops, Disks, Packages, SSH Hardening, Fail2ban, Agent Lifecycle, File Distribute, Snippets ----

export interface DiskMountPoint {
  mount_point: string
  device: string
  fs_type: string
  total_bytes: number
  used_bytes: number
  inodes_total: number
  inodes_used: number
  read_bytes_rate: number
  write_bytes_rate: number
  read_iops: number
  write_iops: number
}

export interface DiskMetricPoint {
  ts: number
  mount_point: string
  device: string
  fs_type: string
  used_bytes: number
  total_bytes: number
  inodes_used: number
  inodes_total: number
  read_bytes_rate: number
  write_bytes_rate: number
  read_iops: number
  write_iops: number
}

export interface ServerDisksResponse {
  server_id: string
  range: string
  mounts: DiskMountPoint[]
  points: DiskMetricPoint[]
  history: DiskMetricPoint[]
}

export interface PackageUpdate {
  name: string
  current_version: string
  candidate_version: string
  repository?: string
  is_security: boolean
}

export interface PackageUpdatesResult {
  server_id: string
  manager: string
  updates: PackageUpdate[]
  total_count: number
  security_count: number
}

export interface PackageUpgradeEvent {
  type: 'start' | 'output' | 'done' | 'error'
  manager?: string
  stream?: string
  data?: string
  packages?: string[]
  exit_code?: number
  error?: string
}

export interface SSHConfigState {
  port: number
  permit_root_login: string
  password_authentication: boolean
  pubkey_authentication: boolean
  max_auth_tries: number
}

export interface SSHAuthorizedKey {
  id: string
  key_type: string
  fingerprint: string
  comment: string
  raw?: string
}

export interface SSHLoginEvent {
  timestamp: string
  status: 'success' | 'failed' | string
  method: string
  user: string
  ip: string
  port?: string
  raw: string
}

export interface SSHHardeningState {
  server_id: string
  config: SSHConfigState
  authorized_keys: SSHAuthorizedKey[]
  recent_logins: SSHLoginEvent[]
}

export interface SSHHardeningUpdateRequest {
  port?: number
  permit_root_login?: string
  password_authentication?: boolean
  pubkey_authentication?: boolean
  max_auth_tries?: number
  extra_directives?: string
}

export interface SSHHardeningUpdateResult {
  config: SSHConfigState
  validated: boolean
  reloaded: boolean
  port_changed: boolean
  previous_port?: number
  firewall_warning?: string
}

export interface Fail2banJail {
  name: string
  enabled: boolean
  maxretry: number
  bantime: number
  findtime: number
  ignore_ips: string[]
  currently_failed: number
  total_failed: number
  currently_banned: number
  total_banned: number
  banned_ips: string[]
}

export interface Fail2banStatus {
  server_id: string
  installed: boolean
  running: boolean
  jails: Fail2banJail[]
}

export interface AgentVersionInfo {
  server_id: string
  name: string
  mode: string
  online: boolean
  os: string
  arch: string
  platform: string
  current_version: string
  target_version: string
  upgrade_available: boolean
  binary_available: boolean
  control_tunnel_attached: boolean
  mtls_enabled: boolean
  heartbeat_at?: number
  heartbeat_latency_ms?: number
}

export interface AgentDiagnoseResult {
  server_id: string
  name: string
  mode: string
  online: boolean
  control_tunnel_attached: boolean
  mtls_enabled: boolean
  remote_addr?: string
  connected_at?: number
  heartbeat_at?: number
  heartbeat_latency_ms?: number
  current_version: string
  target_version: string
  upgrade_available: boolean
  capabilities?: string[]
  exec_probe_ok: boolean
  exec_probe_latency_ms: number
  exec_probe_error?: string
}

export interface AgentUpgradeOutcome {
  server_id: string
  status: string
  download_url?: string
  expected_sha256?: string
  output?: string
  error?: string
}

export interface DistributeFilesResult {
  destination_path: string
  expected_sha256: string
  size_bytes: number
  total: number
  succeeded: number
  failed: number
  all_verified: boolean
  results: {
    host: string
    value?: {
      server_id: string
      status: string
      path: string
      sha256?: string
      verified: boolean
      bytes_written?: number
      error?: string
    }
    error?: string
  }[]
}

export interface TerminalSnippet {
  id: string
  org_id: string
  name: string
  category: string
  command: string
  description: string
  is_builtin: boolean
  created_by: string
  created_at: number
  updated_at: number
}

function orgHeaders(extra?: Record<string, string>): Record<string, string> {
  const h: Record<string, string> = { ...(extra ?? {}) }
  const org = getActiveOrgId()
  if (org) h['X-OpsHub-Org-Id'] = org
  return h
}

async function streamNDJSON<T>(
  method: string,
  url: string,
  body: unknown | undefined,
  onEvent: (ev: T) => void,
  signal?: AbortSignal,
): Promise<void> {
  const headers = orgHeaders(body !== undefined ? { 'Content-Type': 'application/json' } : undefined)
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  })
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    throw parseApiError(res.status, data, res.statusText || 'request failed')
  }
  const reader = res.body?.getReader()
  if (!reader) return
  const dec = new TextDecoder()
  let buf = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buf += dec.decode(value, { stream: true })
    const lines = buf.split('\n')
    buf = lines.pop() ?? ''
    for (const line of lines) {
      const trimmed = line.trim()
      if (!trimmed) continue
      try {
        onEvent(JSON.parse(trimmed) as T)
      } catch {
        /* ignore malformed chunk */
      }
    }
  }
  if (buf.trim()) {
    try {
      onEvent(JSON.parse(buf.trim()) as T)
    } catch {
      /* ignore trailing partial chunk */
    }
  }
}

export const wave5Api = {
  // ---- Wave 5A: Docker ----
  createContainer: (serverId: string, body: CreateContainerRequest) =>
    apiRequest<CreateContainerResult>('POST', `/api/servers/${encodeURIComponent(serverId)}/docker/containers`, body),

  recreateContainer: (serverId: string, cid: string, body: RecreateContainerRequest) =>
    apiRequest<RecreateContainerResult>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/docker/containers/${encodeURIComponent(cid)}/recreate`,
      body,
    ),

  listNetworks: (serverId: string) =>
    apiRequest<DockerNetwork[]>('GET', `/api/servers/${encodeURIComponent(serverId)}/docker/networks`),

  createNetwork: (serverId: string, body: CreateNetworkRequest) =>
    apiRequest<{ id: string; name: string }>('POST', `/api/servers/${encodeURIComponent(serverId)}/docker/networks`, body),

  removeNetwork: (serverId: string, nid: string) =>
    apiRequest<{ ok: boolean }>(
      'DELETE',
      `/api/servers/${encodeURIComponent(serverId)}/docker/networks/${encodeURIComponent(nid)}`,
    ),

  listVolumes: (serverId: string) =>
    apiRequest<DockerVolume[]>('GET', `/api/servers/${encodeURIComponent(serverId)}/docker/volumes`),

  createVolume: (serverId: string, body: CreateVolumeRequest) =>
    apiRequest<DockerVolume>('POST', `/api/servers/${encodeURIComponent(serverId)}/docker/volumes`, body),

  removeVolume: (serverId: string, name: string, force = false) =>
    apiRequest<{ ok: boolean }>(
      'DELETE',
      `/api/servers/${encodeURIComponent(serverId)}/docker/volumes/${encodeURIComponent(name)}${force ? '?force=1' : ''}`,
    ),

  pruneVolumes: (serverId: string) =>
    apiRequest<PruneVolumesResult>('POST', `/api/servers/${encodeURIComponent(serverId)}/docker/volumes/prune`),

  listRegistries: () => apiRequest<DockerRegistry[]>('GET', '/api/docker/registries'),

  createRegistry: (body: CreateDockerRegistryInput) =>
    apiRequest<DockerRegistry>('POST', '/api/docker/registries', body),

  updateRegistry: (rid: string, body: Partial<CreateDockerRegistryInput>) =>
    apiRequest<DockerRegistry>('PATCH', `/api/docker/registries/${encodeURIComponent(rid)}`, body),

  deleteRegistry: (rid: string) =>
    apiRequest<{ ok: boolean }>('DELETE', `/api/docker/registries/${encodeURIComponent(rid)}`),

  imageExportUrl: (serverId: string, imageRef: string) =>
    `/api/servers/${encodeURIComponent(serverId)}/docker/images/export?image=${encodeURIComponent(imageRef)}`,

  importImageTar: async (serverId: string, file: File) => {
    const res = await fetch(`/api/servers/${encodeURIComponent(serverId)}/docker/images/import`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: orgHeaders({ 'Content-Type': 'application/x-tar' }),
      body: file,
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw parseApiError(res.status, data, '镜像导入失败')
    return data as { ok: boolean; output?: string[] }
  },

  // ---- Wave 5A: App Store ----
  listInstalledApps: (params?: { server_id?: string; app_key?: string }) => {
    const q = new URLSearchParams()
    if (params?.server_id) q.set('server_id', params.server_id)
    if (params?.app_key) q.set('app_key', params.app_key)
    const qs = q.toString()
    return apiRequest<InstalledApp[]>('GET', `/api/apps/installed${qs ? `?${qs}` : ''}`)
  },

  upgradeInstalledApp: (id: string, version?: string) =>
    apiRequest<{ app: InstalledApp; output: string }>('POST', `/api/apps/installed/${encodeURIComponent(id)}/upgrade`, {
      version: version || undefined,
    }),

  updateInstalledApp: (
    id: string,
    body: { name?: string; version?: string; status?: string; params?: Record<string, string>; apply?: boolean },
  ) => apiRequest<InstalledApp>('PATCH', `/api/apps/installed/${encodeURIComponent(id)}`, body),

  deleteInstalledApp: (id: string, opts?: { remove_volumes?: boolean; ledger_only?: boolean }) => {
    const q = new URLSearchParams()
    if (opts?.remove_volumes) q.set('remove_volumes', '1')
    if (opts?.ledger_only) q.set('ledger_only', '1')
    const qs = q.toString()
    return apiRequest<{ ok: boolean; removed_volumes: boolean }>(
      'DELETE',
      `/api/apps/installed/${encodeURIComponent(id)}${qs ? `?${qs}` : ''}`,
    )
  },

  syncAppCatalog: (url: string) =>
    apiRequest<SyncCatalogResult>('POST', '/api/apps/catalog/sync', { url }),

  // ---- Wave 5A: Databases ----
  querySQL: (iid: number, database: string, sql: string) =>
    apiRequest<SQLQueryResult>('POST', `/api/db/instances/${iid}/query`, { database, sql }),

  exportSQLCSV: async (iid: number, database: string, sql: string): Promise<Blob> => {
    const res = await fetch(`/api/db/instances/${iid}/query?format=csv`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: orgHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ database, sql }),
    })
    if (!res.ok) {
      const data = await res.json().catch(() => ({}))
      throw parseApiError(res.status, data, 'CSV 导出失败')
    }
    return res.blob()
  },

  listDBTables: (iid: number, db: string) =>
    apiRequest<TableInfo[]>('GET', `/api/db/instances/${iid}/databases/${encodeURIComponent(db)}/tables`),

  listDBTableColumns: (iid: number, db: string, table: string) =>
    apiRequest<ColumnInfo[]>(
      'GET',
      `/api/db/instances/${iid}/databases/${encodeURIComponent(db)}/tables/${encodeURIComponent(table)}/columns`,
    ),

  createDBUser: (
    iid: number,
    body: { database?: string; user: string; host?: string; password: string; roles?: string[] },
  ) => apiRequest<{ ok: boolean }>('POST', `/api/db/instances/${iid}/users`, body),

  redisScanKeys: (iid: number, params?: { db?: number; cursor?: string; pattern?: string; count?: number }) => {
    const q = new URLSearchParams()
    if (params?.db !== undefined) q.set('db', String(params.db))
    if (params?.cursor) q.set('cursor', params.cursor)
    if (params?.pattern) q.set('pattern', params.pattern)
    if (params?.count) q.set('count', String(params.count))
    return apiRequest<RedisScanResult>('GET', `/api/db/instances/${iid}/redis/keys?${q.toString()}`)
  },

  redisGetKey: (iid: number, db: number, key: string) =>
    apiRequest<RedisKeyDetail>(
      'GET',
      `/api/db/instances/${iid}/redis/keys?db=${db}&key=${encodeURIComponent(key)}`,
    ),

  redisSetKey: (iid: number, body: RedisSetKeyRequest) =>
    apiRequest<{ ok: boolean }>('PUT', `/api/db/instances/${iid}/redis/keys`, body),

  redisDeleteKey: (iid: number, db: number, key: string) =>
    apiRequest<{ ok: boolean; deleted: number }>(
      'DELETE',
      `/api/db/instances/${iid}/redis/keys?db=${db}&key=${encodeURIComponent(key)}`,
    ),

  getDBMetrics: (iid: number) => apiRequest<DBInstanceMetrics>('GET', `/api/db/instances/${iid}/metrics`),

  getDBSlowLogs: (iid: number, limit = 50) =>
    apiRequest<SlowLogEntry[]>('GET', `/api/db/instances/${iid}/slow-logs?limit=${limit}`),

  // ---- Wave 5A: Site Live Logs & Full-Site Backup ----
  streamSiteLogs: (
    sid: number,
    params: { type?: 'access' | 'error'; q?: string; status?: string; lines?: number; follow?: boolean },
    onEvent: (ev: { type: 'line' | 'error' | 'end'; line?: string; message?: string }) => void,
    signal?: AbortSignal,
  ) => {
    const q = new URLSearchParams()
    if (params.type) q.set('type', params.type)
    if (params.q) q.set('q', params.q)
    if (params.status) q.set('status', params.status)
    if (params.lines) q.set('lines', String(params.lines))
    q.set('follow', params.follow ? '1' : '0')
    return streamNDJSON('GET', `/api/sites/${sid}/logs/stream?${q.toString()}`, undefined, onEvent, signal)
  },

  configureSiteLogRotate: (sid: number, cfg: LogRotateConfig) =>
    apiRequest<{ ok: boolean; config_path: string }>('POST', `/api/sites/${sid}/logs/rotate`, cfg),

  backupSiteFull: (sid: number, storageId?: number) =>
    apiRequest<SiteBackupResult>('POST', `/api/sites/${sid}/backup`, storageId ? { storage_id: storageId } : {}),

  restoreSiteFull: (sid: number, recordId: number, confirmTarget: string) =>
    apiRequest<{ ok: boolean; record_id: number; site_id: number }>('POST', `/api/sites/${sid}/restore`, {
      record_id: recordId,
      confirm_target: confirmTarget,
    }),

  // ---- Wave 5B: Multi-Disk, Packages, SSH Hardening, Fail2ban ----
  getServerDisks: (serverId: string, range: '1h' | '6h' | '24h' | '7d' = '1h', mount?: string) => {
    const q = new URLSearchParams({ range })
    if (mount) q.set('mount', mount)
    return apiRequest<ServerDisksResponse>(
      'GET',
      `/api/servers/${encodeURIComponent(serverId)}/disks?${q.toString()}`,
    )
  },

  listPackageUpdates: (serverId: string) =>
    apiRequest<PackageUpdatesResult>('GET', `/api/servers/${encodeURIComponent(serverId)}/packages/updates`),

  upgradePackagesStream: (
    serverId: string,
    body: { packages?: string[]; security_only?: boolean; dry_run?: boolean },
    onEvent: (ev: PackageUpgradeEvent) => void,
    signal?: AbortSignal,
  ) =>
    streamNDJSON<PackageUpgradeEvent>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/packages/upgrade`,
      body,
      onEvent,
      signal,
    ),

  getSSHHardening: (serverId: string) =>
    apiRequest<SSHHardeningState>('GET', `/api/servers/${encodeURIComponent(serverId)}/ssh-hardening`),

  updateSSHHardening: (serverId: string, body: SSHHardeningUpdateRequest) =>
    apiRequest<SSHHardeningUpdateResult>('PUT', `/api/servers/${encodeURIComponent(serverId)}/ssh-hardening`, body),

  addSSHKey: (serverId: string, publicKey: string) =>
    apiRequest<{ key: SSHAuthorizedKey; authorized_keys: SSHAuthorizedKey[] }>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/ssh-hardening/keys`,
      { public_key: publicKey },
    ),

  deleteSSHKey: (serverId: string, keyId: string) =>
    apiRequest<{ ok: boolean; authorized_keys: SSHAuthorizedKey[] }>(
      'DELETE',
      `/api/servers/${encodeURIComponent(serverId)}/ssh-hardening/keys/${encodeURIComponent(keyId)}`,
    ),

  getFail2ban: (serverId: string) =>
    apiRequest<Fail2banStatus>('GET', `/api/servers/${encodeURIComponent(serverId)}/fail2ban`),

  updateFail2banJail: (
    serverId: string,
    jail: string,
    body: { enabled?: boolean; maxretry: number; bantime: number; findtime: number; ignore_ips?: string[] },
  ) =>
    apiRequest<Fail2banJail>(
      'PUT',
      `/api/servers/${encodeURIComponent(serverId)}/fail2ban/jails/${encodeURIComponent(jail)}`,
      body,
    ),

  banFail2banIP: (serverId: string, jail: string, ip: string) =>
    apiRequest<{ ok: boolean; jail: string; ip: string }>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/fail2ban/ban`,
      { jail, ip },
    ),

  unbanFail2banIP: (serverId: string, jail: string, ip: string) =>
    apiRequest<{ ok: boolean; jail: string; ip: string }>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/fail2ban/unban`,
      { jail, ip },
    ),

  // ---- Wave 5B: Agent Lifecycle, Agentless SSH Poll, File Distribute, Snippets ----
  listAgentVersions: () =>
    apiRequest<{ target_version: string; agents: AgentVersionInfo[] }>('GET', '/api/agents/versions'),

  diagnoseAgent: (serverId: string) =>
    apiRequest<AgentDiagnoseResult>('GET', `/api/servers/${encodeURIComponent(serverId)}/agent/diagnose`),

  upgradeAgent: (serverId: string, body?: { download_url?: string; expected_sha256?: string }) =>
    apiRequest<AgentUpgradeOutcome>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/agent/upgrade`,
      body ?? {},
    ),

  batchUpgradeAgents: (serverIds: string[], concurrency = 5) =>
    apiRequest<{ total: number; succeeded: number; failed: number; results: unknown[] }>(
      'POST',
      '/api/agents/upgrade/batch',
      { server_ids: serverIds, concurrency },
    ),

  uninstallAgent: (serverId: string, confirmTarget: string) =>
    apiRequest<{ ok: boolean; server_id: string; remote_cleaned: boolean; cert_revoked: boolean }>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/agent/uninstall`,
      { confirm_target: confirmTarget },
    ),

  pollSSHMetrics: (serverId: string) =>
    apiRequest<{ server_id: string; metrics: unknown; disks: DiskMountPoint[] }>(
      'POST',
      `/api/servers/${encodeURIComponent(serverId)}/ssh/poll-metrics`,
      {},
    ),

  distributeFiles: (body: {
    target_server_ids: string[]
    destination_path: string
    content?: string
    content_base64?: string
    source_server_id?: string
    source_path?: string
    mode?: string
    overwrite?: boolean
    concurrency?: number
  }) => apiRequest<DistributeFilesResult>('POST', '/api/files/distribute', body),

  listTerminalSnippets: (params?: { category?: string; q?: string }) => {
    const q = new URLSearchParams()
    if (params?.category) q.set('category', params.category)
    if (params?.q) q.set('q', params.q)
    const qs = q.toString()
    return apiRequest<{ snippets: TerminalSnippet[] }>('GET', `/api/terminal/snippets${qs ? `?${qs}` : ''}`)
  },

  createTerminalSnippet: (body: { name: string; category?: string; command: string; description?: string }) =>
    apiRequest<TerminalSnippet>('POST', '/api/terminal/snippets', body),

  updateTerminalSnippet: (
    sid: string,
    body: { name?: string; category?: string; command?: string; description?: string },
  ) => apiRequest<TerminalSnippet>('PATCH', `/api/terminal/snippets/${encodeURIComponent(sid)}`, body),

  deleteTerminalSnippet: (sid: string) =>
    apiRequest<{ ok: boolean }>('DELETE', `/api/terminal/snippets/${encodeURIComponent(sid)}`),
}
