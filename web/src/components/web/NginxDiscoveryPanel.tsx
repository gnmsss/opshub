import { useCallback, useEffect, useState } from 'react'
import { Button, Empty, Flex, Input, Modal, Space, Table, Tag, Tooltip, Typography } from 'antd'
import type { TableColumnsType } from 'antd'
import { FileTextOutlined, ReloadOutlined } from '@ant-design/icons'

import { getActiveOrgId, webApi, type NginxDiscovery, type NginxDiscoveryCertificate, type NginxDiscoveryEntry, type NginxDiscoverySource } from '../../api'
import { useRequestScope } from '../../hooks/useRequestScope'
import IncidentBanner from '../common/IncidentBanner'

const scanLabels: Record<NginxDiscovery['status'], string> = {
  pending: '待扫描', ready: '扫描完成', partial: '部分发现', not_detected: '未发现可读的 Nginx 主配置',
  permission_denied: '权限受限', unsupported: '旧版 Agent 或接入方式暂不支持',
  offline: 'Agent 离线', unavailable: '扫描暂不可用',
}
const kindLabels: Record<string, string> = {
  http: 'HTTP', proxy: '反向代理', static: '静态站点', fastcgi: 'FastCGI / PHP', redirect: '跳转',
  grpc: 'gRPC', uwsgi: 'uWSGI', rewrite: '重写', return: '响应', acme_challenge: 'ACME 验证', stream: '四层转发', sni: 'SNI', location: '路由',
}

type Row = NginxDiscoveryEntry & { serverId: string; serverName: string }
type Inventory = { key: string; hosts: NginxDiscovery[]; error?: boolean }
type Preview = { key: string; row: Row }

function sourceText(src: NginxDiscoverySource) {
  if (!src.line) return src.path
  return `${src.path}:${src.line}${src.end_line && src.end_line > src.line ? `–${src.end_line}` : ''}`
}

function listenText(listener: NonNullable<Row['listeners']>[number]) {
  const address = listener.address?.includes(':') && !listener.address.startsWith('unix:')
    ? `[${listener.address}]` : listener.address
  return [listener.transport?.toUpperCase(), listener.port ? `${address ?? '*'}:${listener.port}` : address,
    listener.ssl && 'TLS', listener.http2 && 'HTTP/2', listener.http3 && 'HTTP/3', listener.proxy_protocol && 'PROXY',
    listener.default_server && '默认'].filter(Boolean).join(' · ')
}

function matches(row: Row, query: string) {
  if (!query) return true
  return [row.serverName, ...(row.names ?? []), ...(row.listeners ?? []).map(listenText),
    ...(row.routes ?? []).flatMap(route => [route.location, route.sni, route.target, ...(route.upstream_members ?? []), route.source?.path]),
    ...(row.sources ?? []).flatMap(source => [source.path, source.canonical_path]),
  ].some(value => value?.toLowerCase().includes(query))
}

function ExpiryBadge({ cert, now }: { cert: NginxDiscoveryCertificate; now: number }) {
  const expires = (cert.not_after_unix ?? 0) * 1000
  const remaining = Math.ceil((expires - now) / 86400000)
  if (cert.status !== 'observed' || expires <= 0) return <Tag>证书未核验</Tag>
  return (
    <Tooltip title={new Date(expires).toLocaleString()}>
      <Tag color={expires <= now ? 'red' : remaining <= 30 ? 'orange' : undefined}>
        {expires <= now ? '磁盘证书已过期' : `磁盘证书 ${remaining} 天到期`}
      </Tag>
    </Tooltip>
  )
}

function CertificateEvidence({ row, now }: { row: Row; now: number }) {
  return (
    <Flex vertical gap={4}>
      {row.tls_passthrough && <Tag>上游终止 TLS</Tag>}
      {row.certificates?.map(cert => (
        <Flex vertical key={cert.path}>
          <Typography.Text ellipsis={{ tooltip: [cert.path, ...(cert.dns_names ?? [])].join(' · ') }} code>{cert.path}</Typography.Text>
          <ExpiryBadge cert={cert} now={now} />
        </Flex>
      ))}
      {!row.tls_passthrough && !row.certificates?.length && <Typography.Text type="secondary">-</Typography.Text>}
    </Flex>
  )
}

export function useNginxDiscovery(scope: string) {
  const scopeKey = `${getActiveOrgId()}:${scope}`
  const reads = useRequestScope(scopeKey)
  const [inventory, setInventory] = useState<Inventory | null>(null)
  const view = inventory?.key === scopeKey ? inventory : null

  const load = useCallback(async (target = scope, refresh = false) => {
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const hosts = await webApi.nginxDiscovery(target, refresh, lease.signal)
      if (!Array.isArray(hosts) || hosts.some(h => !Array.isArray(h?.entries) || (target !== 'all' && h.server_id !== target))) {
        throw new Error('invalid inventory scope')
      }
      if (!lease.current()) return
      setInventory(current => {
        if (scope === target) return { key: scopeKey, hosts }
        const byId = new Map(hosts.map(h => [h.server_id, h]))
        return { key: scopeKey, hosts: current?.key === scopeKey ? current.hosts.map(h => byId.get(h.server_id) ?? h) : [] }
      })
    } catch {
      if (lease.current()) setInventory(current => ({ key: scopeKey, hosts: current?.key === scopeKey ? current.hosts : [], error: true }))
    }
  }, [reads, scope, scopeKey])

  useEffect(() => { void load() }, [load])
  useEffect(() => {
    if (!view) return
    const waiting = view.hosts.some(h => h.refreshing || h.status === 'pending')
    const timer = window.setTimeout(() => void load(), waiting ? 1500 : 20000)
    return () => window.clearTimeout(timer)
  }, [load, view])

  const hosts = view?.hosts ?? []
  return { scopeKey, hosts, error: !!view?.error, loading: !view, count: hosts.reduce((sum, h) => sum + h.entries.length, 0),
    refresh: (id: string) => { void load(id, true) } }
}

type Discovery = ReturnType<typeof useNginxDiscovery>

export default function NginxDiscoveryPanel({ discovery, now }: { discovery: Discovery; now: number }) {
  const { scopeKey, hosts, refresh, error, loading } = discovery
  const [preview, setPreview] = useState<Preview | null>(null)
  const [filter, setFilter] = useState('')
  const activePreview = preview?.key === scopeKey ? preview : null
  useEffect(() => { setPreview(null) }, [scopeKey])

  const columns: TableColumnsType<Row> = [
    {
      title: '域名 / 主机', key: 'names', width: 190, render: (_, row) => (
        <Flex vertical gap={3}>
          <Typography.Text strong>{row.names?.join('、') || '-'}</Typography.Text>
          <Typography.Text type="secondary">{row.serverName}</Typography.Text>
          {row.conflict && <Tag color="orange">托管路径或域名冲突</Tag>}
          {row.http_redirect_to_https && <Tag>HTTP 跳转 HTTPS</Tag>}
        </Flex>
      ),
    },
    {
      title: '类型与监听', key: 'listeners', width: 220, render: (_, row) => (
        <Flex vertical gap={4}>
          <Space wrap size={[4, 4]}>{row.kinds?.map(kind => <Tag key={kind}>{kindLabels[kind] ?? kind}</Tag>)}</Space>
          {row.listeners?.map((listener, i) => <Typography.Text key={i} code>{listenText(listener)}</Typography.Text>)}
        </Flex>
      ),
    },
    {
      title: '路由与目标', key: 'routes', width: 295, render: (_, row) => row.routes?.length ? (
        <Flex vertical gap={6}>
          {row.routes.map((route, i) => (
            <Flex vertical gap={2} key={i} title={[route.sni, route.location, route.target, ...(route.upstream_members ?? [])].filter(Boolean).join(' · ')}>
              <Typography.Text code>{route.sni || route.location || '-'}{route.target && ` → ${route.target}`}</Typography.Text>
              {!!route.upstream_members?.length && <Typography.Text type="secondary">{route.upstream_members.join('、')}</Typography.Text>}
            </Flex>
          ))}
        </Flex>
      ) : <Typography.Text type="secondary">-</Typography.Text>,
    },
    { title: '证书', key: 'certificates', width: 155, render: (_, row) => <CertificateEvidence row={row} now={now} /> },
    {
      title: '来源文件', key: 'source', width: 235, render: (_, row) => (
        <Flex vertical gap={3}>
          {row.sources?.map((src, i) => <Typography.Text code key={i} ellipsis={{ tooltip: sourceText(src) }}>{sourceText(src)}</Typography.Text>)}
        </Flex>
      ),
    },
    {
      title: '配置', key: 'preview', render: (_, row) => (
        <Button size="small" icon={<FileTextOutlined />} disabled={!row.preview} onClick={() => setPreview({ key: scopeKey, row })}>查看配置</Button>
      ),
    },
  ]
  const query = filter.trim().toLowerCase()
  const rows = hosts.flatMap(host =>
    host.entries.map(entry => ({ ...entry, serverId: host.server_id, serverName: host.server_name })),
  ).filter(row => matches(row, query))

  return (
    <Flex vertical gap={14}>
      <Flex align="center" justify="space-between" wrap gap={8}>
        <Typography.Title level={5} style={{ margin: 0 }}>本机已发现（只读）</Typography.Title>
        <Input.Search aria-label="筛选外部 Nginx 配置" placeholder="域名、目标、端口或文件" value={filter}
          onChange={event => setFilter(event.target.value)} allowClear style={{ maxWidth: 320 }} />
      </Flex>
      {error && <IncidentBanner severity="warning" title="无法读取当前发现结果。请刷新后再试。" />}
      {hosts.map(host => (
        <Flex key={host.server_id} align="center" wrap gap={8}>
          <Typography.Text strong>{host.server_name}</Typography.Text>
          <Tag color={host.status === 'ready' ? 'green' : host.status === 'partial' ? 'orange' : undefined}>
            {host.refreshing ? '扫描中' : scanLabels[host.status]}
          </Tag>
          {host.warnings?.map(warning => <Typography.Text key={warning} type="secondary">{warning}</Typography.Text>)}
          {host.stale && <Typography.Text type="secondary">上次扫描记录</Typography.Text>}
          {!!host.observed_at && <Typography.Text type="secondary">{new Date(host.observed_at).toLocaleString()}</Typography.Text>}
          <Button size="small" icon={<ReloadOutlined />} disabled={host.status === 'offline'} loading={host.refreshing}
            onClick={() => refresh(host.server_id)}>刷新扫描</Button>
        </Flex>
      ))}
      {(['http', 'stream'] as const).map(protocol => (
        <Flex vertical gap={6} key={protocol}>
          <Typography.Title level={5} style={{ margin: 0 }}>{protocol === 'http' ? 'HTTP 站点与反代' : '四层代理（stream / SNI）'}</Typography.Title>
          <Table rowKey={row => `${row.serverId}:${row.id}`} size="small" columns={columns}
            loading={loading} dataSource={rows.filter(row => row.protocol === protocol)}
            pagination={{ pageSize: 12, hideOnSinglePage: true }} scroll={{ x: 'max-content' }}
            locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={query ? '没有匹配的配置' : '暂无可显示的发现结果'} /> }} />
        </Flex>
      ))}
      <Modal open={activePreview !== null} title="只读预览（已脱敏）" width={820} footer={null}
        destroyOnHidden onCancel={() => setPreview(null)}>
        {activePreview && (
          <Flex vertical gap={10}>
            <Typography.Text>{activePreview.row.serverName} · {activePreview.row.names?.join('、') || 'Nginx'}</Typography.Text>
            {activePreview.row.sources?.map((src, i) => <Typography.Text key={i} code>{sourceText(src)}</Typography.Text>)}
            <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: '60vh', overflow: 'auto' }}>{activePreview.row.preview}</pre>
          </Flex>
        )}
      </Modal>
    </Flex>
  )
}

export function NginxDiscoveryCertificates({ discovery, now }: { discovery: Discovery; now: number }) {
  const rows = new Map<string, { id: string; server: string; cert: NginxDiscoveryCertificate }>()
  for (const host of discovery.hosts) {
    for (const entry of host.entries) {
      for (const cert of entry.certificates ?? []) {
        const id = JSON.stringify([host.server_id, cert.path, cert.fingerprint_sha256 ?? ''])
        if (!rows.has(id)) rows.set(id, { id, server: host.server_name, cert })
      }
    }
  }
  return (
    <Flex vertical gap={8}>
      <Typography.Title level={5} style={{ margin: 0 }}>本机发现 · 只读</Typography.Title>
      <Table rowKey="id" size="small" loading={discovery.loading} dataSource={[...rows.values()]}
        pagination={{ pageSize: 12, hideOnSinglePage: true }} scroll={{ x: 'max-content' }}
        locale={{ emptyText: discovery.error ? '无法读取本机发现结果' : '暂无本机发现证书' }}
        columns={[
          { title: '服务器', dataIndex: 'server' },
          { title: '证书文件', key: 'file', render: (_, row) => <Typography.Text code>{row.cert.path}</Typography.Text> },
          { title: '域名', key: 'names', render: (_, row) => row.cert.dns_names?.join('、') || row.cert.common_name || '-' },
          { title: '颁发者', key: 'issuer', render: (_, row) => row.cert.issuer || '-' },
          { title: '到期状态', key: 'expiry', render: (_, row) => <ExpiryBadge cert={row.cert} now={now} /> },
        ]} />
    </Flex>
  )
}
