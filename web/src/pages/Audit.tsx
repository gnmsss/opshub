import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import { Button, Card, Dropdown, Flex, Input, Select, Space, Table, Tabs, Tag, type TableProps } from 'antd'
import { CrownOutlined, DownloadOutlined, ReloadOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'

import { api, type AuditEntry, type AuditPage as AuditPageData } from '../api'
import { auditOutcomeLabels } from '../auditValidation.mjs'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import { composeAuditReceiptLink } from '../composeReceipts.mjs'
import { wave1Api, type Wave1AuditEvent, type Wave1AuditFilter } from '../services/wave1Api'

type TimeRangeKey = 'all' | '24h' | '7d' | '30d'

interface AuditRow {
  id: string
  created_at: string | number
  finished_at?: string | number
  username: string
  module: string
  action: string
  target: string
  client_ip: string
  http_status: number
  outcome: AuditEntry['outcome']
}

const MODULE_OPTIONS = [
  { value: 'all', label: '全部模块' },
  { value: 'identity', label: '身份与权限 (identity)' },
  { value: 'node', label: '主机资产 (node)' },
  { value: 'web', label: '网站与证书 (web)' },
  { value: 'docker', label: '容器 (docker)' },
  { value: 'database', label: '数据库 (database)' },
  { value: 'backup', label: '备份 (backup)' },
  { value: 'files', label: '文件 (files)' },
  { value: 'system', label: '系统配置 (system)' },
]

function formatAuditTime(value?: string | number): string {
  if (value === undefined || value === null || value === '' || value === 0) return ''
  const d = typeof value === 'number' ? dayjs.unix(value) : dayjs(value)
  return d.isValid() ? d.format('YYYY-MM-DD HH:mm:ss') : String(value)
}

function normalizeOutcome(outcome: string): AuditEntry['outcome'] {
  if (
    outcome === 'pending' ||
    outcome === 'legacy_recorded' ||
    outcome === 'response_recorded' ||
    outcome === 'interrupted'
  ) {
    return outcome
  }
  return 'response_recorded'
}

function fromWave1Event(e: Wave1AuditEvent): AuditRow {
  return {
    id: String(e.id),
    created_at: e.created_at,
    finished_at: e.finished_at,
    username: e.username,
    module: e.module || 'system',
    action: e.action,
    target: e.target,
    client_ip: e.client_ip || '',
    http_status: e.http_status,
    outcome: normalizeOutcome(e.outcome),
  }
}

function fromLegacyEntry(e: AuditEntry): AuditRow {
  return {
    id: String(e.id),
    created_at: e.created_at,
    finished_at: e.finished_at,
    username: e.username,
    module: 'system',
    action: e.action,
    target: e.target,
    client_ip: '',
    http_status: e.http_status,
    outcome: e.outcome,
  }
}

function triggerDownload(url: string) {
  const a = document.createElement('a')
  a.href = url
  a.rel = 'noopener'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
}

const columns: TableProps<AuditRow>['columns'] = [
  {
    title: '记录状态',
    dataIndex: 'outcome',
    width: 145,
    render: (outcome: AuditEntry['outcome']) => (
      <StatusPill
        tone={outcome === 'interrupted' ? 'warn' : outcome === 'pending' ? 'brand' : 'neutral'}
        label={auditOutcomeLabels[outcome]}
      />
    ),
  },
  {
    title: '时间',
    dataIndex: 'created_at',
    width: 170,
    render: (value: string | number) => (
      <span className="oh-mono oh-tabular">{formatAuditTime(value) || '—'}</span>
    ),
  },
  { title: '操作者', dataIndex: 'username', width: 115, ellipsis: true },
  {
    title: '模块',
    dataIndex: 'module',
    width: 105,
    render: (mod: string) => <StatusPill tone="neutral" dot={false} label={mod || 'system'} mono />,
  },
  { title: '动作', dataIndex: 'action', width: 260, ellipsis: true },
  {
    title: '目标对象',
    dataIndex: 'target',
    ellipsis: true,
    render: (target: string) => <span className="oh-mono">{target || '—'}</span>,
  },
  {
    title: '来源 IP',
    dataIndex: 'client_ip',
    width: 130,
    render: (ip: string) => <span className="oh-mono">{ip || '—'}</span>,
  },
  {
    title: '业务回执',
    width: 105,
    render: (_, row) => {
      const link = composeAuditReceiptLink({ ...row, id: Number(row.id) })
      return link ? <Link to={link}>核对回执</Link> : '—'
    },
  },
  {
    title: 'HTTP',
    dataIndex: 'http_status',
    width: 85,
    render: (status: number) =>
      status ? <Tag color={status >= 400 ? 'error' : 'default'}>{status}</Tag> : '—',
  },
]

export default function AuditPage() {
  const [activeTab, setActiveTab] = useState<'logs' | 'compliance'>('logs')
  const [rows, setRows] = useState<AuditRow[]>([])
  const [health, setHealth] = useState<AuditPageData['health'] | null>(null)
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined)
  const [cursors, setCursors] = useState<string[]>([''])
  const [knownActors, setKnownActors] = useState<string[]>([])
  const [refresh, setRefresh] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const [actorFilter, setActorFilter] = useState<string>('all')
  const [moduleFilter, setModuleFilter] = useState<string>('all')
  const [statusFilter, setStatusFilter] = useState<'all' | 'success' | 'failed'>('all')
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('all')
  const [search, setSearch] = useState('')
  const [appliedSearch, setAppliedSearch] = useState('')

  const currentCursor = cursors[cursors.length - 1] ?? ''

  const activeFilter = useMemo<Wave1AuditFilter>(() => {
    const nowSec = Math.floor(Date.now() / 1000)
    const from =
      timeRange === '24h'
        ? nowSec - 86400
        : timeRange === '7d'
          ? nowSec - 7 * 86400
          : timeRange === '30d'
            ? nowSec - 30 * 86400
            : undefined
    return {
      actor: actorFilter !== 'all' ? actorFilter : undefined,
      module: moduleFilter !== 'all' ? moduleFilter : undefined,
      status: statusFilter === 'all' ? '' : statusFilter,
      q: appliedSearch.trim() || undefined,
      from,
      cursor: currentCursor || undefined,
      limit: 50,
    }
  }, [actorFilter, moduleFilter, statusFilter, timeRange, appliedSearch, currentCursor])

  const resetPaging = () => setCursors([''])

  useEffect(() => {
    let alive = true
    const controller = new AbortController()
    setLoading(true)
    setError('')

    wave1Api
      .queryAudit(activeFilter, controller.signal)
      .then((res) => {
        if (!alive) return
        const mapped = (res.entries ?? []).map(fromWave1Event)
        setRows(mapped)
        setNextCursor(res.next_cursor || undefined)
        setKnownActors((prev) => {
          const merged = new Set(prev)
          for (const item of mapped) {
            if (item.username) merged.add(item.username)
          }
          return [...merged].sort()
        })
      })
      .catch(async () => {
        if (!alive || controller.signal.aborted) return
        try {
          const before = Number(currentCursor) || 0
          const legacy = await api.auditLogs(before, controller.signal)
          if (!alive) return
          const mapped = legacy.entries.map(fromLegacyEntry)
          setRows(mapped)
          setHealth(legacy.health)
          setNextCursor(legacy.next_before ? String(legacy.next_before) : undefined)
          setKnownActors((prev) => {
            const merged = new Set(prev)
            for (const item of mapped) {
              if (item.username) merged.add(item.username)
            }
            return [...merged].sort()
          })
        } catch {
          if (alive) setError('审计记录读取失败或响应无法核验，请刷新重试。')
        }
      })
      .finally(() => {
        if (alive) setLoading(false)
      })

    return () => {
      alive = false
      controller.abort()
    }
  }, [activeFilter, currentCursor, refresh])

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="操作审计日志"
        badge={
          <StatusPill
            tone={health?.degraded ? 'warn' : 'ok'}
            label={health?.degraded ? '本进程存在审计降级' : '审计管线正常'}
            tooltip={
              health
                ? `开始记录失败 ${health.start_failures} 次；结束记录失败 ${health.finish_failures} 次。`
                : '实时对接 GET /api/audit 多维查询与后端流式 CSV/JSON 导出。'
            }
          />
        }
        subtitle="支持按操作人、业务模块、时间范围、关键字与状态服务端筛选，一键导出完整 CSV / JSON"
        extra={
          <>
            <Button icon={<CrownOutlined />} onClick={() => setActiveTab('compliance')}>
              SHA-256 哈希链验签 (EE)
            </Button>
            <Dropdown
              menu={{
                items: [
                  {
                    key: 'csv',
                    label: '按当前筛选导出 CSV（后端全量）',
                    onClick: () => triggerDownload(wave1Api.auditExportUrl('csv', activeFilter)),
                  },
                  {
                    key: 'json',
                    label: '按当前筛选导出 JSON（后端全量）',
                    onClick: () => triggerDownload(wave1Api.auditExportUrl('json', activeFilter)),
                  },
                ],
              }}
            >
              <Button icon={<DownloadOutlined />}>导出记录</Button>
            </Dropdown>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => setRefresh((n) => n + 1)}>
              刷新
            </Button>
          </>
        }
      />

      {error && <IncidentBanner severity="error" title={error} dismissible={false} />}
      {!error && health?.degraded && (
        <IncidentBanner
          severity="warning"
          title={`本进程曾发生审计记录故障（开始失败 ${health.start_failures} 次，结束失败 ${health.finish_failures} 次）。普通写操作在开始审计失败时会被自动拒绝。`}
        />
      )}

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={activeTab}
          onChange={(k) => setActiveTab(k as 'logs' | 'compliance')}
          items={[
            {
              key: 'logs',
              label: '审计日志检索',
              children: (
                <>
                  <Flex gap={10} wrap="wrap" align="center" style={{ marginBottom: 12 }}>
                    <Input.Search
                      placeholder="搜索动作、目标或操作人…"
                      allowClear
                      value={search}
                      onChange={(e) => {
                        const v = e.target.value
                        setSearch(v)
                        if (!v) {
                          setAppliedSearch('')
                          resetPaging()
                        }
                      }}
                      onSearch={(v) => {
                        setAppliedSearch(v)
                        resetPaging()
                      }}
                      style={{ width: 240 }}
                    />
                    <Select
                      value={actorFilter}
                      onChange={(v) => {
                        setActorFilter(v)
                        resetPaging()
                      }}
                      style={{ width: 145 }}
                      options={[
                        { value: 'all', label: '全部操作人' },
                        ...knownActors.map((u) => ({ value: u, label: u })),
                      ]}
                    />
                    <Select
                      value={moduleFilter}
                      onChange={(v) => {
                        setModuleFilter(v)
                        resetPaging()
                      }}
                      style={{ width: 165 }}
                      options={MODULE_OPTIONS}
                    />
                    <Select
                      value={statusFilter}
                      onChange={(v) => {
                        setStatusFilter(v)
                        resetPaging()
                      }}
                      style={{ width: 145 }}
                      options={[
                        { value: 'all', label: '全部状态' },
                        { value: 'success', label: '成功 (2xx / 3xx)' },
                        { value: 'failed', label: '失败 (4xx / 5xx)' },
                      ]}
                    />
                    <Select
                      value={timeRange}
                      onChange={(v) => {
                        setTimeRange(v)
                        resetPaging()
                      }}
                      style={{ width: 130 }}
                      options={[
                        { value: 'all', label: '全部时间' },
                        { value: '24h', label: '近 24 小时' },
                        { value: '7d', label: '近 7 天' },
                        { value: '30d', label: '近 30 天' },
                      ]}
                    />
                  </Flex>

                  {!error && (
                    <Table<AuditRow>
                      columns={columns}
                      dataSource={rows}
                      loading={loading}
                      rowKey="id"
                      size="small"
                      pagination={false}
                      scroll={{ x: 1180 }}
                      locale={{ emptyText: loading ? '正在读取审计记录…' : '当前筛选条件下暂无审计记录' }}
                    />
                  )}

                  <Space style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 12 }}>
                    <Button disabled={loading || cursors.length <= 1} onClick={() => setCursors((items) => items.slice(0, -1))}>
                      上一页
                    </Button>
                    <Button
                      disabled={loading || !!error || !nextCursor}
                      onClick={() => nextCursor && setCursors((items) => [...items, nextCursor])}
                    >
                      下一页
                    </Button>
                  </Space>
                </>
              ),
            },
            {
              key: 'compliance',
              label: (
                <Space size={6}>
                  <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                  <span>审计链验签、合规报表与 SIEM</span>
                </Space>
              ),
              children: (
                <EEFeaturePreview
                  title="EE 审计哈希链防篡改验签、合规报表与 SIEM 实时外发"
                  subtitle="基于 SHA-256 哈希链对审计日志逐条验签，自动生成等保 2.0 / ISO27001 / SOC2 合规报告，并支持 Syslog TLS / Webhook 异步 Outbox 外发。"
                  cards={[
                    { title: '不可篡改哈希链验签', description: '一键校验全部审计记录哈希链，精确识别任意篡改序号。' },
                    { title: '等保 2.0 / ISO27001 / SOC2 报告', description: '自动汇总 MFA 覆盖率、审计链完整性与控制项证据，支持 HTML/JSON 导出。' },
                    { title: 'SIEM 异步投递队列', description: '支持 CEF / RFC5424 / JSON 格式外发至 Splunk、ELK 与 SOC 平台。' },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>
    </Flex>
  )
}
