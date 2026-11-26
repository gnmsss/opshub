import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, Card, Col, Empty, Flex, Row, Segmented, Spin, Table, Typography } from 'antd'
import type { TableColumnsType } from 'antd'
import {
  AppstoreOutlined,
  CodeOutlined,
  CrownOutlined,
  GlobalOutlined,
  PlusOutlined,
  ReloadOutlined,
  RightOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import {
  api,
  backupApi,
  dbApi,
  dockerApi,
  webApi,
  type AuditEntry,
  type BackupRecord,
  type Container,
  type DBInstance,
  type Server,
  type Site,
} from '../api'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { useHostScope } from '../contexts/HostScopeContext'
import { formatQuotaLimit, isUnlimitedLimit } from '../services/capabilities'
import { wave1Api, type DashboardOverview } from '../services/wave1Api'
import { metricValue } from '../metricValidity.mjs'
import { certificateEvidence } from '../siteCertificateEvidence.mjs'

type TopMetric = 'cpu' | 'memory' | 'disk'

interface AnomalyItem {
  key: string
  severity: 'err' | 'warn'
  tag: string
  title: string
  actionLabel: string
  to: string
}

const ANOMALY_TYPE_META: Record<string, { tag: string; actionLabel: string; fallbackTo: string }> = {
  host_offline: { tag: '离线', actionLabel: '排查', fallbackTo: '/servers' },
  offline: { tag: '离线', actionLabel: '排查', fallbackTo: '/servers' },
  high_disk: { tag: '磁盘', actionLabel: '清理文件', fallbackTo: '/servers' },
  disk: { tag: '磁盘', actionLabel: '清理文件', fallbackTo: '/servers' },
  cert_expiring: { tag: '证书', actionLabel: '处理证书', fallbackTo: '/sites?tab=certs' },
  cert_expired: { tag: '已过期', actionLabel: '处理证书', fallbackTo: '/sites?tab=certs' },
  backup_failed: { tag: '备份失败', actionLabel: '查看记录', fallbackTo: '/backups?tab=records' },
}

export default function DashboardPage() {
  const navigate = useNavigate()
  const { capabilities, hostsAtLimit, openQuotaModal } = useCapabilities()
  const { scopeServerId, refreshServers } = useHostScope()

  const [overview, setOverview] = useState<DashboardOverview | null>(null)
  const [servers, setServers] = useState<Server[]>([])
  const [sites, setSites] = useState<Site[]>([])
  const [containers, setContainers] = useState<Container[]>([])
  const [databases, setDatabases] = useState<DBInstance[]>([])
  const [backups, setBackups] = useState<BackupRecord[]>([])
  const [audits, setAudits] = useState<AuditEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [topMetric, setTopMetric] = useState<TopMetric>('disk')
  const [viewMode, setViewMode] = useState<'overview' | 'sla'>('overview')
  const [now, setNow] = useState(() => Date.now())

  const load = useCallback(async () => {
    setLoading(true)
    const [overviewRes, srvRes, siteRes, dockerRes, dbRes, backupRes, auditRes] = await Promise.allSettled([
      wave1Api.dashboardOverview(),
      api.listServers(),
      webApi.sites(),
      dockerApi.overview(),
      dbApi.instances(),
      backupApi.records(),
      api.auditLogs(0),
    ])
    if (overviewRes.status === 'fulfilled') setOverview(overviewRes.value)
    if (srvRes.status === 'fulfilled') setServers(srvRes.value)
    if (siteRes.status === 'fulfilled') setSites(siteRes.value)
    if (dockerRes.status === 'fulfilled') setContainers(dockerRes.value.containers)
    if (dbRes.status === 'fulfilled') setDatabases(dbRes.value)
    if (backupRes.status === 'fulfilled') setBackups(backupRes.value)
    if (auditRes.status === 'fulfilled') setAudits(auditRes.value.entries.slice(0, 10))
    setNow(Date.now())
    setLoading(false)
    void refreshServers()
  }, [refreshServers])

  useEffect(() => {
    void load()
  }, [load])

  const scopedServers = useMemo(
    () => (scopeServerId === 'all' ? servers : servers.filter((s) => s.id === scopeServerId)),
    [servers, scopeServerId],
  )
  const scopedSites = useMemo(
    () => (scopeServerId === 'all' ? sites : sites.filter((s) => s.server_id === scopeServerId)),
    [sites, scopeServerId],
  )
  const scopedContainers = useMemo(
    () => (scopeServerId === 'all' ? containers : containers.filter((c) => c.server_id === scopeServerId)),
    [containers, scopeServerId],
  )
  const scopedDbs = useMemo(
    () => (scopeServerId === 'all' ? databases : databases.filter((d) => d.server_id === scopeServerId)),
    [databases, scopeServerId],
  )
  const scopedBackups = useMemo(
    () => (scopeServerId === 'all' ? backups : backups.filter((b) => b.server_id === scopeServerId)),
    [backups, scopeServerId],
  )

  const onlineServers = scopedServers.filter((s) => s.online)
  const offlineServers = scopedServers.filter((s) => !s.online)
  const runningContainers = scopedContainers.filter((c) => c.state === 'running').length

  const expiringCerts = useMemo(
    () =>
      scopedSites.filter((s) => {
        const ev = certificateEvidence(s, now)
        return ev.validity === 'near' || ev.validity === 'expired' || ev.operationWarning
      }),
    [scopedSites, now],
  )

  const cutoff24h = Math.floor(now / 1000) - 86400
  const recentBackups = scopedBackups.filter((b) => b.started_at >= cutoff24h)
  const failedBackups24h = recentBackups.filter((b) => b.status === 'failed')

  const highDiskServers = useMemo(
    () =>
      onlineServers.filter((s) => {
        const v = metricValue(s.metrics, 'disk', { now })
        return v.state === 'valid' && (v.percent ?? 0) >= 85
      }),
    [onlineServers, now],
  )

  const anomalies = useMemo<AnomalyItem[]>(() => {
    const items: AnomalyItem[] = []
    for (const s of offlineServers) {
      items.push({
        key: `offline-${s.id}`,
        severity: 'err',
        tag: '离线',
        title: `${s.name} Agent 当前离线${s.last_seen_at ? `（最后在线 ${dayjs.unix(s.last_seen_at).fromNow()}）` : ''}`,
        actionLabel: '排查',
        to: `/servers/${s.id}`,
      })
    }
    for (const s of highDiskServers) {
      const pct = Math.round(metricValue(s.metrics, 'disk', { now }).percent ?? 0)
      items.push({
        key: `disk-${s.id}`,
        severity: 'err',
        tag: '磁盘',
        title: `${s.name} 根分区占用达 ${pct}%`,
        actionLabel: '清理文件',
        to: `/servers/${s.id}?tab=files`,
      })
    }
    for (const site of expiringCerts) {
      const ev = certificateEvidence(site, now)
      items.push({
        key: `cert-${site.id}`,
        severity: ev.validity === 'expired' ? 'err' : 'warn',
        tag: ev.validity === 'expired' ? '已过期' : '证书',
        title: `${site.domains[0]}（${site.server_name}）证书需关注`,
        actionLabel: '处理证书',
        to: '/sites?tab=certs',
      })
    }
    for (const rec of failedBackups24h.slice(0, 3)) {
      items.push({
        key: `bk-${rec.id}`,
        severity: 'err',
        tag: '备份失败',
        title: `${rec.label}（${rec.server_name ?? rec.server_id}）最近备份失败`,
        actionLabel: '查看记录',
        to: '/backups?tab=records',
      })
    }
    return items
  }, [offlineServers, highDiskServers, expiringCerts, failedBackups24h, now])

  const useOverview = scopeServerId === 'all' && overview !== null

  const effectiveAnomalies = useMemo<AnomalyItem[]>(() => {
    if (!useOverview || !overview) return anomalies
    return (overview.anomalies ?? []).map((item, idx) => {
      const meta = ANOMALY_TYPE_META[item.type] ?? { tag: '异常', actionLabel: '查看', fallbackTo: '/alerts' }
      return {
        key: `${item.type}-${item.target_id || idx}`,
        severity: item.severity === 'critical' ? 'err' : 'warn',
        tag: meta.tag,
        title: item.message || item.target_name || item.type,
        actionLabel: meta.actionLabel,
        to: item.action_path || meta.fallbackTo,
      }
    })
  }, [useOverview, overview, anomalies])

  const totalHostCount = useOverview && overview ? overview.hosts.total : scopedServers.length
  const onlineHostCount = useOverview && overview ? overview.hosts.online : onlineServers.length
  const offlineHostCount = useOverview && overview ? overview.hosts.offline : offlineServers.length

  const criticalCount = useOverview && overview
    ? overview.alerts.critical
    : effectiveAnomalies.filter((a) => a.severity === 'err').length
  const warningCount = useOverview && overview
    ? overview.alerts.warning
    : effectiveAnomalies.filter((a) => a.severity === 'warn').length
  const totalAlerts = useOverview && overview ? overview.alerts.active_total : effectiveAnomalies.length

  const sitesCount = useOverview && overview ? overview.workloads.sites : scopedSites.length
  const runningContainersCount = useOverview && overview ? overview.workloads.containers_running : runningContainers
  const dbsCount = useOverview && overview ? overview.workloads.databases : scopedDbs.length

  const expiringCertsCount = useOverview && overview ? overview.health.expiring_certs_7d : expiringCerts.length
  const failedBackupsCount = useOverview && overview ? overview.health.failed_backups_24h : failedBackups24h.length
  const scopedCertsCount = useMemo(
    () => scopedSites.filter((s) => Boolean(s.cert_not_after && s.cert_not_after > 0) || Boolean(s.cert_issuer)).length,
    [scopedSites],
  )
  const totalCertsCount =
    useOverview && overview && typeof overview.health.total_certs === 'number'
      ? overview.health.total_certs
      : scopedCertsCount
  const totalBackupsCount =
    useOverview && overview && typeof overview.health.total_backups === 'number'
      ? overview.health.total_backups
      : scopedBackups.length
  const hasHealthAssets = totalCertsCount > 0 || totalBackupsCount > 0

  const topRows = useMemo(() => {
    if (useOverview && overview) {
      const list = overview.top_hosts?.[topMetric] ?? []
      return list.slice(0, 5).map((item) => ({
        id: item.server_id,
        name: item.name,
        pct: item.online && Number.isFinite(item.value) ? Math.round(item.value) : null,
      }))
    }
    return scopedServers
      .map((s) => {
        const v = metricValue(s.metrics, topMetric, { now })
        const pct = s.online && v.state === 'valid' && v.percent !== null ? Math.round(v.percent) : null
        return { id: s.id, name: s.name, pct }
      })
      .sort((a, b) => (b.pct ?? -1) - (a.pct ?? -1))
      .slice(0, 5)
  }, [useOverview, overview, scopedServers, topMetric, now])

  const recentAudits = useMemo(() => {
    if (useOverview && overview && Array.isArray(overview.recent_audits) && overview.recent_audits.length > 0) {
      return overview.recent_audits.slice(0, 10)
    }
    return audits
  }, [useOverview, overview, audits])

  const isEE = capabilities.edition === 'ee'
  const hostLimit = capabilities.quotas.managed_hosts.limit
  const hostQuotaBadge = isUnlimitedLimit(hostLimit)
    ? `${isEE ? 'EE' : 'CE'} 不限`
    : `${isEE ? 'EE' : 'CE'} ${capabilities.quotas.managed_hosts.used}/${formatQuotaLimit(hostLimit)}`
  const firstOnline = onlineServers[0] ?? scopedServers[0]

  const handleAddServer = () => {
    if (hostsAtLimit) openQuotaModal('hosts')
    else navigate('/servers?add=1')
  }

  const auditColumns: TableColumnsType<AuditEntry> = [
    {
      title: '时间',
      dataIndex: 'created_at',
      width: 155,
      render: (v: number) => <span className="oh-mono oh-tabular">{dayjs.unix(v).format('MM-DD HH:mm:ss')}</span>,
    },
    { title: '操作人', dataIndex: 'username', width: 110, ellipsis: true },
    { title: '动作', dataIndex: 'action', ellipsis: true },
    {
      title: '目标',
      dataIndex: 'target',
      ellipsis: true,
      render: (t: string) => <span className="oh-mono">{t || '—'}</span>,
    },
    {
      title: 'HTTP',
      dataIndex: 'http_status',
      width: 90,
      render: (status: number) =>
        status ? (
          <StatusPill tone={status >= 400 ? 'err' : 'ok'} dot={false} label={String(status)} mono />
        ) : (
          <StatusPill tone="neutral" dot={false} label="未记录" />
        ),
    },
  ]

  return (
    <Flex vertical gap={16}>
      <PageHeader
        title="全局运维总览"
        badge={
          <StatusPill
            tone={offlineHostCount === 0 && totalHostCount > 0 ? 'ok' : offlineHostCount > 0 ? 'warn' : 'neutral'}
            label={
              totalHostCount === 0
                ? '尚未接入主机'
                : `${onlineHostCount}/${totalHostCount} 在线`
            }
          />
        }
        subtitle="单中心汇聚多机遥测 · 异常与待办 1 步直达处理"
        extra={
          <>
            <Segmented
              value={viewMode}
              onChange={(v) => setViewMode(v as 'overview' | 'sla')}
              options={[
                { value: 'overview', label: '集群总览' },
                {
                  value: 'sla',
                  label: (
                    <span>
                      <CrownOutlined style={{ color: 'var(--oh-ee)', marginRight: 4 }} />
                      SLA 驾驶舱
                    </span>
                  ),
                },
              ]}
            />
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
              刷新
            </Button>
            {firstOnline && (
              <Button icon={<CodeOutlined />} onClick={() => navigate(`/servers/${firstOnline.id}?tab=terminal`)}>
                打开终端
              </Button>
            )}
            <Button type="primary" icon={<PlusOutlined />} onClick={handleAddServer}>
              接入服务器
            </Button>
          </>
        }
      />

      {viewMode === 'sla' ? (
        <EEFeaturePreview
          title="EE 多组织 SLA 驾驶舱、365 天长周期趋势与 Prometheus 指标导出"
          subtitle="汇聚跨组织可用性 SLA、磁盘/内存容量耗尽预测、最长 365 天降采样趋势曲线，并提供受控 Bearer Token 的 Prometheus /metrics 采集端点。"
          cards={[
            { title: 'SLA 可用性与容量预测', description: '自动测算磁盘/内存日增长率并预测剩余耗尽天数。' },
            { title: '90d / 365d 长周期归档', description: '小时/天级降采样归档，洞察年度业务峰值与扩容拐点。' },
            { title: 'Prometheus 指标生态集成', description: '一键签发只读 Scrape Token，无缝接入 Grafana / VictoriaMetrics。' },
          ]}
        />
      ) : loading && servers.length === 0 && !overview ? (
        <Flex justify="center" style={{ padding: 48 }}>
          <Spin />
        </Flex>
      ) : (
        <>
          {/* 4 KPI Cards */}
          <Row gutter={[14, 14]}>
            <Col xs={24} sm={12} xl={6}>
              <div className="oh-kpi-card" style={{ cursor: 'pointer' }} onClick={() => navigate('/servers')}>
                <div className="oh-kpi-label">在线主机 / 纳管配额</div>
                <div className="oh-kpi-value">
                  {onlineHostCount}
                  <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--oh-text-muted)', marginLeft: 4 }}>
                    / {totalHostCount}（{hostQuotaBadge}）
                  </span>
                </div>
                <Flex gap={6} wrap="wrap" style={{ marginTop: 6 }}>
                  <StatusPill
                    tone={totalHostCount === 0 ? 'neutral' : offlineHostCount === 0 ? 'ok' : 'err'}
                    label={totalHostCount === 0 ? '待接入主机' : offlineHostCount === 0 ? '全部在线' : `${offlineHostCount} 台离线`}
                  />
                </Flex>
              </div>
            </Col>

            <Col xs={24} sm={12} xl={6}>
              <div className="oh-kpi-card" style={{ cursor: 'pointer' }} onClick={() => navigate('/alerts')}>
                <div className="oh-kpi-label">活跃告警与异常</div>
                <div
                  className="oh-kpi-value"
                  style={{
                    color:
                      criticalCount > 0
                        ? 'var(--oh-err)'
                        : warningCount > 0
                          ? 'var(--oh-warn)'
                          : totalHostCount === 0
                            ? 'var(--oh-text-muted)'
                            : 'var(--oh-ok)',
                  }}
                >
                  {totalAlerts}
                </div>
                <Flex gap={6} wrap="wrap" style={{ marginTop: 6 }}>
                  <StatusPill tone={criticalCount > 0 ? 'err' : 'neutral'} label={`${criticalCount} 严重`} />
                  <StatusPill tone={warningCount > 0 ? 'warn' : 'neutral'} label={`${warningCount} 警告`} />
                </Flex>
              </div>
            </Col>

            <Col xs={24} sm={12} xl={6}>
              <div className="oh-kpi-card" style={{ cursor: 'pointer' }} onClick={() => navigate('/docker')}>
                <div className="oh-kpi-label">运行中业务负载</div>
                <div className="oh-kpi-value">{sitesCount + runningContainersCount + dbsCount}</div>
                <div className="oh-tabular" style={{ fontSize: 12, color: 'var(--oh-text-muted)', marginTop: 6 }}>
                  {sitesCount} 网站 · {runningContainersCount} 容器 · {dbsCount} 数据库
                </div>
              </div>
            </Col>

            <Col xs={24} sm={12} xl={6}>
              <div className="oh-kpi-card" style={{ cursor: 'pointer' }} onClick={() => navigate('/backups')}>
                <div className="oh-kpi-label">证书与 24h 备份健康</div>
                <div
                  className="oh-kpi-value"
                  style={{
                    color:
                      failedBackupsCount > 0 || expiringCertsCount > 0
                        ? 'var(--oh-warn)'
                        : !hasHealthAssets
                          ? 'var(--oh-text-muted)'
                          : 'var(--oh-ok)',
                  }}
                >
                  {expiringCertsCount > 0 || failedBackupsCount > 0
                    ? `${expiringCertsCount + failedBackupsCount} 待处理`
                    : !hasHealthAssets
                      ? '暂无数据'
                      : '健康'}
                </div>
                <div className="oh-tabular" style={{ fontSize: 12, color: 'var(--oh-text-muted)', marginTop: 6 }}>
                  {totalCertsCount > 0 ? `临期证书 ${expiringCertsCount}` : '暂无证书'} ·{' '}
                  {totalBackupsCount > 0 ? `24h 失败备份 ${failedBackupsCount}` : '暂无备份'}
                </div>
              </div>
            </Col>
          </Row>

          {/* Anomalies + TOP 5 */}
          <Row gutter={[14, 14]}>
            <Col xs={24} lg={12}>
              <Card
                size="small"
                title="异常与待办聚合"
                extra={
                  <Button type="link" size="small" onClick={() => navigate('/alerts')}>
                    全部告警 <RightOutlined />
                  </Button>
                }
                style={{ height: '100%' }}
              >
                {effectiveAnomalies.length === 0 ? (
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description="当前无活跃异常、离线主机、临期证书或失败备份"
                  />
                ) : (
                  <Flex vertical>
                    {effectiveAnomalies.slice(0, 6).map((item) => (
                      <Flex
                        key={item.key}
                        justify="space-between"
                        align="center"
                        gap={10}
                        style={{
                          padding: '9px 0',
                          borderBottom: '1px solid var(--oh-border)',
                        }}
                      >
                        <Flex align="center" gap={8} style={{ minWidth: 0 }}>
                          <StatusPill tone={item.severity} label={item.tag} />
                          <Typography.Text ellipsis style={{ fontSize: 12.5 }}>
                            {item.title}
                          </Typography.Text>
                        </Flex>
                        <Button size="small" onClick={() => navigate(item.to)}>
                          {item.actionLabel}
                        </Button>
                      </Flex>
                    ))}
                  </Flex>
                )}
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card
                size="small"
                title="多机资源 TOP 5"
                extra={
                  <Segmented
                    size="small"
                    value={topMetric}
                    onChange={(v) => setTopMetric(v as TopMetric)}
                    options={[
                      { value: 'cpu', label: 'CPU' },
                      { value: 'memory', label: '内存' },
                      { value: 'disk', label: '磁盘' },
                    ]}
                  />
                }
                style={{ height: '100%' }}
              >
                {topRows.length === 0 ? (
                  <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无纳管主机采样" />
                ) : (
                  <Flex vertical gap={11} style={{ paddingTop: 4 }}>
                    {topRows.map(({ id, name, pct }) => {
                      const barColor =
                        pct === null
                          ? 'var(--oh-border-strong)'
                          : pct >= 85
                            ? 'var(--oh-err)'
                            : pct >= 70
                              ? 'var(--oh-warn)'
                              : topMetric === 'cpu'
                                ? 'var(--oh-brand)'
                                : topMetric === 'memory'
                                  ? 'var(--oh-telemetry)'
                                  : 'var(--oh-ok)'
                      return (
                        <Flex
                          key={id}
                          align="center"
                          gap={10}
                          style={{ cursor: 'pointer' }}
                          onClick={() => navigate(`/servers/${id}`)}
                        >
                          <Typography.Text
                            ellipsis
                            style={{ width: 136, fontWeight: 600, fontSize: 12.5, flexShrink: 0 }}
                          >
                            {name}
                          </Typography.Text>
                          <div
                            style={{
                              flex: 1,
                              height: 7,
                              borderRadius: 999,
                              background: 'var(--oh-bg-elevated)',
                              overflow: 'hidden',
                            }}
                          >
                            <div
                              style={{
                                width: `${pct ?? 0}%`,
                                height: '100%',
                                borderRadius: 999,
                                background: barColor,
                                transition: 'width 0.25s ease',
                              }}
                            />
                          </div>
                          <span
                            className="oh-tabular"
                            style={{
                              width: 44,
                              textAlign: 'right',
                              fontSize: 12,
                              fontWeight: 700,
                              color: pct === null ? 'var(--oh-text-muted)' : 'var(--oh-text-secondary)',
                            }}
                          >
                            {pct === null ? '—' : `${pct}%`}
                          </span>
                        </Flex>
                      )
                    })}
                  </Flex>
                )}
              </Card>
            </Col>
          </Row>

          {/* Quick Actions */}
          <Card size="small" title="快捷入口">
            <Flex gap={10} wrap="wrap">
              <Button icon={<PlusOutlined />} onClick={handleAddServer}>
                接入新主机
              </Button>
              <Button icon={<GlobalOutlined />} onClick={() => navigate('/sites')}>
                管理网站与证书
              </Button>
              <Button icon={<AppstoreOutlined />} onClick={() => navigate('/apps')}>
                应用商店一键部署
              </Button>
              {firstOnline && (
                <Button icon={<CodeOutlined />} onClick={() => navigate(`/servers/${firstOnline.id}?tab=terminal`)}>
                  直连 {firstOnline.name} 终端
                </Button>
              )}
            </Flex>
          </Card>

          {/* Recent 10 Audit Records */}
          <Card
            size="small"
            title="近期关键操作审计（最近 10 条）"
            extra={
              <Button type="link" size="small" onClick={() => navigate('/audit')}>
                完整审计日志 <RightOutlined />
              </Button>
            }
          >
            <Table<AuditEntry>
              rowKey="id"
              size="small"
              columns={auditColumns}
              dataSource={recentAudits}
              pagination={false}
              scroll={{ x: 640 }}
              locale={{ emptyText: '暂无审计记录' }}
            />
          </Card>
        </>
      )}
    </Flex>
  )
}
