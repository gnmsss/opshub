import { useRequestScope } from '../hooks/useRequestScope'
import { publicAddressHint, resolveServerDisplayIPs } from '../utils/serverIp'
import ServerAddressValue from '../components/servers/ServerAddressValue'
import { useCallback, useEffect, useId, useState } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router'
import { App, Button, Card, Col, Descriptions, Empty, Flex, Form, Input, Modal, Row, Segmented, Select, Space, Spin, Tabs, Tag, Typography } from 'antd'
import {
  ArrowLeftOutlined,
  ClockCircleOutlined,
  CodeOutlined,
  ContainerOutlined,
  DashboardOutlined,
  EditOutlined,
  ExportOutlined,
  FolderOutlined,
  LineChartOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
} from '@ant-design/icons'

import { agentControlCapability } from '../agentControlCapability.mjs'
import { api, formatBytes, formatUptime, type Server } from '../api'
import IncidentBanner from '../components/common/IncidentBanner'
import StatusPill from '../components/common/StatusPill'
import ComposeExactReceiptPanel from '../components/docker/ComposeExactReceiptPanel'
import ComposeReceiptPanel from '../components/docker/ComposeReceiptPanel'
import ComposeView from '../components/docker/ComposeView'
import ContainersView from '../components/docker/ContainersView'
import ImagesView from '../components/docker/ImagesView'
import FileManager from '../components/FileManager'
import HostCronPanel from '../components/HostCronPanel'
import HostFirewallPanel from '../components/HostFirewallPanel'
import HostServicesPanel from '../components/HostServicesPanel'
import MetricsPanel from '../components/MetricsPanel'
import TerminalPanel from '../components/TerminalPanel'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { wave1Api, type ServerGroup } from '../services/wave1Api'
import { metricValue, networkMetricValue } from '../metricValidity.mjs'

type WorkbenchTab = 'overview' | 'monitor' | 'terminal' | 'files' | 'services' | 'docker' | 'cron' | 'firewall'

function RingGauge({
  percent,
  title,
  sub,
  tone,
}: {
  percent: number | null
  title: string
  sub: string
  tone: 'brand' | 'telemetry' | 'ok' | 'warn' | 'err'
}) {
  const gradId = useId()
  const val = percent === null ? 0 : Math.min(100, Math.max(0, Math.round(percent)))
  const r = 32
  const circ = 2 * Math.PI * r
  const off = circ * (1 - val / 100)
  const colorVar = `var(--oh-${tone})`

  return (
    <div
      style={{
        background: 'var(--oh-bg-subtle)',
        border: '1px solid var(--oh-border)',
        borderRadius: 10,
        padding: '14px 12px',
        textAlign: 'center',
        height: '100%',
      }}
    >
      <svg width="82" height="82" viewBox="0 0 82 82" aria-label={title}>
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={colorVar} />
            <stop offset="100%" stopColor="var(--oh-telemetry)" />
          </linearGradient>
        </defs>
        <circle cx="41" cy="41" r={r} fill="none" stroke="var(--oh-border-strong)" strokeWidth="6.5" opacity="0.45" />
        <circle
          cx="41"
          cy="41"
          r={r}
          fill="none"
          stroke={`url(#${gradId})`}
          strokeWidth="6.5"
          strokeDasharray={circ.toFixed(1)}
          strokeDashoffset={off.toFixed(1)}
          strokeLinecap="round"
          transform="rotate(-90 41 41)"
        />
        <text
          x="41"
          y="46"
          textAnchor="middle"
          fill="var(--oh-text-primary)"
          fontSize="15"
          fontWeight="800"
          className="oh-tabular"
        >
          {percent === null ? '—' : `${val}%`}
        </text>
      </svg>
      <div style={{ fontWeight: 700, fontSize: 13, marginTop: 4 }}>{title}</div>
      <div className="oh-tabular" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)', marginTop: 2 }}>
        {sub}
      </div>
    </div>
  )
}

export default function ServerDetailPage() {
  const { id = '' } = useParams()
  return <AgentServerDetail key={id} id={id} />
}

function AgentServerDetail({ id }: { id: string }) {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const { capabilities } = useCapabilities()

  const rawTab = params.get('tab') || 'overview'
  const composeAttempt = params.get('compose_attempt')
  const tab: WorkbenchTab =
    rawTab === 'compose-receipts'
      ? 'docker'
      : (['overview', 'monitor', 'terminal', 'files', 'services', 'docker', 'cron', 'firewall'].includes(rawTab)
          ? (rawTab as WorkbenchTab)
          : 'overview')

  const [dockerSub, setDockerSub] = useState<'containers' | 'compose' | 'images' | 'receipts'>(
    rawTab === 'compose-receipts' || composeAttempt ? 'receipts' : 'containers',
  )

  const actions = useRequestScope(id)
  const [server, setServer] = useState<Server | null>(null)
  const [groups, setGroups] = useState<ServerGroup[]>([])
  const [metaModalOpen, setMetaModalOpen] = useState(false)
  const [metaSaving, setMetaSaving] = useState(false)
  const [metaForm] = Form.useForm()
  const [notFound, setNotFound] = useState(false)
  const [readError, setReadError] = useState(false)
  const [readingTarget, setReadingTarget] = useState(id)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    void wave1Api
      .listServerGroups()
      .then((list) => setGroups(Array.isArray(list) ? list : []))
      .catch(() => {})
  }, [])

  const loadServer = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const list = await api.listServers()
        if (signal?.aborted) return
        const found = list.find((x) => x.id === id) ?? null
        setServer(found)
        setNotFound(!found)
        setReadError(false)
        setNow(Date.now())
      } catch {
        if (!signal?.aborted) setReadError(true)
      }
    },
    [id],
  )

  useEffect(() => {
    const controller = new AbortController()
    setServer(null)
    setReadingTarget(id)
    setNotFound(false)
    setReadError(false)
    void loadServer(controller.signal)
    const timer = window.setInterval(() => {
      void loadServer(controller.signal)
    }, 5000)
    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [id, loadServer])

  useEffect(() => {
    if (!server) return
    const brandName = capabilities.ui.brand_name || 'OpsHub'
    document.title = `${server.name} · ${brandName}`
  }, [server, capabilities.ui.brand_name])

  const switchTab = (next: string) => {
    setParams({ tab: next }, { replace: true })
  }

  const handleRename = async (nextName: string) => {
    if (!server || !nextName.trim() || nextName.trim() === server.name) return
    try {
      await api.renameServer(server.id, nextName.trim())
      message.success('主机名称已更新')
      void loadServer()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const openMetaModal = () => {
    if (!server) return
    metaForm.setFieldsValue({
      group_id: server.group_id || undefined,
      tags: server.tags ?? [],
      note: server.note ?? '',
    })
    setMetaModalOpen(true)
  }

  const saveMeta = async () => {
    if (!server) return
    const lease = actions.begin()
    const v = await metaForm.validateFields()
    if (!lease.current()) return
    setMetaSaving(true)
    try {
      await wave1Api.updateServerMetadata(server.id, {
        group_id: v.group_id ? String(v.group_id) : '',
        tags: Array.isArray(v.tags) ? v.tags.map((t: string) => String(t).trim()).filter(Boolean) : [],
        note: String(v.note ?? ''),
      })
      message.success('主机分组、标签与备注已更新')
      setMetaModalOpen(false)
      void loadServer()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setMetaSaving(false)
    }
  }

  if (readingTarget !== id || (server && server.id !== id)) return <Spin />
  if (notFound) {
    return (
      <IncidentBanner
        severity="error"
        title="服务器不存在或已被移除"
        dismissible={false}
        action={
          <Button size="small" onClick={() => navigate('/servers')}>
            返回服务器列表
          </Button>
        }
      />
    )
  }
  if (!server) {
    return readError ? (
      <IncidentBanner severity="warning" title="服务器信息读取失败，正在自动重试…" dismissible={false} />
    ) : (
      <Flex justify="center" style={{ padding: 48 }}>
        <Spin />
      </Flex>
    )
  }

  const m = server.metrics
  const cpu = metricValue(m, 'cpu', { now })
  const mem = metricValue(m, 'memory', { now })
  const disk = metricValue(m, 'disk', { now })
  const net = networkMetricValue(m, { now })
  const loadPct =
    m && Number.isFinite(m.load1) && server.host.cpu_cores > 0
      ? Math.min(100, Math.round((m.load1 / server.host.cpu_cores) * 100))
      : null

  const control = agentControlCapability(server, {
    readFailed: readError,
    requestedAt: performance.now(),
    now: performance.now(),
  })
  const tunnelReady = Boolean(server.online && server.agent_control_tunnel_attached !== false)
  const displayIPs = resolveServerDisplayIPs(server)
  const appShellHasBanner =
    capabilities.license.status === 'expired' ||
    capabilities.license.status === 'invalid' ||
    capabilities.license.status === 'grace' ||
    capabilities.quotas.managed_hosts.exceeded ||
    capabilities.quotas.admin_seats.exceeded

  return (
    <Flex vertical gap={14}>
      {!appShellHasBanner && readError && (
        <IncidentBanner severity="warning" title="主机状态轮询暂时失败，以下显示为最近一次采样结果。" />
      )}
      {!appShellHasBanner && !readError && !server.online && (
        <IncidentBanner severity="error" title="Agent 当前离线，实时终端、文件与容器操作暂不可用；仍可查看历史监控与回执。" />
      )}

      {/* Compact Host Status Bar */}
      <Card size="small">
        <Flex justify="space-between" align="flex-start" wrap="wrap" gap={12}>
          <Flex vertical gap={4} style={{ minWidth: 0, flex: '1 1 auto' }}>
            <Flex align="center" gap={10} wrap="wrap">
              <Button type="text" size="small" icon={<ArrowLeftOutlined />} onClick={() => navigate('/servers')} />
              <Typography.Title
                level={4}
                style={{ margin: 0, fontWeight: 700 }}
                editable={{ onChange: (v) => void handleRename(v), tooltip: '行内编辑主机名' }}
              >
                {server.name}
              </Typography.Title>
              <StatusPill
                tone={server.online ? 'ok' : 'err'}
                label={server.online ? (server.mtls_enabled === false ? '在线 · 兼容' : '在线 · mTLS') : 'Agent 离线'}
                tooltip={control.label}
              />
              {(server.group_name || server.group) && (
                <StatusPill tone="brand" dot={false} label={server.group_name || server.group} />
              )}
              {(server.tags ?? []).map((tag) => (
                <Tag key={tag} style={{ marginInlineEnd: 0, fontSize: 11 }}>
                  {tag}
                </Tag>
              ))}
            </Flex>
            <Flex vertical gap={4} style={{ paddingLeft: 34 }}>
                <Space size={4}>
                  <Typography.Text type="secondary">公网 IP</Typography.Text>
                  <ServerAddressValue ips={displayIPs.publicIPs} hint={publicAddressHint(displayIPs)} />
                </Space>
                <Space size={4}>
                  <Typography.Text type="secondary">内网 IP</Typography.Text>
                  <ServerAddressValue ips={displayIPs.privateIPs} hint="宿主机内网地址" />
                </Space>
            </Flex>
            <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-muted)', paddingLeft: 34 }}>
              {server.host.platform || server.host.os} {server.host.platform_version} · {server.host.kernel_version || server.host.arch} ·{' '}
              {server.host.cpu_cores} 核 / {formatBytes(server.host.mem_total)}
              {server.online && m ? ` · 已运行 ${formatUptime(m.uptime)}` : ''}
            </Typography.Text>
          </Flex>

          <Flex align="center" gap={8} style={{ flexShrink: 0 }}>
            <Button size="small" icon={<EditOutlined />} onClick={openMetaModal}>
              分组与标签
            </Button>
            <Button
              size="small"
              type="primary"
              icon={<ExportOutlined />}
              disabled={!tunnelReady}
              onClick={() => window.open(`/servers/${server.id}?tab=terminal`, '_blank', 'noopener,noreferrer')}
            >
              新窗口开终端
            </Button>
          </Flex>
        </Flex>
      </Card>

      {/* Flat Single-Layer 8-Tab Workbench */}
      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={switchTab}
          items={[
            {
              key: 'overview',
              label: (
                <span>
                  <DashboardOutlined /> 概览
                </span>
              ),
              children: (
                <Flex vertical gap={14}>
                  <Row gutter={[12, 12]}>
                    <Col xs={12} md={6}>
                      <RingGauge
                        percent={server.online && cpu.state === 'valid' ? cpu.percent : null}
                        title="CPU 使用率"
                        sub={`${server.host.cpu_cores} 核 · ${server.host.arch}`}
                        tone={cpu.percent && cpu.percent >= 85 ? 'err' : 'brand'}
                      />
                    </Col>
                    <Col xs={12} md={6}>
                      <RingGauge
                        percent={server.online && mem.state === 'valid' ? mem.percent : null}
                        title="内存使用率"
                        sub={
                          server.online && mem.state === 'valid'
                            ? `${formatBytes(mem.used!)} / ${formatBytes(mem.total!)}`
                            : formatBytes(server.host.mem_total)
                        }
                        tone={mem.percent && mem.percent >= 80 ? 'warn' : 'telemetry'}
                      />
                    </Col>
                    <Col xs={12} md={6}>
                      <RingGauge
                        percent={server.online ? loadPct : null}
                        title="系统负载"
                        sub={
                          server.online && m
                            ? `Load ${m.load1.toFixed(2)} / ${m.load5.toFixed(2)} / ${m.load15.toFixed(2)}`
                            : '离线无采样'
                        }
                        tone={loadPct !== null && loadPct >= 85 ? 'warn' : 'brand'}
                      />
                    </Col>
                    <Col xs={12} md={6}>
                      <RingGauge
                        percent={server.online && disk.state === 'valid' ? disk.percent : null}
                        title="根分区 /"
                        sub={
                          server.online && disk.state === 'valid'
                            ? `${formatBytes(disk.used!)} / ${formatBytes(disk.total!)}`
                            : '等待采样'
                        }
                        tone={disk.percent && disk.percent >= 85 ? 'err' : 'ok'}
                      />
                    </Col>
                  </Row>

                  <Row gutter={[14, 14]}>
                    <Col xs={24} lg={12}>
                      <Card size="small" title="主机系统信息" extra={<StatusPill tone="ok" label={server.host.agent_version || 'Agent'} />}>
                        <Descriptions
                          size="small"
                          column={1}
                          items={[
                            { key: 'hn', label: '主机名', children: <span className="oh-mono">{server.host.hostname}</span> },
                            {
                              key: 'os',
                              label: '操作系统',
                              children: `${server.host.platform || server.host.os} ${server.host.platform_version} (${server.host.arch})`,
                            },
                            { key: 'ker', label: '内核版本', children: <span className="oh-mono">{server.host.kernel_version || '—'}</span> },
                            {
                              key: 'ips',
                              label: '公网 IP',
                              children: <ServerAddressValue ips={displayIPs.publicIPs} hint={publicAddressHint(displayIPs)} />,
                            },
                            {
                              key: 'lan-ip',
                              label: '内网 IP',
                              children: <ServerAddressValue ips={displayIPs.privateIPs} hint="宿主机内网地址" />,
                            },
                            {
                              key: 'up',
                              label: '运行时长',
                              children: <span className="oh-tabular">{server.online && m ? formatUptime(m.uptime) : '离线'}</span>,
                            },
                            {
                              key: 'auth',
                              label: '接入认证',
                              children: (
                                <StatusPill
                                  tone={server.mtls_enabled === false ? 'warn' : 'ok'}
                                  label={server.mtls_enabled === false ? 'Legacy Token 兼容模式' : 'mTLS 双向证书认证'}
                                />
                              ),
                            },
                            {
                              key: 'grp',
                              label: '分组与标签',
                              children: (
                                <Flex gap={6} wrap="wrap" align="center">
                                  <span>{server.group_name || server.group || '未分组'}</span>
                                  {(server.tags ?? []).map((t) => (
                                    <Tag key={t} style={{ marginInlineEnd: 0 }}>
                                      {t}
                                    </Tag>
                                  ))}
                                </Flex>
                              ),
                            },
                            {
                              key: 'note',
                              label: '运维备注',
                              children: server.note || '—',
                            },
                          ]}
                        />
                      </Card>
                    </Col>

                    <Col xs={24} lg={12}>
                      <Card size="small" title="实时网络与快捷运维">
                        <Flex vertical gap={12}>
                          <Flex
                            justify="space-between"
                            align="center"
                            style={{
                              padding: '10px 12px',
                              borderRadius: 8,
                              background: 'var(--oh-bg-subtle)',
                              border: '1px solid var(--oh-border)',
                            }}
                          >
                            <span style={{ color: 'var(--oh-text-muted)', fontSize: 12 }}>实时网络速率</span>
                            <span className="oh-mono oh-tabular" style={{ fontWeight: 700, color: 'var(--oh-telemetry)' }}>
                              {server.online && net.state === 'valid'
                                ? `↓ ${formatBytes(net.rx!)}/s   ↑ ${formatBytes(net.tx!)}/s`
                                : '—'}
                            </span>
                          </Flex>
                          <Flex
                            justify="space-between"
                            align="center"
                            style={{
                              padding: '10px 12px',
                              borderRadius: 8,
                              background: 'var(--oh-bg-subtle)',
                              border: '1px solid var(--oh-border)',
                            }}
                          >
                            <span style={{ color: 'var(--oh-text-muted)', fontSize: 12 }}>累计网络流量</span>
                            <span className="oh-mono oh-tabular" style={{ fontSize: 12 }}>
                              {server.online && m ? `RX ${formatBytes(m.net_rx_bytes)} · TX ${formatBytes(m.net_tx_bytes)}` : '—'}
                            </span>
                          </Flex>
                          <Flex gap={8} wrap="wrap">
                            <Button size="small" type="primary" icon={<CodeOutlined />} disabled={!tunnelReady} onClick={() => switchTab('terminal')}>
                              打开 Web 终端
                            </Button>
                            <Button size="small" icon={<FolderOutlined />} disabled={!tunnelReady} onClick={() => switchTab('files')}>
                              文件管理器
                            </Button>
                            <Button size="small" icon={<ContainerOutlined />} disabled={!tunnelReady} onClick={() => switchTab('docker')}>
                              管理容器
                            </Button>
                            <Button size="small" icon={<LineChartOutlined />} onClick={() => switchTab('monitor')}>
                              历史监控曲线
                            </Button>
                          </Flex>
                        </Flex>
                      </Card>
                    </Col>
                  </Row>
                </Flex>
              ),
            },
            {
              key: 'monitor',
              label: (
                <span>
                  <LineChartOutlined /> 监控
                </span>
              ),
              children: tab === 'monitor' ? <MetricsPanel serverId={id} /> : null,
            },
            {
              key: 'terminal',
              label: (
                <span>
                  <CodeOutlined /> 终端
                </span>
              ),
              disabled: !tunnelReady,
              children: tab === 'terminal' ? <TerminalPanel serverId={id} visible={tab === 'terminal'} /> : null,
            },
            {
              key: 'files',
              label: (
                <span>
                  <FolderOutlined /> 文件
                </span>
              ),
              disabled: !tunnelReady,
              children: tab === 'files' ? <FileManager serverId={id} online={server.online} /> : null,
            },
            {
              key: 'services',
              label: (
                <span>
                  <SettingOutlined /> 服务与进程
                </span>
              ),
              children: tab === 'services' ? <HostServicesPanel serverId={id} online={server.online} /> : null,
            },
            {
              key: 'docker',
              label: (
                <span>
                  <ContainerOutlined /> 容器
                </span>
              ),
              children:
                tab === 'docker' ? (
                  <Flex vertical gap={12}>
                    <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
                      <Segmented
                        value={dockerSub}
                        onChange={(v) => setDockerSub(v as typeof dockerSub)}
                        options={[
                          { value: 'containers', label: '容器' },
                          { value: 'compose', label: 'Compose 项目' },
                          { value: 'images', label: '镜像' },
                          { value: 'receipts', label: 'Compose 回执' },
                        ]}
                      />
                    </Flex>
                    {dockerSub === 'containers' && tunnelReady && <ContainersView serverId={id} />}
                    {dockerSub === 'compose' && tunnelReady && <ComposeView key={id} serverId={id} />}
                    {dockerSub === 'images' && tunnelReady && <ImagesView serverId={id} />}
                    {dockerSub === 'receipts' &&
                      (composeAttempt === null ? (
                        <ComposeReceiptPanel key={id} server={id} />
                      ) : (
                        <ComposeExactReceiptPanel
                          key={JSON.stringify([id, composeAttempt])}
                          server={id}
                          audit={composeAttempt}
                          onExit={() => setParams({ tab: 'docker' }, { replace: true })}
                        />
                      ))}
                    {!tunnelReady && dockerSub !== 'receipts' && (
                      <Empty
                        image={Empty.PRESENTED_IMAGE_SIMPLE}
                        description="Agent 当前离线，无法读取实时 Docker 容器列表；可切换到「Compose 回执」查看只读记录。"
                      />
                    )}
                  </Flex>
                ) : null,
            },
            {
              key: 'cron',
              label: (
                <span>
                  <ClockCircleOutlined /> 计划任务
                </span>
              ),
              children: tab === 'cron' ? <HostCronPanel serverId={id} online={server.online} /> : null,
            },
            {
              key: 'firewall',
              label: (
                <span>
                  <SafetyCertificateOutlined /> 防火墙
                </span>
              ),
              children: tab === 'firewall' ? <HostFirewallPanel serverId={id} online={server.online} /> : null,
            },
          ]}
        />
      </Card>

      <Modal
        open={metaModalOpen}
        title={`编辑分组与标签：${server.name}`}
        onCancel={() => setMetaModalOpen(false)}
        onOk={() => void saveMeta()}
        confirmLoading={metaSaving}
        okText="保存"
        destroyOnHidden
      >
        <Form form={metaForm} layout="vertical">
          <Form.Item name="group_id" label="所属分组">
            <Select
              allowClear
              placeholder="选择主机分组（留空表示未分组）"
              options={groups.map((g) => ({ value: g.id, label: g.name }))}
            />
          </Form.Item>
          <Form.Item name="tags" label="资产标签" extra="输入标签后回车确认。">
            <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="prod, nginx, db" />
          </Form.Item>
          <Form.Item name="note" label="运维备注">
            <Input.TextArea rows={3} placeholder="机房位置、负责团队或注意事项…" />
          </Form.Item>
        </Form>
      </Modal>
    </Flex>
  )
}
