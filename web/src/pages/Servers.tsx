import { useRequestScope } from '../hooks/useRequestScope'
import { resolveServerDisplayIPs } from '../utils/serverIp'
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { App, Button, Card, Drawer, Flex, Form, Input, InputNumber, Modal, Popconfirm, Segmented, Select, Table, Tag, Tooltip, Typography } from 'antd'
import type { TableColumnsType } from 'antd'
import {
  CloudUploadOutlined,
  CodeOutlined,
  CrownOutlined,
  DeleteOutlined,
  DesktopOutlined,
  EditOutlined,
  FolderOutlined,
  KeyOutlined,
  PlusOutlined,
  ReloadOutlined,
  TagsOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { agentControlCapability } from '../agentControlCapability.mjs'
import { api, formatBytes, formatUptime, type Server } from '../api'
import AddServerModal from '../components/AddServerModal'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import {
  AgentLifecycleDrawer,
  BatchOrchestrationDrawer,
} from '../components/servers/FleetBatchAndAgentDrawers'
import SSHConnectionsPanel from '../components/SSHConnectionsPanel'
import { useCapabilities } from '../contexts/CapabilitiesContext'
import { useHostScope } from '../contexts/HostScopeContext'
import { formatQuotaLimit, isUnlimitedLimit } from '../services/capabilities'
import { wave1Api, type ServerGroup } from '../services/wave1Api'
import { metricValue, metricStateLabels, readAgentMetricServers } from '../metricValidity.mjs'

const POLL_MS = 5000

function MiniMetricBar({
  label,
  percent,
  tip,
  tone,
}: {
  label: string
  percent: number | null
  tip: string
  tone: 'brand' | 'telemetry' | 'ok' | 'warn' | 'err'
}) {
  return (
    <Tooltip title={tip}>
      <div style={{ width: 50 }}>
        <Flex justify="space-between" style={{ fontSize: 10, color: 'var(--oh-text-muted)' }} className="oh-tabular">
          <span>{label}</span>
          <span style={{ fontWeight: 700, color: 'var(--oh-text-secondary)' }}>
            {percent === null ? '—' : `${percent}%`}
          </span>
        </Flex>
        <div
          style={{
            height: 4,
            borderRadius: 999,
            background: 'var(--oh-bg-elevated)',
            overflow: 'hidden',
            marginTop: 2,
          }}
        >
          <div
            style={{
              width: `${percent ?? 0}%`,
              height: '100%',
              borderRadius: 999,
              background: percent === null ? 'transparent' : `var(--oh-${tone})`,
            }}
          />
        </div>
      </div>
    </Tooltip>
  )
}

export default function ServersPage() {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const { capabilities, hostsAtLimit, openQuotaModal, refresh: refreshCapabilities } = useCapabilities()
  const { refreshServers, scopeServerId } = useHostScope()

  const [servers, setServers] = useState<Server[]>([])
  const [groups, setGroups] = useState<ServerGroup[]>([])
  const [knownTags, setKnownTags] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)
  const [sshDrawerOpen, setSshDrawerOpen] = useState(false)
  const [agentDrawerOpen, setAgentDrawerOpen] = useState(false)
  const [batchDrawerOpen, setBatchDrawerOpen] = useState(false)
  const [groupsModalOpen, setGroupsModalOpen] = useState(false)
  const [editingGroup, setEditingGroup] = useState<ServerGroup | null>(null)
  const [groupSaving, setGroupSaving] = useState(false)
  const [groupForm] = Form.useForm()
  const [editingMeta, setEditingMeta] = useState<Server | null>(null)
  const metaActions = useRequestScope(`${scopeServerId}:${editingMeta?.id}`)
  const [metaSaving, setMetaSaving] = useState(false)
  const [metaForm] = Form.useForm()
  const [deleting, setDeleting] = useState<Server | null>(null)
  const [failed, setFailed] = useState(false)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<'all' | 'online' | 'offline'>('all')
  const [groupFilter, setGroupFilter] = useState<string>('')
  const [tagFilter, setTagFilter] = useState<string>('')
  const [now, setNow] = useState(Date.now())
  const [requestedAt, setRequestedAt] = useState<number | null>(null)
  const [controlNow, setControlNow] = useState(() => performance.now())
  const requestId = useRef(0)
  const controller = useRef<AbortController | null>(null)

  useLayoutEffect(() => { setEditingMeta(null); setDeleting(null); setMetaSaving(false) }, [scopeServerId])

  const loadGroups = useCallback(async () => {
    try {
      const list = await wave1Api.listServerGroups()
      setGroups(Array.isArray(list) ? list : [])
    } catch {
      // keep existing groups when endpoint unavailable
    }
  }, [])

  const hasBackendFilter = Boolean(groupFilter || tagFilter || statusFilter !== 'all' || search.trim())

  const load = useCallback(async () => {
    const epoch = ++requestId.current
    controller.current?.abort()
    const current = new AbortController()
    const started = performance.now()
    controller.current = current
    try {
      const next = hasBackendFilter
        ? await wave1Api.listServersFiltered(
            {
              group_id: groupFilter || undefined,
              tag: tagFilter || undefined,
              status: statusFilter === 'all' ? '' : statusFilter,
              q: search.trim() || undefined,
            },
            current.signal,
          )
        : await readAgentMetricServers(current.signal)
      if (epoch !== requestId.current) return
      setServers(next)
      setKnownTags((prev) => {
        const merged = new Set(prev)
        for (const s of next) {
          for (const t of s.tags ?? []) {
            if (t) merged.add(t)
          }
        }
        return [...merged].sort()
      })
      setFailed(false)
      setNow(Date.now())
      setRequestedAt(started)
      setControlNow(performance.now())
    } catch {
      if (epoch !== requestId.current) return
      setFailed(true)
    } finally {
      if (epoch === requestId.current) {
        setLoading(false)
        controller.current = null
      }
    }
  }, [hasBackendFilter, groupFilter, tagFilter, statusFilter, search])

  useEffect(() => {
    void loadGroups()
  }, [loadGroups])

  useEffect(() => {
    void load()
    const t = setInterval(() => {
      if (!controller.current) void load()
    }, POLL_MS)
    const clock = setInterval(() => {
      setNow(Date.now())
      setControlNow(performance.now())
    }, 1000)
    return () => {
      ++requestId.current
      controller.current?.abort()
      clearInterval(t)
      clearInterval(clock)
    }
  }, [load])

  const openAddServer = useCallback(() => {
    const mh = capabilities.quotas.managed_hosts
    const localBlocked = !isUnlimitedLimit(mh.limit) && servers.length >= mh.limit
    if (!mh.can_add || hostsAtLimit || localBlocked) {
      openQuotaModal('hosts')
      return
    }
    setAdding(true)
  }, [capabilities.quotas.managed_hosts, hostsAtLimit, openQuotaModal, servers.length])

  useEffect(() => {
    if (params.get('add') === '1' && !loading) {
      setParams({}, { replace: true })
      openAddServer()
    }
  }, [params, loading, openAddServer, setParams])

  const rename = async (s: Server, name: string) => {
    if (!name.trim() || name === s.name) return
    try {
      await api.renameServer(s.id, name.trim())
      message.success('主机名称已更新')
      void load()
      void refreshServers()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const remove = async (s: Server) => {
    try {
      await api.deleteServer(s.id)
      message.success(`已移除 ${s.name}`)
      setDeleting(null)
      await load()
      void loadGroups()
      void refreshServers()
      void refreshCapabilities()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const openEditMeta = (s: Server) => {
    setEditingMeta(s)
    metaForm.setFieldsValue({
      name: s.name,
      group_id: s.group_id || undefined,
      tags: s.tags ?? [],
      note: s.note ?? '',
    })
  }

  const saveMeta = async () => {
    if (!editingMeta) return
    const lease = metaActions.begin()
    const v = await metaForm.validateFields()
    if (!lease.current() || (scopeServerId !== 'all' && editingMeta.id !== scopeServerId)) return
    setMetaSaving(true)
    try {
      await wave1Api.updateServerMetadata(editingMeta.id, {
        name: String(v.name ?? '').trim() || undefined,
        group_id: v.group_id ? String(v.group_id) : '',
        tags: Array.isArray(v.tags) ? v.tags.map((t: string) => String(t).trim()).filter(Boolean) : [],
        note: String(v.note ?? ''),
      })
      if (!lease.current()) return
      message.success('主机分组与标签已更新')
      await Promise.all([load(), loadGroups()])
      if (!lease.current()) return
      void refreshServers()
      setEditingMeta(null)
    } catch (e) {
      if (lease.current()) message.error((e as Error).message)
    } finally {
      if (lease.current()) setMetaSaving(false)
    }
  }

  const saveGroup = async () => {
    const v = await groupForm.validateFields()
    setGroupSaving(true)
    try {
      if (editingGroup) {
        await wave1Api.updateServerGroup(editingGroup.id, {
          name: v.name.trim(),
          description: v.description?.trim() ?? '',
          sort_order: typeof v.sort_order === 'number' ? v.sort_order : 0,
        })
        message.success('主机分组已更新')
      } else {
        await wave1Api.createServerGroup({
          name: v.name.trim(),
          description: v.description?.trim() ?? '',
          sort_order: typeof v.sort_order === 'number' ? v.sort_order : 0,
        })
        message.success('主机分组已创建')
      }
      setEditingGroup(null)
      groupForm.resetFields()
      await Promise.all([loadGroups(), load()])
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setGroupSaving(false)
    }
  }

  const deleteGroup = async (g: ServerGroup) => {
    try {
      await wave1Api.deleteServerGroup(g.id)
      message.success(`已删除分组 ${g.name}`)
      if (groupFilter === g.id) setGroupFilter('')
      if (editingGroup?.id === g.id) {
        setEditingGroup(null)
        groupForm.resetFields()
      }
      await Promise.all([loadGroups(), load()])
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const scopedServers = useMemo(() => servers.filter(s => scopeServerId === 'all' || s.id === scopeServerId), [servers, scopeServerId])
  const online = scopedServers.filter((s) => s.online).length
  const offline = scopedServers.length - online

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase()
    return servers.filter((s) => {
      if (scopeServerId !== 'all' && s.id !== scopeServerId) return false
      if (statusFilter === 'online' && !s.online) return false
      if (statusFilter === 'offline' && s.online) return false
      if (groupFilter && s.group_id !== groupFilter) return false
      if (tagFilter && !(s.tags ?? []).includes(tagFilter)) return false
      if (!q) return true
      const ips = (s.host.ip_addrs ?? []).join(' ').toLowerCase()
      const tags = (s.tags ?? []).join(' ').toLowerCase()
      return (
        s.name.toLowerCase().includes(q) ||
        (s.remote_addr ?? '').toLowerCase().includes(q) ||
        s.host.hostname.toLowerCase().includes(q) ||
        ips.includes(q) ||
        tags.includes(q) ||
        (s.note ?? '').toLowerCase().includes(q)
      )
    })
  }, [servers, search, statusFilter, groupFilter, tagFilter, scopeServerId])

  const columns: TableColumnsType<Server> = [
    {
      title: '主机名 / 分组',
      key: 'name',
      width: 240,
      ellipsis: true,
      render: (_, s) => (
        <Flex vertical gap={3} style={{ minWidth: 0 }}>
          <Flex gap={6} align="center" wrap="wrap">
            <Typography.Link strong onClick={() => navigate(`/servers/${s.id}`)}>
              {s.name}
            </Typography.Link>
            <Typography.Text editable={{ onChange: (v) => void rename(s, v), tooltip: '重命名', text: s.name }} />
            {(s.group_name || s.group) && <StatusPill tone="brand" dot={false} label={s.group_name || s.group} />}
            {(s.tags ?? []).slice(0, 3).map((tag) => (
              <Tag key={tag} style={{ marginInlineEnd: 0, fontSize: 11 }}>
                {tag}
              </Tag>
            ))}
          </Flex>
          <Typography.Text ellipsis={{ tooltip: true }} style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
            {failed
              ? `上次记录${s.online ? '在线' : '离线'}，当前未知`
              : s.online
                ? `已运行 ${formatUptime(s.metrics?.uptime ?? 0)}`
                : s.last_seen_at
                  ? `离线 · 最后在线 ${dayjs.unix(s.last_seen_at).fromNow()}`
                  : '从未连接'}
            {s.note ? ` · ${s.note}` : ''}
          </Typography.Text>
        </Flex>
      ),
    },
    {
      title: 'IP 地址',
      key: 'ip',
      width: 145,
      ellipsis: true,
      render: (_, s) => {
        const ips = resolveServerDisplayIPs(s)
        return (
          <Flex vertical gap={2}>
            {ips.primary && (
              <Tooltip title={ips.primaryKind === 'public' ? '公网地址（网卡或观察到的连接来源）' : '内网地址'}>
                <Typography.Text copyable className="oh-mono" style={{ fontSize: 12 }}>
                  {ips.primary}
                </Typography.Text>
              </Tooltip>
            )}
            {ips.secondary.slice(0, 2).map((ip) => (
              <Typography.Text key={ip} className="oh-mono" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                {ips.privateIPs.includes(ip) ? '内网 ' : '公网 '}{ip}
              </Typography.Text>
            ))}
          </Flex>
        )
      },
    },
    {
      title: '系统与规格',
      key: 'os',
      width: 170,
      ellipsis: true,
      render: (_, s) => (
        <Flex vertical gap={2}>
          <span style={{ fontSize: 12.5 }}>
            {s.host.platform || s.host.os} {s.host.platform_version}
          </span>
          <Typography.Text className="oh-tabular" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
            {s.host.arch} · {s.host.cpu_cores} 核 · {formatBytes(s.host.mem_total)}
          </Typography.Text>
        </Flex>
      ),
    },
    {
      title: '实时水位',
      key: 'resources',
      width: 185,
      render: (_, s) => {
        const c = metricValue(s.metrics, 'cpu', { now })
        const m = metricValue(s.metrics, 'memory', { now })
        const d = metricValue(s.metrics, 'disk', { now })
        const cPct = !failed && s.online && c.state === 'valid' ? Math.round(c.percent!) : null
        const mPct = !failed && s.online && m.state === 'valid' ? Math.round(m.percent!) : null
        const dPct = !failed && s.online && d.state === 'valid' ? Math.round(d.percent!) : null
        return (
          <Flex gap={6} align="center">
            <MiniMetricBar
              label="CPU"
              percent={cPct}
              tone={cPct !== null && cPct >= 85 ? 'err' : 'brand'}
              tip={cPct !== null ? `CPU ${cPct}%` : metricStateLabels[c.state]}
            />
            <MiniMetricBar
              label="MEM"
              percent={mPct}
              tone={mPct !== null && mPct >= 75 ? 'warn' : 'telemetry'}
              tip={mPct !== null ? `${formatBytes(m.used!)} / ${formatBytes(m.total!)}` : metricStateLabels[m.state]}
            />
            <MiniMetricBar
              label="DSK"
              percent={dPct}
              tone={dPct !== null && dPct >= 85 ? 'err' : 'ok'}
              tip={dPct !== null ? `${formatBytes(d.used!)} / ${formatBytes(d.total!)}` : metricStateLabels[d.state]}
            />
          </Flex>
        )
      },
    },
    {
      title: '状态与通道',
      key: 'agent',
      width: 125,
      render: (_, s) => {
        const cap = agentControlCapability(s, { readFailed: failed, requestedAt, now: controlNow })
        return (
          <Flex vertical gap={4} align="start">
            <StatusPill
              tone={failed ? 'warn' : s.online ? 'ok' : 'err'}
              label={failed ? '状态未知' : s.online ? (s.mtls_enabled === false ? '在线 · 兼容' : '在线 · mTLS') : '离线'}
              tooltip={cap.label}
            />
            <Typography.Text className="oh-mono" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
              {s.host.agent_version || 'Agent'}
            </Typography.Text>
          </Flex>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      fixed: 'right',
      width: 190,
      render: (_, s) => (
        <Flex gap={4} align="center">
          <Button size="small" type="primary" icon={<DesktopOutlined />} onClick={() => navigate(`/servers/${s.id}`)}>
            工作台
          </Button>
          <Tooltip title="打开终端">
            <Button
              size="small"
              icon={<CodeOutlined />}
              disabled={!s.online}
              onClick={() => navigate(`/servers/${s.id}?tab=terminal`)}
            />
          </Tooltip>
          <Tooltip title="文件管理">
            <Button
              size="small"
              icon={<FolderOutlined />}
              disabled={!s.online}
              onClick={() => navigate(`/servers/${s.id}?tab=files`)}
            />
          </Tooltip>
          <Tooltip title="分组与标签">
            <Button size="small" icon={<EditOutlined />} onClick={() => openEditMeta(s)} />
          </Tooltip>
          <Tooltip title="移除主机">
            <Button size="small" type="text" danger icon={<DeleteOutlined />} onClick={() => setDeleting(s)} />
          </Tooltip>
        </Flex>
      ),
    },
  ]

  const mh = capabilities.quotas.managed_hosts
  const limit = mh.limit
  const isEE = capabilities.edition === 'ee'
  const appShellHasBanner =
    capabilities.license.status === 'expired' ||
    capabilities.license.status === 'invalid' ||
    capabilities.license.status === 'grace' ||
    mh.exceeded ||
    capabilities.quotas.admin_seats.exceeded
  const localOverLimit = !appShellHasBanner && !isUnlimitedLimit(limit) && servers.length > limit

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="服务器资产"
        badge={
          <StatusPill
            tone={isEE ? 'ee' : hostsAtLimit ? 'warn' : 'ok'}
            label={
              isUnlimitedLimit(limit)
                ? `${isEE ? 'EE' : 'CE'} · ${servers.length} 台（不限）`
                : `CE 配额 ${servers.length}/${formatQuotaLimit(limit)}`
            }
            tooltip="CE 社区版免费支持 3 台主机；存量主机运维、终端、文件与删除永不受限。"
          />
        }
        subtitle="Agent mTLS 出站长连接统一纳管 · 一键直达单机工作台"
        extra={
          <>
            <Button icon={<CloudUploadOutlined />} onClick={() => setAgentDrawerOpen(true)}>
              Agent 升级与诊断
            </Button>
            <Button icon={<CrownOutlined style={{ color: 'var(--oh-ee)' }} />} onClick={() => setBatchDrawerOpen(true)}>
              批量编排与维护窗
            </Button>
            <Button icon={<TagsOutlined />} onClick={() => setGroupsModalOpen(true)}>
              分组管理
            </Button>
            <Button icon={<KeyOutlined />} onClick={() => setSshDrawerOpen(true)}>
              SSH 免装配置
            </Button>
            <Button icon={<ReloadOutlined />} onClick={() => void load()} />
            <Button type="primary" icon={<PlusOutlined />} onClick={openAddServer}>
              接入服务器
            </Button>
          </>
        }
      />

      {failed && (
        <IncidentBanner severity="warning" title="服务器列表读取失败，下方仅保留上次快照；请刷新重试。" />
      )}
      {!failed && localOverLimit && (
        <IncidentBanner
          severity="warning"
          title={`当前纳管 ${servers.length} 台主机已超出 CE 免费额度（${limit} 台）。存量主机 100% 可正常运维与删除，但暂停继续新增。`}
          action={
            <Button size="small" onClick={() => openQuotaModal('hosts')}>
              查看授权说明
            </Button>
          }
        />
      )}

      <Card size="small">
        <Flex justify="space-between" align="center" wrap="wrap" gap={10} style={{ marginBottom: 12 }}>
          <Flex gap={8} wrap="wrap" align="center">
            <Segmented
              value={statusFilter}
              onChange={(v) => setStatusFilter(v as typeof statusFilter)}
              options={[
                { value: 'all', label: `全部 (${scopedServers.length})` },
                { value: 'online', label: `在线 (${online})` },
                { value: 'offline', label: `离线 (${offline})` },
              ]}
            />
            <Select
              allowClear
              placeholder="按主机分组筛选"
              value={groupFilter || undefined}
              onChange={(v) => setGroupFilter(v ?? '')}
              style={{ width: 170 }}
              options={groups.map((g) => ({ value: g.id, label: `${g.name} (${g.host_count})` }))}
            />
            <Select
              allowClear
              placeholder="按标签筛选"
              value={tagFilter || undefined}
              onChange={(v) => setTagFilter(v ?? '')}
              style={{ width: 150 }}
              options={knownTags.map((t) => ({ value: t, label: t }))}
            />
          </Flex>
          <Input.Search
            placeholder="搜索主机名、IP、标签或备注…"
            allowClear
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: 260 }}
          />
        </Flex>

        <Table
          rowKey="id"
          loading={loading}
          columns={columns}
          dataSource={filteredServers}
          pagination={false}
          scroll={{ x: 1055 }}
          locale={{
            emptyText: failed ? '服务器列表读取失败，请刷新重试' : '尚未接入任何服务器，点击右上角「接入服务器」开始',
          }}
        />
      </Card>

      <AddServerModal
        open={adding}
        onClose={() => {
          setAdding(false)
          void load()
          void refreshServers()
          void refreshCapabilities()
        }}
        serverCount={servers.length}
      />

      <Drawer
        title="SSH 连接配置（辅助登记 / 免装 Agent 采集）"
        open={sshDrawerOpen}
        onClose={() => setSshDrawerOpen(false)}
        width={880}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        destroyOnHidden
      >
        <SSHConnectionsPanel
          onConvertToAgent={() => {
            setSshDrawerOpen(false)
            openAddServer()
          }}
        />
      </Drawer>

      <AgentLifecycleDrawer
        open={agentDrawerOpen}
        servers={servers}
        onClose={() => setAgentDrawerOpen(false)}
        onRefresh={() => {
          void load()
          void refreshServers()
        }}
      />

      <BatchOrchestrationDrawer
        open={batchDrawerOpen}
        servers={servers}
        onClose={() => setBatchDrawerOpen(false)}
      />

      <Modal
        open={groupsModalOpen}
        title="主机分组管理"
        onCancel={() => {
          setGroupsModalOpen(false)
          setEditingGroup(null)
          groupForm.resetFields()
        }}
        footer={null}
        width={680}
        destroyOnHidden
      >
        <Flex vertical gap={14}>
          <Form form={groupForm} layout="inline" style={{ rowGap: 8 }}>
            <Form.Item name="name" rules={[{ required: true, message: '请输入分组名称' }]} style={{ flex: 1, minWidth: 140 }}>
              <Input placeholder="分组名称（如：生产华东）" />
            </Form.Item>
            <Form.Item name="description" style={{ flex: 1, minWidth: 160 }}>
              <Input placeholder="分组说明（可选）" />
            </Form.Item>
            <Form.Item name="sort_order" initialValue={0} style={{ width: 92 }}>
              <InputNumber min={0} max={999} placeholder="排序" style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item>
              <Flex gap={6}>
                <Button type="primary" loading={groupSaving} onClick={() => void saveGroup()}>
                  {editingGroup ? '保存修改' : '新增分组'}
                </Button>
                {editingGroup && (
                  <Button
                    onClick={() => {
                      setEditingGroup(null)
                      groupForm.resetFields()
                    }}
                  >
                    取消
                  </Button>
                )}
              </Flex>
            </Form.Item>
          </Form>

          <Table<ServerGroup>
            rowKey="id"
            size="small"
            pagination={false}
            dataSource={groups}
            locale={{ emptyText: '尚未创建任何主机分组' }}
            columns={[
              { title: '分组名称', dataIndex: 'name', render: (v: string) => <strong>{v}</strong> },
              { title: '说明', dataIndex: 'description', render: (v: string) => v || '—' },
              {
                title: '纳管主机数',
                dataIndex: 'host_count',
                width: 100,
                render: (n: number) => <span className="oh-tabular">{n}</span>,
              },
              {
                title: '操作',
                key: 'act',
                width: 120,
                render: (_, g) => (
                  <Flex gap={4}>
                    <Button
                      size="small"
                      type="link"
                      onClick={() => {
                        setEditingGroup(g)
                        groupForm.setFieldsValue({
                          name: g.name,
                          description: g.description,
                          sort_order: g.sort_order,
                        })
                      }}
                    >
                      编辑
                    </Button>
                    <Popconfirm title={`删除分组 ${g.name}？其下主机将变为未分组。`} onConfirm={() => void deleteGroup(g)}>
                      <Button size="small" type="link" danger>
                        删除
                      </Button>
                    </Popconfirm>
                  </Flex>
                ),
              },
            ]}
          />
        </Flex>
      </Modal>

      <Modal
        open={editingMeta !== null}
        title={editingMeta ? `编辑主机元数据：${editingMeta.name}` : '编辑主机元数据'}
        onCancel={() => setEditingMeta(null)}
        onOk={() => void saveMeta()}
        confirmLoading={metaSaving}
        okText="保存"
        destroyOnHidden
      >
        <Form form={metaForm} layout="vertical">
          <Form.Item name="name" label="主机显示名称" rules={[{ required: true, message: '请输入主机名称' }]}>
            <Input />
          </Form.Item>
          <Form.Item name="group_id" label="所属分组">
            <Select
              allowClear
              placeholder="选择主机分组（留空表示未分组）"
              options={groups.map((g) => ({ value: g.id, label: g.name }))}
            />
          </Form.Item>
          <Form.Item name="tags" label="资产标签" extra="输入标签后回车确认，可用于按环境或业务线筛选。">
            <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="prod, nginx, db" />
          </Form.Item>
          <Form.Item name="note" label="运维备注">
            <Input.TextArea rows={3} placeholder="机房位置、负责团队或注意事项…" />
          </Form.Item>
        </Form>
      </Modal>

      <DangerConfirmModal
        open={deleting !== null}
        title={deleting ? `移除服务器 ${deleting.name}？` : '移除服务器'}
        impact="移除后将断开该主机的 Agent 连接，如需再次纳管需要重新执行一次性安装命令。该操作不会删除宿主机业务数据。"
        confirmTarget={deleting?.name}
        okText="确认移除"
        onCancel={() => setDeleting(null)}
        onConfirm={async () => {
          if (deleting) await remove(deleting)
        }}
      />
    </Flex>
  )
}
