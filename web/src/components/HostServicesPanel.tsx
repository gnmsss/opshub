import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  App,
  Button,
  Drawer,
  Flex,
  Input,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import {
  CloseCircleOutlined,
  FileTextOutlined,
  PlayCircleOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  SyncOutlined,
} from '@ant-design/icons'

import { formatBytes } from '../api'
import {
  wave2Api,
  type ListeningPortItem,
  type ProcessItem,
  type SystemdUnitItem,
} from '../services/wave2Api'
import { wave5Api, type PackageUpdate } from '../services/wave5Api'
import DangerConfirmModal from './common/DangerConfirmModal'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

interface Props {
  serverId: string
  online?: boolean
}

type SubView = 'services' | 'processes' | 'ports' | 'packages'

export default function HostServicesPanel({ serverId, online = true }: Props) {
  const { message } = App.useApp()
  const [subView, setSubView] = useState<SubView>('services')

  // Systemd Services
  const [units, setUnits] = useState<SystemdUnitItem[]>([])
  const [systemdAvailable, setSystemdAvailable] = useState(true)
  const [servicesLoading, setServicesLoading] = useState(false)
  const [serviceStatusFilter, setServiceStatusFilter] = useState<string>('')
  const [serviceQuery, setServiceQuery] = useState('')
  const [busyUnit, setBusyUnit] = useState<string | null>(null)
  const [logUnit, setLogUnit] = useState<string | null>(null)
  const [logLines, setLogLines] = useState(200)
  const [logText, setLogText] = useState('')
  const [logLoading, setLogLoading] = useState(false)

  // Processes
  const [processes, setProcesses] = useState<ProcessItem[]>([])
  const [procLoading, setProcLoading] = useState(false)
  const [procQuery, setProcQuery] = useState('')
  const [killTarget, setKillTarget] = useState<{ proc: ProcessItem; signal: 'TERM' | 'KILL' } | null>(null)

  // Listening Ports
  const [ports, setPorts] = useState<ListeningPortItem[]>([])
  const [portsLoading, setPortsLoading] = useState(false)
  const [portQuery, setPortQuery] = useState('')

  // Packages & Security Patches (Wave 5B)
  const [pkgManager, setPkgManager] = useState('')
  const [pkgUpdates, setPkgUpdates] = useState<PackageUpdate[]>([])
  const [pkgLoading, setPkgLoading] = useState(false)
  const [pkgSelected, setPkgSelected] = useState<string[]>([])
  const [pkgUpgrading, setPkgUpgrading] = useState(false)
  const [pkgLog, setPkgLog] = useState('')

  const loadServices = useCallback(async () => {
    if (!online) return
    setServicesLoading(true)
    try {
      const res = await wave2Api.listServices(serverId, {
        status: serviceStatusFilter || undefined,
      })
      setSystemdAvailable(res.systemd_available)
      setUnits(Array.isArray(res.units) ? res.units : [])
    } catch {
      // handled globally
    } finally {
      setServicesLoading(false)
    }
  }, [online, serverId, serviceStatusFilter])

  const loadProcesses = useCallback(async () => {
    if (!online) return
    setProcLoading(true)
    try {
      const res = await wave2Api.listProcesses(serverId, false)
      setProcesses(Array.isArray(res.processes) ? res.processes : [])
    } catch {
      // handled globally
    } finally {
      setProcLoading(false)
    }
  }, [online, serverId])

  const loadPorts = useCallback(async () => {
    if (!online) return
    setPortsLoading(true)
    try {
      const res = await wave2Api.listPorts(serverId)
      setPorts(Array.isArray(res.ports) ? res.ports : [])
    } catch {
      // handled globally
    } finally {
      setPortsLoading(false)
    }
  }, [online, serverId])

  const loadPackages = useCallback(async () => {
    if (!online) return
    setPkgLoading(true)
    try {
      const res = await wave5Api.listPackageUpdates(serverId)
      setPkgManager(res.manager || '')
      setPkgUpdates(Array.isArray(res.updates) ? res.updates : [])
      setPkgSelected([])
    } catch {
      setPkgUpdates([])
    } finally {
      setPkgLoading(false)
    }
  }, [online, serverId])

  useEffect(() => {
    if (!online) return
    if (subView === 'services') void loadServices()
    else if (subView === 'processes') void loadProcesses()
    else if (subView === 'ports') void loadPorts()
    else void loadPackages()
  }, [online, subView, loadServices, loadProcesses, loadPorts, loadPackages])

  const runPackageUpgrade = async (opts: { security_only?: boolean; packages?: string[] }) => {
    setPkgUpgrading(true)
    setPkgLog('')
    try {
      await wave5Api.upgradePackagesStream(serverId, opts, (ev) => {
        if (ev.data) setPkgLog((prev) => prev + ev.data)
        if (ev.error) setPkgLog((prev) => prev + `\n[ERROR] ${ev.error}\n`)
      })
      message.success('软件包升级执行完毕')
      void loadPackages()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setPkgUpgrading(false)
    }
  }

  const runUnitAction = async (
    unitName: string,
    action: 'start' | 'stop' | 'restart' | 'reload' | 'enable' | 'disable',
  ) => {
    setBusyUnit(unitName)
    try {
      await wave2Api.serviceAction(serverId, unitName, action)
      message.success(`已执行 ${action}：${unitName}`)
      await loadServices()
    } catch {
      // handled globally
    } finally {
      setBusyUnit(null)
    }
  }

  const fetchUnitLogs = useCallback(
    async (unitName: string, lines: number) => {
      setLogLoading(true)
      try {
        const res = await wave2Api.serviceLogs(serverId, unitName, lines)
        const text = (res.entries ?? []).map((e) => e.line).join('\n')
        setLogText(text || '（暂无 journalctl 日志）')
      } catch (e) {
        setLogText(`读取日志失败：${(e as Error).message}`)
      } finally {
        setLogLoading(false)
      }
    },
    [serverId],
  )

  const openLogs = (unitName: string) => {
    setLogUnit(unitName)
    setLogLines(200)
    void fetchUnitLogs(unitName, 200)
  }

  const filteredUnits = useMemo(() => {
    const q = serviceQuery.trim().toLowerCase()
    if (!q) return units
    return units.filter(
      (u) => u.name.toLowerCase().includes(q) || (u.description || '').toLowerCase().includes(q),
    )
  }, [units, serviceQuery])

  const filteredProcs = useMemo(() => {
    const q = procQuery.trim().toLowerCase()
    if (!q) return processes
    return processes.filter(
      (p) =>
        String(p.pid).includes(q) ||
        p.user.toLowerCase().includes(q) ||
        p.command.toLowerCase().includes(q),
    )
  }, [processes, procQuery])

  const filteredPorts = useMemo(() => {
    const q = portQuery.trim().toLowerCase()
    if (!q) return ports
    return ports.filter(
      (p) =>
        String(p.port).includes(q) ||
        p.local_addr.toLowerCase().includes(q) ||
        (p.process || '').toLowerCase().includes(q) ||
        p.protocol.toLowerCase().includes(q),
    )
  }, [ports, portQuery])

  if (!online) {
    return (
      <IncidentBanner
        severity="warning"
        dismissible={false}
        title="该主机当前离线，暂无法读取 Systemd 服务、进程与监听端口。"
      />
    )
  }

  return (
    <Flex vertical gap={12}>
      <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
        <Segmented
          value={subView}
          onChange={(v) => setSubView(v as SubView)}
          options={[
            { value: 'services', label: `Systemd 服务 (${units.length})` },
            { value: 'processes', label: `运行进程 (${processes.length})` },
            { value: 'ports', label: `监听端口 (${ports.length})` },
            { value: 'packages', label: `软件包与补丁 (${pkgUpdates.length})` },
          ]}
        />

        {subView === 'services' && (
          <Flex gap={8} align="center" wrap="wrap">
            <Select
              size="small"
              value={serviceStatusFilter}
              onChange={setServiceStatusFilter}
              style={{ width: 120 }}
              options={[
                { value: '', label: '全部状态' },
                { value: 'active', label: '运行中' },
                { value: 'inactive', label: '已停止' },
                { value: 'failed', label: '异常 failed' },
              ]}
            />
            <Input.Search
              allowClear
              size="small"
              placeholder="搜索服务名或描述"
              style={{ width: 210 }}
              value={serviceQuery}
              onChange={(e) => setServiceQuery(e.target.value)}
            />
            <Button size="small" icon={<ReloadOutlined />} loading={servicesLoading} onClick={() => void loadServices()}>
              刷新
            </Button>
          </Flex>
        )}

        {subView === 'processes' && (
          <Flex gap={8} align="center" wrap="wrap">
            <Input.Search
              allowClear
              size="small"
              placeholder="按 PID / 用户 / 命令筛选"
              style={{ width: 220 }}
              value={procQuery}
              onChange={(e) => setProcQuery(e.target.value)}
            />
            <Button size="small" icon={<ReloadOutlined />} loading={procLoading} onClick={() => void loadProcesses()}>
              刷新
            </Button>
          </Flex>
        )}

        {subView === 'ports' && (
          <Flex gap={8} align="center" wrap="wrap">
            <Input.Search
              allowClear
              size="small"
              placeholder="按端口 / 进程 / 协议筛选"
              style={{ width: 220 }}
              value={portQuery}
              onChange={(e) => setPortQuery(e.target.value)}
            />
            <Button size="small" icon={<ReloadOutlined />} loading={portsLoading} onClick={() => void loadPorts()}>
              刷新
            </Button>
          </Flex>
        )}

        {subView === 'packages' && (
          <Flex gap={8} align="center" wrap="wrap">
            {pkgManager && <StatusPill tone="brand" dot={false} label={pkgManager} mono />}
            <Button
              size="small"
              type="primary"
              loading={pkgUpgrading}
              disabled={pkgUpdates.filter((u) => u.is_security).length === 0}
              onClick={() => void runPackageUpgrade({ security_only: true })}
            >
              仅升级安全补丁 ({pkgUpdates.filter((u) => u.is_security).length})
            </Button>
            <Button
              size="small"
              loading={pkgUpgrading}
              disabled={pkgSelected.length === 0}
              onClick={() => void runPackageUpgrade({ packages: pkgSelected })}
            >
              升级已选 ({pkgSelected.length})
            </Button>
            <Button size="small" icon={<ReloadOutlined />} loading={pkgLoading} onClick={() => void loadPackages()}>
              刷新
            </Button>
          </Flex>
        )}
      </Flex>

      {subView === 'services' && (
        <>
          {!systemdAvailable && (
            <IncidentBanner
              severity="info"
              dismissible={false}
              title="该主机未检测到 systemd（例如轻量容器或非 systemd 发行版），服务列表为空。"
            />
          )}
          <Table<SystemdUnitItem>
            rowKey="name"
            size="small"
            loading={servicesLoading}
            pagination={{ pageSize: 25, hideOnSinglePage: true }}
            scroll={{ x: 'max-content' }}
            dataSource={filteredUnits}
            locale={{ emptyText: '暂无匹配的 systemd 服务单元' }}
            columns={[
              {
                title: '服务单元',
                key: 'name',
                render: (_, r) => (
                  <Flex vertical gap={2}>
                    <span className="oh-mono" style={{ fontWeight: 600 }}>{r.name}</span>
                    {r.description && (
                      <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>{r.description}</span>
                    )}
                  </Flex>
                ),
              },
              {
                title: '运行状态',
                dataIndex: 'active_state',
                width: 140,
                render: (st: string, r) => (
                  <StatusPill
                    tone={st === 'active' ? 'ok' : st === 'failed' ? 'err' : st === 'activating' ? 'warn' : 'neutral'}
                    label={r.sub_state ? `${st} (${r.sub_state})` : st}
                  />
                ),
              },
              {
                title: '开机自启',
                dataIndex: 'enabled',
                width: 100,
                render: (on: boolean, r) => (
                  <Switch
                    size="small"
                    checked={on}
                    loading={busyUnit === r.name}
                    onChange={(v) => void runUnitAction(r.name, v ? 'enable' : 'disable')}
                  />
                ),
              },
              {
                title: '主 PID',
                dataIndex: 'main_pid',
                width: 90,
                render: (pid?: number) => <span className="oh-mono oh-tabular">{pid || '—'}</span>,
              },
              {
                title: '内存占用',
                dataIndex: 'memory_bytes',
                width: 110,
                render: (mem?: number) => <span className="oh-mono oh-tabular">{mem ? formatBytes(mem) : '—'}</span>,
              },
              {
                title: '操作',
                key: 'act',
                width: 210,
                render: (_, r) => (
                  <Space size={2}>
                    {r.active_state === 'active' ? (
                      <Tooltip title="停止">
                        <Button
                          size="small"
                          type="text"
                          icon={<PoweroffOutlined />}
                          loading={busyUnit === r.name}
                          onClick={() => void runUnitAction(r.name, 'stop')}
                        />
                      </Tooltip>
                    ) : (
                      <Tooltip title="启动">
                        <Button
                          size="small"
                          type="text"
                          icon={<PlayCircleOutlined />}
                          loading={busyUnit === r.name}
                          onClick={() => void runUnitAction(r.name, 'start')}
                        />
                      </Tooltip>
                    )}
                    <Tooltip title="重启">
                      <Button
                        size="small"
                        type="text"
                        icon={<SyncOutlined />}
                        loading={busyUnit === r.name}
                        onClick={() => void runUnitAction(r.name, 'restart')}
                      />
                    </Tooltip>
                    <Button
                      size="small"
                      type="link"
                      onClick={() => void runUnitAction(r.name, 'reload')}
                    >
                      重载
                    </Button>
                    <Tooltip title="journalctl 日志">
                      <Button size="small" type="text" icon={<FileTextOutlined />} onClick={() => openLogs(r.name)} />
                    </Tooltip>
                  </Space>
                ),
              },
            ]}
          />
        </>
      )}

      {subView === 'processes' && (
        <Table<ProcessItem>
          rowKey="pid"
          size="small"
          loading={procLoading}
          pagination={{ pageSize: 30, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          dataSource={filteredProcs}
          locale={{ emptyText: '暂无进程数据' }}
          columns={[
            {
              title: 'PID',
              dataIndex: 'pid',
              width: 82,
              render: (v: number) => <span className="oh-mono oh-tabular">{v}</span>,
            },
            {
              title: '用户',
              dataIndex: 'user',
              width: 105,
              render: (v: string) => <span className="oh-mono">{v}</span>,
            },
            {
              title: 'CPU %',
              dataIndex: 'cpu_percent',
              width: 90,
              sorter: (a, b) => a.cpu_percent - b.cpu_percent,
              render: (v: number) => <span className="oh-mono oh-tabular">{v.toFixed(1)}%</span>,
            },
            {
              title: '内存 %',
              dataIndex: 'mem_percent',
              width: 90,
              sorter: (a, b) => a.mem_percent - b.mem_percent,
              render: (v: number) => <span className="oh-mono oh-tabular">{v.toFixed(1)}%</span>,
            },
            {
              title: 'RSS',
              dataIndex: 'rss_bytes',
              width: 96,
              sorter: (a, b) => a.rss_bytes - b.rss_bytes,
              render: (v: number) => <span className="oh-mono oh-tabular">{formatBytes(v)}</span>,
            },
            {
              title: '状态',
              dataIndex: 'stat',
              width: 72,
              render: (v: string) => <Tag style={{ marginInlineEnd: 0 }}>{v}</Tag>,
            },
            {
              title: '命令行',
              dataIndex: 'command',
              ellipsis: true,
              render: (cmd: string) => (
                <Tooltip title={cmd}>
                  <span className="oh-mono" style={{ fontSize: 12 }}>{cmd}</span>
                </Tooltip>
              ),
            },
            {
              title: '操作',
              key: 'act',
              width: 130,
              render: (_, p) => (
                <Space size={4}>
                  <Button
                    size="small"
                    type="link"
                    disabled={p.pid <= 1}
                    onClick={() => setKillTarget({ proc: p, signal: 'TERM' })}
                  >
                    终止
                  </Button>
                  <Button
                    size="small"
                    type="link"
                    danger
                    disabled={p.pid <= 1}
                    icon={<CloseCircleOutlined />}
                    onClick={() => setKillTarget({ proc: p, signal: 'KILL' })}
                  >
                    强杀
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      )}

      {subView === 'ports' && (
        <Table<ListeningPortItem>
          rowKey={(r) => `${r.protocol}-${r.local_addr}-${r.port}-${r.pid ?? 0}`}
          size="small"
          loading={portsLoading}
          pagination={{ pageSize: 30, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          dataSource={filteredPorts}
          locale={{ emptyText: '暂无监听端口数据' }}
          columns={[
            {
              title: '协议',
              dataIndex: 'protocol',
              width: 90,
              render: (v: string) => <Tag>{v.toUpperCase()}</Tag>,
            },
            {
              title: '端口',
              dataIndex: 'port',
              width: 100,
              sorter: (a, b) => a.port - b.port,
              render: (v: number) => <strong className="oh-mono oh-tabular">{v}</strong>,
            },
            {
              title: '监听地址',
              dataIndex: 'local_addr',
              width: 180,
              render: (v: string) => <span className="oh-mono">{v}</span>,
            },
            {
              title: '进程 / PID',
              key: 'proc',
              render: (_, r) => (
                <Typography.Text className="oh-mono" style={{ fontSize: 12 }}>
                  {r.process || '—'}{r.pid ? ` (PID ${r.pid})` : ''}
                </Typography.Text>
              ),
            },
            {
              title: '状态',
              dataIndex: 'state',
              width: 110,
              render: (v?: string) => <StatusPill tone="ok" dot={false} label={v || 'LISTEN'} mono />,
            },
          ]}
        />
      )}

      {subView === 'packages' && (
        <Flex vertical gap={12}>
          <Table<PackageUpdate>
            rowKey="name"
            size="small"
            loading={pkgLoading}
            pagination={{ pageSize: 25, hideOnSinglePage: true }}
            scroll={{ x: 'max-content' }}
            dataSource={pkgUpdates}
            rowSelection={{ selectedRowKeys: pkgSelected, onChange: (k) => setPkgSelected(k as string[]) }}
            locale={{ emptyText: '当前系统所有软件包均为最新，无待修复安全补丁' }}
            columns={[
              { title: '软件包', dataIndex: 'name', render: (n: string) => <strong className="oh-mono">{n}</strong> },
              { title: '当前版本', dataIndex: 'current_version', render: (v: string) => <span className="oh-mono">{v}</span> },
              { title: '可升级版本', dataIndex: 'candidate_version', render: (v: string) => <span className="oh-mono" style={{ color: 'var(--oh-ok)' }}>{v}</span> },
              {
                title: '补丁类型',
                dataIndex: 'is_security',
                width: 110,
                render: (sec: boolean) => <StatusPill tone={sec ? 'err' : 'neutral'} dot={false} label={sec ? '安全补丁' : '常规更新'} />,
              },
              { title: '软件源', dataIndex: 'repository', render: (r?: string) => <span className="oh-mono" style={{ fontSize: 12 }}>{r || '—'}</span> },
            ]}
          />
          {pkgLog && (
            <pre className="oh-code-surface" style={{ maxHeight: 260, overflow: 'auto', margin: 0, padding: 10, fontSize: 12 }}>
              {pkgLog}
            </pre>
          )}
        </Flex>
      )}

      <Drawer
        open={logUnit !== null}
        title={`journalctl 日志 · ${logUnit ?? ''}`}
        width={760}
        styles={{
          wrapper: { maxWidth: '100vw' },
          body: { display: 'flex', flexDirection: 'column', overflow: 'hidden' },
        }}
        onClose={() => setLogUnit(null)}
        extra={
          <Space>
            <Select
              size="small"
              value={logLines}
              style={{ width: 105 }}
              onChange={(n) => {
                setLogLines(n)
                if (logUnit) void fetchUnitLogs(logUnit, n)
              }}
              options={[
                { value: 100, label: '最近 100 行' },
                { value: 200, label: '最近 200 行' },
                { value: 500, label: '最近 500 行' },
              ]}
            />
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={logLoading}
              onClick={() => logUnit && void fetchUnitLogs(logUnit, logLines)}
            >
              刷新
            </Button>
          </Space>
        }
      >
        <pre
          className="oh-code-surface"
          style={{
            flex: 1,
            minHeight: 0,
            overflow: 'auto',
            margin: 0,
            padding: 12,
            border: '1px solid var(--oh-code-border)',
            borderRadius: 8,
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
          }}
        >
          {logLoading ? '正在读取日志…' : logText}
        </pre>
      </Drawer>

      <DangerConfirmModal
        open={killTarget !== null}
        title={`确认向进程 PID ${killTarget?.proc.pid ?? ''} 发送 SIG${killTarget?.signal ?? 'TERM'}？`}
        impact={
          killTarget?.signal === 'KILL'
            ? 'SIGKILL 将立即强行终止该进程，未落盘数据可能丢失。'
            : 'SIGTERM 将请求该进程优雅退出，依赖它的服务可能中断。'
        }
        diffSummary={
          killTarget
            ? `PID: ${killTarget.proc.pid}\n用户: ${killTarget.proc.user}\n命令: ${killTarget.proc.command}`
            : undefined
        }
        okText={`发送 SIG${killTarget?.signal ?? 'TERM'}`}
        onCancel={() => setKillTarget(null)}
        onConfirm={async () => {
          if (!killTarget) return
          await wave2Api.killProcess(serverId, killTarget.proc.pid, killTarget.signal)
          message.success(`已向 PID ${killTarget.proc.pid} 发送 SIG${killTarget.signal}`)
          setKillTarget(null)
          await loadProcesses()
        }}
      />
    </Flex>
  )
}
