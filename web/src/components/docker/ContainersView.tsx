import { useRequestScope } from '../../hooks/useRequestScope'
import { useScopedModal } from '../../hooks/useScopedModal'
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import {
  App,
  Badge,
  Button,
  Checkbox,
  Dropdown,
  Flex,
  Input,
  Modal,
  Segmented,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import type { TableColumnsType } from 'antd'
import {
  CodeOutlined,
  DeleteOutlined,
  FileTextOutlined,
  MoreOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  RetweetOutlined,
  SyncOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import {
  dockerApi,
  formatBytes,
  streams,
  type Container,
  type ContainerAction,
  type ContainerStats,
  type ServerDocker,
} from '../../api'
import IncidentBanner from '../common/IncidentBanner'
import StreamOutput, { type StreamJob } from '../StreamOutput'
import TerminalView from '../TerminalView'
import { ContainerCreateRecreateModal } from './DockerResourcesPanel'
import LogsModal, { type LogsTarget } from './LogsModal'

const STATE_BADGE: Record<string, 'success' | 'error' | 'warning' | 'default' | 'processing'> = {
  running: 'success',
  exited: 'default',
  dead: 'error',
  paused: 'warning',
  restarting: 'processing',
  created: 'default',
}

const STATE_LABEL: Record<string, string> = {
  running: '运行中',
  exited: '已停止',
  dead: '异常',
  paused: '已暂停',
  restarting: '重启中',
  created: '已创建',
}

const key = (c: Container) => `${c.server_id}/${c.id}`

function Ports({ ports }: { ports: Container['ports'] }) {
  const published = ports.filter((p) => p.public_port)
  if (published.length === 0) return <Typography.Text type="secondary">-</Typography.Text>
  return (
    <Flex vertical>
      {published.map((p) => (
        <Typography.Text key={`${p.public_port}-${p.private_port}-${p.type}`} style={{ fontSize: 12 }}>
          {p.public_port} → {p.private_port}
          {p.type !== 'tcp' && `/${p.type}`}
        </Typography.Text>
      ))}
    </Flex>
  )
}

/** Containers across all servers, or of one server when serverId is set. */
export default function ContainersView({ serverId }: { serverId?: string }) {
  const { message } = App.useApp()
  const modal = useScopedModal(serverId)
  const reads = useRequestScope(serverId)
  const [containers, setContainers] = useState<Container[]>([])
  const [servers, setServers] = useState<ServerDocker[]>([])
  const [stats, setStats] = useState<Record<string, ContainerStats>>({})
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState<string[]>([])
  const [search, setSearch] = useState('')
  const [serverFilter, setServerFilter] = useState<string | undefined>()
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'stopped'>('all')
  const [view, setView] = useState<'list' | 'image'>('list')
  const [logs, setLogs] = useState<LogsTarget | null>(null)
  const [exec, setExec] = useState<Container | null>(null)
  const [job, setJob] = useState<StreamJob | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [recreateTarget, setRecreateTarget] = useState<Container | null>(null)

  useLayoutEffect(() => {
    setContainers([]); setServers([]); setSelected([]); setStats({}); setServerFilter(undefined)
    setLogs(null); setExec(null); setRecreateTarget(null); setCreateOpen(false); setLoading(true)
  }, [serverId])
  const load = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const res = await dockerApi.overview(serverId)
      if (!lease.current()) return
      setContainers(res.containers)
      setServers(res.servers)
    } catch (e) {
      if (lease.current()) message.error((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [serverId, message, reads])

  useEffect(() => {
    load()
    const t = setInterval(load, 10_000)
    return () => clearInterval(t)
  }, [load])

  // Per-container CPU/memory only in single-server view (sampling is costly).
  useEffect(() => {
    if (!serverId) return
    let stop = false
    const poll = () =>
      dockerApi
        .stats(serverId)
        .then((s) => !stop && setStats(s))
        .catch(() => {})
    poll()
    const t = setInterval(poll, 15_000)
    return () => {
      stop = true
      clearInterval(t)
    }
  }, [serverId])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return containers
      .filter((c) => serverId ? c.server_id === serverId : !serverFilter || c.server_id === serverFilter)
      .filter((c) =>
        stateFilter === 'all' ? true : stateFilter === 'running' ? c.state === 'running' : c.state !== 'running',
      )
      .filter(
        (c) =>
          !q ||
          c.name.toLowerCase().includes(q) ||
          c.image.toLowerCase().includes(q) ||
          (c.project ?? '').toLowerCase().includes(q),
      )
      .sort((a, b) => a.server_name.localeCompare(b.server_name) || a.name.localeCompare(b.name))
  }, [containers, search, serverFilter, stateFilter, serverId])

  const byImage = useMemo(() => {
    const m = new Map<string, Container[]>()
    filtered.forEach((c) => m.set(c.image, [...(m.get(c.image) ?? []), c]))
    return [...m.entries()].map(([image, list]) => ({ image, list })).sort((a, b) => b.list.length - a.list.length)
  }, [filtered])

  const noDocker = servers.filter((s) => s.online && !s.docker)

  // ---- actions ----

  const act = async (c: Container, action: ContainerAction) => {
    const hide = message.loading(`${c.name}：执行中…`, 0)
    try {
      await dockerApi.action(c.server_id, c.id, action)
      message.success(`${c.name}：完成`)
      load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      hide()
    }
  }

  const remove = (c: Container) => {
    let volumes = false
    modal.confirm({
      title: `删除容器 ${c.name}？`,
      content: (
        <Space orientation="vertical">
          <Typography.Text>
            服务器：{c.server_name}，镜像：{c.image}
          </Typography.Text>
          {c.state === 'running' && <Typography.Text type="warning">容器正在运行，将被强制停止。</Typography.Text>}
          {c.project && (
            <Typography.Text type="warning">
              该容器属于 Compose 项目 {c.project}，建议在「Compose」中整体管理。
            </Typography.Text>
          )}
          <Checkbox onChange={(e) => (volumes = e.target.checked)}>同时删除容器的匿名数据卷</Checkbox>
        </Space>
      ),
      okText: '删除',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await dockerApi.remove(c.server_id, c.id, volumes)
          message.success('已删除')
          load()
        } catch (e) {
          message.error((e as Error).message)
        }
      },
    })
  }

  const batch = (action: ContainerAction | 'remove') => {
    const targets = containers.filter((c) => selected.includes(key(c)))
    const label = { start: '启动', stop: '停止', restart: '重启', remove: '删除' }[action as string] ?? action
    modal.confirm({
      title: `${label} ${targets.length} 个容器？`,
      content: (
        <div style={{ maxHeight: 240, overflow: 'auto' }}>
          {targets.map((c) => (
            <div key={key(c)}>
              {c.server_name} / <b>{c.name}</b>
            </div>
          ))}
        </div>
      ),
      okText: label,
      okButtonProps: { danger: action === 'remove' || action === 'stop' },
      onOk: async () => {
        const res = await dockerApi.batch(
          action,
          targets.map((c) => ({ server_id: c.server_id, container_id: c.id })),
        )
        const failed = res.filter((r) => !r.ok)
        if (failed.length === 0) message.success(`${label}完成：${res.length} 个`)
        else
          modal.error({
            title: `${failed.length} 个失败`,
            content: failed.map((f) => (
              <div key={f.server_id + f.container_id}>
                {targets.find((c) => c.id === f.container_id)?.name}：{f.error}
              </div>
            )),
          })
        setSelected([])
        load()
      },
    })
  }

  const installDocker = (s: ServerDocker) => {
    let mirror = 'Aliyun'
    modal.confirm({
      title: `在 ${s.name} 上安装 Docker？`,
      content: (
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Typography.Text>将运行 Docker 官方安装脚本（get.docker.com），通常需要 1-5 分钟。</Typography.Text>
          <Select
            defaultValue={mirror}
            style={{ width: '100%' }}
            onChange={(v) => (mirror = v)}
            options={[
              { value: 'Aliyun', label: '阿里云镜像源（国内服务器推荐）' },
              { value: 'AzureChinaCloud', label: 'Azure 中国镜像源' },
              { value: '', label: 'Docker 官方源（海外服务器）' },
            ]}
          />
        </Space>
      ),
      okText: '安装',
      onOk: () =>
        setJob({
          title: `安装 Docker：${s.name}`,
          servers: [s],
          run: (on) => streams.installDocker(s.id, mirror, on),
        }),
    })
  }

  // ---- table ----

  const columns: TableColumnsType<Container> = [
    {
      title: '名称',
      key: 'name',
      fixed: 'left',
      render: (_, c) => (
        <Flex vertical gap={2}>
          <Flex gap={8} align="center">
            <Badge status={STATE_BADGE[c.state] ?? 'default'} />
            <Typography.Text strong>{c.name}</Typography.Text>
          </Flex>
          {c.project && (
            <span style={{ paddingLeft: 14 }}>
              <Tag style={{ fontSize: 11 }}>compose: {c.project}</Tag>
            </span>
          )}
        </Flex>
      ),
    },
    ...(serverId
      ? []
      : [
          {
            title: '服务器',
            dataIndex: 'server_name',
            key: 'server',
          },
        ]),
    {
      title: '镜像',
      dataIndex: 'image',
      key: 'image',
      render: (img: string) => (
        <Typography.Text style={{ fontSize: 12 }} ellipsis={{ tooltip: img }}>
          {img}
        </Typography.Text>
      ),
      width: 220,
    },
    {
      title: '状态',
      key: 'state',
      render: (_, c) => (
        <Flex vertical>
          <span>{STATE_LABEL[c.state] ?? c.state}</span>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {c.status}
          </Typography.Text>
        </Flex>
      ),
    },
    { title: '端口', key: 'ports', render: (_, c) => <Ports ports={c.ports} /> },
    ...(serverId
      ? [
          {
            title: 'CPU / 内存',
            key: 'stats',
            render: (_: unknown, c: Container) => {
              const s = stats[c.id]
              if (!s) return <Typography.Text type="secondary">-</Typography.Text>
              return (
                <Flex vertical className="oh-tabular" style={{ fontSize: 12 }}>
                  <span>{s.cpu_percent.toFixed(1)}%</span>
                  <Typography.Text type="secondary" className="oh-tabular" style={{ fontSize: 12 }}>
                    {formatBytes(s.mem_usage)}
                  </Typography.Text>
                </Flex>
              )
            },
          },
        ]
      : []),
    {
      title: '创建时间',
      dataIndex: 'created',
      key: 'created',
      render: (t: number) => <span className="oh-tabular">{dayjs.unix(t).format('YYYY-MM-DD HH:mm')}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      fixed: 'right',
      render: (_, c) => {
        const running = c.state === 'running'
        return (
          <Space size={0}>
            <Tooltip title="日志">
              <Button
                type="text"
                icon={<FileTextOutlined />}
                onClick={() => setLogs({ serverId: c.server_id, containerId: c.id, name: c.name })}
              />
            </Tooltip>
            <Tooltip title={running ? '进入容器终端' : '容器未运行'}>
              <Button type="text" icon={<CodeOutlined />} disabled={!running} onClick={() => setExec(c)} />
            </Tooltip>
            {running ? (
              <Tooltip title="停止">
                <Button type="text" icon={<PoweroffOutlined />} onClick={() => act(c, 'stop')} />
              </Tooltip>
            ) : (
              <Tooltip title="启动">
                <Button type="text" icon={<PlayCircleOutlined />} onClick={() => act(c, 'start')} />
              </Tooltip>
            )}
            <Dropdown
              menu={{
                items: [
                  { key: 'restart', icon: <SyncOutlined />, label: '重启', onClick: () => act(c, 'restart') },
                  {
                    key: 'recreate',
                    icon: <RetweetOutlined />,
                    label: '重建容器（换镜像/配置）',
                    onClick: () => {
                      setRecreateTarget(c)
                      setCreateOpen(true)
                    },
                  },
                  c.state === 'paused'
                    ? { key: 'unpause', icon: <PlayCircleOutlined />, label: '恢复', onClick: () => act(c, 'unpause') }
                    : {
                        key: 'pause',
                        icon: <PauseCircleOutlined />,
                        label: '暂停',
                        disabled: !running,
                        onClick: () => act(c, 'pause'),
                      },
                  { type: 'divider' },
                  { key: 'remove', icon: <DeleteOutlined />, label: '删除', danger: true, onClick: () => remove(c) },
                ],
              }}
            >
              <Button type="text" icon={<MoreOutlined />} />
            </Dropdown>
          </Space>
        )
      },
    },
  ]

  return (
    <Flex vertical gap={12}>
      {noDocker.length > 0 && (
        <IncidentBanner
          severity="warning"
          title={
            noDocker.length === 1
              ? `${noDocker[0].name}：${noDocker[0].error ?? 'Docker 不可用'}`
              : `${noDocker.length} 台主机 Docker 不可用（${noDocker.map((s) => s.name).join('、')}）`
          }
          action={
            noDocker.length === 1 ? (
              <Button size="small" type="primary" onClick={() => installDocker(noDocker[0])}>
                安装 Docker
              </Button>
            ) : (
              <Dropdown
                menu={{
                  items: noDocker.map((s) => ({
                    key: s.id,
                    label: `在 ${s.name} 上安装 Docker`,
                    onClick: () => installDocker(s),
                  })),
                }}
              >
                <Button size="small" type="primary">
                  选择主机安装 Docker
                </Button>
              </Dropdown>
            )
          }
        />
      )}

      <Flex gap={8} wrap align="center">
        <Input.Search
          placeholder="搜索名称 / 镜像 / 项目"
          allowClear
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 240 }}
        />
        {!serverId && (
          <Select
            allowClear
            placeholder="全部服务器"
            style={{ width: 180 }}
            value={serverFilter}
            onChange={setServerFilter}
            options={servers.filter((s) => s.docker).map((s) => ({ value: s.id, label: s.name }))}
          />
        )}
        <Segmented
          value={stateFilter}
          onChange={(v) => setStateFilter(v as typeof stateFilter)}
          options={[
            { value: 'all', label: `全部 ${containers.length}` },
            { value: 'running', label: `运行中 ${containers.filter((c) => c.state === 'running').length}` },
            { value: 'stopped', label: '已停止' },
          ]}
        />
        <Segmented
          value={view}
          onChange={(v) => setView(v as typeof view)}
          options={[
            { value: 'list', label: '容器列表' },
            { value: 'image', label: '按镜像汇总' },
          ]}
        />
        <div style={{ flex: 1 }} />
        <Button
          type="primary"
          icon={<PlusOutlined />}
          onClick={() => {
            setRecreateTarget(null)
            setCreateOpen(true)
          }}
        >
          新建容器
        </Button>
        <Tooltip title="刷新">
          <Button icon={<ReloadOutlined />} onClick={load} />
        </Tooltip>
      </Flex>

      {selected.length > 0 && view === 'list' && (
        <Flex gap={8} align="center" className="oh-batch-bar">
          <span>已选 {selected.length} 个</span>
          <Button size="small" onClick={() => batch('start')}>
            启动
          </Button>
          <Button size="small" onClick={() => batch('stop')}>
            停止
          </Button>
          <Button size="small" onClick={() => batch('restart')}>
            重启
          </Button>
          <Button size="small" danger onClick={() => batch('remove')}>
            删除
          </Button>
          <Typography.Link onClick={() => setSelected([])}>取消选择</Typography.Link>
        </Flex>
      )}

      {view === 'list' ? (
        <Table
          rowKey={key}
          size="middle"
          loading={loading}
          columns={columns}
          dataSource={filtered}
          pagination={{ pageSize: 50, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          rowSelection={{ selectedRowKeys: selected, onChange: (k) => setSelected(k as string[]) }}
          locale={{ emptyText: '没有容器' }}
        />
      ) : (
        <Table
          rowKey="image"
          size="middle"
          loading={loading}
          dataSource={byImage}
          pagination={false}
          columns={[
            {
              title: '镜像',
              dataIndex: 'image',
              render: (img: string) => <Typography.Link onClick={() => { setSearch(img); setView('list') }}>{img}</Typography.Link>,
            },
            {
              title: '容器数',
              key: 'n',
              width: 120,
              render: (_, r) => (
                <span className="oh-tabular">
                  {r.list.filter((c) => c.state === 'running').length} 运行 / {r.list.length}
                </span>
              ),
            },
            {
              title: '分布在',
              key: 'servers',
              render: (_, r) =>
                [...new Set(r.list.map((c) => c.server_name))].map((s) => <Tag key={s}>{s}</Tag>),
            },
          ]}
        />
      )}

      <LogsModal scopeServerId={serverId} target={logs} onClose={() => setLogs(null)} />
      <Modal
        open={exec !== null}
        onCancel={() => setExec(null)}
        footer={null}
        width="90vw"
        style={{ top: 24 }}
        title={exec && `终端：${exec.name}（${exec.server_name}）`}
        destroyOnHidden
      >
        {exec && (
          <div style={{ height: 'clamp(340px, 68dvh, 740px)' }}>
            <TerminalView serverId={exec.server_id} container={exec.id} active />
          </div>
        )}
      </Modal>
      <StreamOutput
        job={job}
        onClose={() => {
          setJob(null)
          load()
        }}
      />
      <ContainerCreateRecreateModal
        open={createOpen}
        defaultServerId={serverId}
        recreateTarget={recreateTarget}
        onClose={(changed) => {
          setCreateOpen(false)
          setRecreateTarget(null)
          if (changed) void load()
        }}
      />
    </Flex>
  )
}
