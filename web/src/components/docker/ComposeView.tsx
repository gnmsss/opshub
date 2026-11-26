import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  App,
  Button,
  Drawer,
  Dropdown,
  Flex,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import { CodeOutlined, CrownOutlined, MoreOutlined, PlusOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons'

import { ApiError, dockerApi, streams } from '../../api'
import { useHostScope } from '../../contexts/HostScopeContext'
import { wave2Api, type ComposeProjectFiles } from '../../services/wave2Api'
import CodeMirrorField from '../common/CodeMirrorField'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'
import StreamOutput, { type StreamJob } from '../StreamOutput'
import ComposeHealthPanel from './ComposeHealthPanel'
import { ComposeTicketPanel, useComposeTicketPanel } from './ComposeTicketPanel'
import { ComposeEEDeployModal } from './DockerResourcesPanel'
import { composeViewKey, createComposeViewScope, isComposeViewTarget, type ComposeOverviewLease, type ComposeOverviewSnapshot, type ComposeObservedContainer } from '../../composeViewScope.mjs'

interface Project {
  key: string
  name: string
  serverId: string
  serverName: string
  workingDir: string
  composeFile?: string
  managed?: boolean
  revision?: number
  containers: ComposeObservedContainer[]
}

const ACTIONS: Record<string, { label: string; confirm?: string; danger?: boolean }> = {
  up: { label: '启动 / 应用配置' },
  restart: { label: '重启' },
  stop: { label: '停止' },
  update: { label: '更新镜像并重建', confirm: '拉取各服务的最新镜像，并重建有变化的容器（数据卷保留）。' },
  down: {
    label: '停止并删除容器',
    confirm: '删除该项目的所有容器和网络。数据卷会保留，之后执行「启动」可以恢复。',
    danger: true,
  },
}

const DEFAULT_COMPOSE_YAML = `services:
  app:
    image: nginx:alpine
    restart: unless-stopped
    ports:
      - "8088:80"
`

type Overview = { lease: ComposeOverviewLease; snapshot: ComposeOverviewSnapshot } | null
type Confirmation = {
  lease: ComposeOverviewLease; project: Project; action: string
  expected: ReturnType<typeof useComposeTicketPanel>['panel']
}

/** Docker Compose projects across servers, derived from container labels. */
export default function ComposeView({ serverId }: { serverId?: string }) {
  if (!isComposeViewTarget(serverId)) {
    return <IncidentBanner severity="warning" title="无法确认 Compose 服务器范围" dismissible={false} />
  }
  return <ScopedComposeView key={composeViewKey(serverId)} serverId={serverId} />
}

function ScopedComposeView({ serverId }: { serverId?: string }) {
  const { message } = App.useApp()
  const { servers } = useHostScope()
  const [scope] = useState(() => createComposeViewScope(serverId))
  const [overview, setOverview] = useState<Overview>(null)
  const [loading, setLoading] = useState(true)
  const [overviewFailed, setOverviewFailed] = useState(false)
  const [search, setSearch] = useState('')
  const [job, setJob] = useState<StreamJob | null>(null)
  const activeJob = useRef<StreamJob | null>(null)
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null)
  const activeConfirmation = useRef<Confirmation | null>(null)
  const ticket = useComposeTicketPanel(serverId)
  const operationBlocked = !overview || loading || job !== null || ticket.busy || ticket.panel.kind !== 'ready' || ticket.panel.record !== null
  const onTicketError = () => message.warning('Compose 操作未能确认，请核对票据，勿重复提交。')

  // Wave 2: Create Compose Project Modal
  const [createOpen, setCreateOpen] = useState(false)
  const [createForm] = Form.useForm()
  const [createBusy, setCreateBusy] = useState(false)
  const [createLog, setCreateLog] = useState('')

  // Wave 2: Online Edit Compose YAML & .env Drawer
  const [editTarget, setEditTarget] = useState<Project | null>(null)
  const [editFiles, setEditFiles] = useState<ComposeProjectFiles | null>(null)
  const [editYaml, setEditYaml] = useState('')
  const [editEnv, setEditEnv] = useState('')
  const [editTab, setEditTab] = useState<'yaml' | 'env'>('yaml')
  const [editLoading, setEditLoading] = useState(false)
  const [editSaving, setEditSaving] = useState(false)
  const [editConflict, setEditConflict] = useState(false)
  const [editLog, setEditLog] = useState('')
  const [removeTarget, setRemoveTarget] = useState<Project | null>(null)
  const [removeBusy, setRemoveBusy] = useState(false)
  const [eeDeployTarget, setEeDeployTarget] = useState<{ project: Project; yaml: string } | null>(null)

  const dismissConfirmation = useCallback((expected?: Confirmation) => {
    if (expected && activeConfirmation.current !== expected) return
    activeConfirmation.current = null
    setConfirmation(null)
  }, [])

  const load = useCallback(async () => {
    if (activeJob.current) return
    const lease = scope.begin()
    if (!lease) return
    dismissConfirmation()
    setOverview(null)
    setOverviewFailed(false)
    setLoading(true)
    try {
      const data = await dockerApi.overview(serverId, lease.signal)
      const snapshot = scope.accept(lease, data)
      if (snapshot) setOverview({ lease, snapshot })
    } catch {
      if (scope.owns(lease)) setOverviewFailed(true)
    } finally {
      if (scope.owns(lease)) setLoading(false)
    }
  }, [serverId, scope, dismissConfirmation])

  useLayoutEffect(() => {
    const incarnation = scope.open()
    return () => {
      scope.close(incarnation)
      activeConfirmation.current = null
      activeJob.current = null
    }
  }, [scope])

  useEffect(() => { void load() }, [load])

  const projects = useMemo(() => {
    const m = new Map<string, Project>()
    for (const mp of overview?.snapshot.composeProjects ?? []) {
      if (!overview || !scope.permits(overview.lease, mp.server_id, mp.name)) continue
      const k = `${mp.server_id}/${mp.name}`
      m.set(k, {
        key: k,
        name: mp.name,
        serverId: mp.server_id,
        serverName: mp.server_name,
        workingDir: mp.workingDir,
        composeFile: mp.composeFile,
        managed: mp.managed,
        revision: mp.revision,
        containers: [],
      })
    }
    for (const c of overview?.snapshot.containers ?? []) {
      if (!overview || !c.project || !scope.permits(overview.lease, c.server_id, c.project)) continue
      const k = `${c.server_id}/${c.project}`
      const p = m.get(k) ?? {
        key: k,
        name: c.project,
        serverId: c.server_id,
        serverName: c.server_name,
        workingDir: c.workingDir,
        containers: [],
      }
      if (!p.workingDir && c.workingDir) p.workingDir = c.workingDir
      p.containers.push(c)
      m.set(k, p)
    }
    const q = search.trim().toLowerCase()
    return [...m.values()]
      .filter((p) => !q || p.name.includes(q) || p.serverName.toLowerCase().includes(q))
      .sort((a, b) => a.name.localeCompare(b.name))
  }, [overview, search, scope])

  const start = async (selection: Confirmation) => {
    const { lease, project: p, action, expected } = selection
    if (activeJob.current || operationBlocked || !scope.permits(lease, p.serverId, p.name)) return
    const legacy = (actor: string) => {
      if (activeJob.current || !scope.permits(lease, p.serverId, p.name)) return
      let sent = false
      const next: StreamJob = {
        composeReceipt: true,
        title: `${ACTIONS[action].label}：${p.name}（${p.serverName}）`,
        servers: [{ id: p.serverId, name: p.serverName }],
        run: async (on) => {
          if (sent || activeJob.current !== next || !scope.permits(lease, p.serverId, p.name)) {
            throw new Error('Compose 目标或操作已变化，未重复提交')
          }
          sent = true
          return streams.compose(p.serverId, p.name, action, on, actor, lease.signal)
        },
      }
      activeJob.current = next
      setJob(next)
    }
    try {
      await ticket.invoke(p.serverId, p.name, action, expected, lease.signal, legacy)
    } catch {
      if (scope.owns(lease)) onTicketError()
    }
  }

  const run = (p: Project, action: string) => {
    if (operationBlocked || activeJob.current || activeConfirmation.current || !overview ||
        !scope.permits(overview.lease, p.serverId, p.name)) return
    const selected = { project: p, action, expected: ticket.panel, lease: overview.lease }
    if (!ACTIONS[action].confirm) return void start(selected)
    activeConfirmation.current = selected
    setConfirmation(selected)
  }

  const confirm = (selected: Confirmation) => {
    if (activeConfirmation.current !== selected) return
    dismissConfirmation(selected)
    void start(selected)
  }

  // ---- Wave 2: Create Compose Project ----
  const openCreateModal = () => {
    setCreateLog('')
    createForm.resetFields()
    const defaultServer = serverId || servers.find((s) => s.online)?.id || servers[0]?.id
    createForm.setFieldsValue({
      server_id: defaultServer,
      name: '',
      work_dir: '/opt/compose/my-stack',
      compose_file: 'docker-compose.yml',
      compose_yaml: DEFAULT_COMPOSE_YAML,
      env_content: '',
      deploy: true,
    })
    setCreateOpen(true)
  }

  const submitCreateProject = async () => {
    const v = await createForm.validateFields()
    const targetSrv = serverId || v.server_id
    if (!targetSrv) return message.warning('请选择目标主机')
    setCreateBusy(true)
    setCreateLog('')
    let streamFailed: string | null = null
    try {
      await wave2Api.createComposeProject(
        targetSrv,
        {
          name: String(v.name).trim(),
          work_dir: String(v.work_dir).trim(),
          compose_file: String(v.compose_file || 'docker-compose.yml').trim(),
          compose_yaml: String(v.compose_yaml || ''),
          env_content: String(v.env_content || ''),
          deploy: Boolean(v.deploy),
        },
        (ev) => {
          if (ev.type === 'log' && ev.data) setCreateLog((prev) => prev + ev.data)
          if (ev.type === 'done' && ev.ok === false) streamFailed = ev.error || '部署失败'
        },
      )
      if (streamFailed) {
        message.error(streamFailed)
      } else {
        message.success(v.deploy ? `Compose 项目 ${v.name} 已创建并部署` : `Compose 项目 ${v.name} 文件已创建`)
        setCreateOpen(false)
        void load()
      }
    } catch {
      // handled globally
    } finally {
      setCreateBusy(false)
    }
  }

  // ---- Wave 2: Online Edit YAML / .env Drawer ----
  const loadProjectFiles = useCallback(async (p: Project) => {
    setEditLoading(true)
    setEditConflict(false)
    setEditLog('')
    try {
      const files = await wave2Api.getComposeFiles(p.serverId, p.name)
      setEditFiles(files)
      setEditYaml(files.compose_yaml || '')
      setEditEnv(files.env_content || '')
    } catch {
      setEditFiles(null)
    } finally {
      setEditLoading(false)
    }
  }, [])

  const openEditDrawer = (p: Project) => {
    setEditTarget(p)
    setEditTab('yaml')
    void loadProjectFiles(p)
  }

  const saveProjectFiles = async (redeploy: boolean) => {
    if (!editTarget || !editFiles) return
    setEditSaving(true)
    setEditConflict(false)
    setEditLog('')
    let streamFailed: string | null = null
    try {
      await wave2Api.saveComposeFiles(
        editTarget.serverId,
        editTarget.name,
        {
          compose_yaml: editYaml,
          env_content: editEnv,
          revision: editFiles.revision,
          redeploy,
        },
        (ev) => {
          if (ev.type === 'log' && ev.data) setEditLog((prev) => prev + ev.data)
          if (ev.type === 'done' && ev.ok === false) streamFailed = ev.error || '重新部署失败'
          if (ev.type === 'done' && ev.project) {
            setEditFiles((prev) => (prev ? { ...prev, revision: ev.project!.revision, updated_at: ev.project!.updated_at } : prev))
          }
        },
      )
      if (streamFailed) {
        message.error(streamFailed)
      } else {
        message.success(redeploy ? '配置已保存并重新部署完成' : 'Compose 配置已保存')
        void loadProjectFiles(editTarget)
        if (redeploy) void load()
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setEditConflict(true)
      }
    } finally {
      setEditSaving(false)
    }
  }

  const deleteProjectRecord = async () => {
    if (!removeTarget) return
    setRemoveBusy(true)
    try {
      await wave2Api.deleteComposeProject(removeTarget.serverId, removeTarget.name)
      message.success(`已移除受管 Compose 项目记录：${removeTarget.name}`)
      setRemoveTarget(null)
      void load()
    } catch {
      // handled globally
    } finally {
      setRemoveBusy(false)
    }
  }

  const snapshot = overview?.snapshot
  const hasAnyProjects = Boolean(snapshot?.containers.length || snapshot?.composeProjects?.length)
  const emptyText = loading ? '正在读取 Compose 项目与容器' : overviewFailed ? '未能核验 Compose 总览' :
    snapshot?.state === 'unavailable' ? 'Docker 列表不可读，不能判断是否有 Compose 项目' :
    snapshot?.state === 'no_servers' ? '当前没有服务器可供核对' :
    hasAnyProjects ? '没有符合搜索条件的 Compose 项目' :
    snapshot?.state === 'partial' || snapshot?.unsupported ? '没有可显示的 Compose 项目，列表不完整' :
    '本次读取未发现 Compose 项目或带项目标记的容器'

  const overviewIssues: string[] = []
  if (overviewFailed) overviewIssues.push('无法核验 Compose 总览，当前没有可用于显示或操作的项目，请刷新总览')
  if (snapshot?.state === 'unavailable') overviewIssues.push('没有服务器返回可读的 Docker 容器列表（可能是 Agent 或容器引擎暂不可用）')
  if (snapshot?.state === 'partial') overviewIssues.push(`Compose 总览不完整（成功读取 ${snapshot.readable} / ${snapshot.total} 台服务器）`)
  if (snapshot?.unsupported) overviewIssues.push('部分容器的 Compose 项目标记不受支持，未列入总览')

  return (
    <Flex vertical gap={12}>
      <ComposeTicketPanel {...ticket} onError={onTicketError} />
      {overviewIssues.length > 0 && (
        <IncidentBanner severity="warning" title={overviewIssues.join('；')} dismissible={false} />
      )}
      <Flex gap={8} wrap="wrap">
        <Input.Search
          placeholder="搜索项目 / 服务器"
          allowClear
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 240 }}
        />
        <div style={{ flex: 1 }} />
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreateModal}>
          新建 Compose 项目
        </Button>
        <Tooltip title="刷新">
          <Button icon={<ReloadOutlined />} onClick={load} disabled={job !== null || ticket.busy} />
        </Tooltip>
      </Flex>
      <Table
        rowKey="key"
        size="middle"
        loading={loading}
        dataSource={projects}
        pagination={false}
        locale={{ emptyText }}
        expandable={{
          expandedRowRender: (p, _index, _indent, expanded) => (
            <Flex vertical gap={8}>
              {p.containers.length > 0 ? (
                <Space wrap>
                  {p.containers.map((c) => (
                    <Tag key={c.id}>
                      {c.name}{c.service !== c.name ? `（${c.service}）` : ''}：{c.state}
                    </Tag>
                  ))}
                </Space>
              ) : (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  当前无运行中容器（已停止或尚未部署）。可点击「启动」按持久化编排重新拉起服务，或点击「编辑 YAML」修改配置。
                </Typography.Text>
              )}
              {expanded && overview && <ComposeHealthPanel server={p.serverId} project={p.name} lease={overview.lease.signal}
                permits={() => scope.permits(overview.lease, p.serverId, p.name)} disabled={loading || job !== null || ticket.busy} />}
            </Flex>
          ),
        }}
        columns={[
          {
            title: '项目',
            dataIndex: 'name',
            render: (n: string, p: Project) => (
              <Space size={6}>
                <Typography.Text strong>{n}</Typography.Text>
                {p.managed && <StatusPill tone="ok" dot={false} label="受管" />}
              </Space>
            ),
          },
          ...(serverId ? [] : [{ title: '服务器', dataIndex: 'serverName' }]),
          {
            title: (
              <Tooltip title="展示当前已观察到的容器，不代表配置声明的全部服务、预期副本或健康就绪状态">
                <span>已观察容器</span>
              </Tooltip>
            ),
            key: 'observedContainers',
            render: (_, p) =>
              p.containers.length === 0 ? (
                <StatusPill tone="neutral" dot={false} label="已停止 · 0 容器" />
              ) : (
                <Tag>运行中 {p.containers.filter((c) => c.running).length} / 已观察 {p.containers.length}</Tag>
              ),
          },
          {
            title: '目录',
            dataIndex: 'workingDir',
            render: (d: string) => (
              <Typography.Text code style={{ fontSize: 12 }}>
                {d || '-'}
              </Typography.Text>
            ),
          },
          {
            title: '操作',
            key: 'actions',
            width: 270,
            render: (_, p) => (
              <Space size={4}>
                <Button size="small" icon={<CodeOutlined />} onClick={() => openEditDrawer(p)}>
                  编辑 YAML
                </Button>
                <Button size="small" disabled={operationBlocked} onClick={() => run(p, 'up')}>
                  启动
                </Button>
                <Button size="small" disabled={operationBlocked || p.containers.length === 0} onClick={() => run(p, 'restart')}>
                  重启
                </Button>
                <Dropdown disabled={operationBlocked}
                  menu={{
                    items: [
                      {
                        key: 'ee-deploy',
                        icon: <CrownOutlined style={{ color: 'var(--oh-ee)' }} />,
                        label: 'EE 审批与健康探针发布',
                        onClick: async () => {
                          let yaml = ''
                          try {
                            const f = await wave2Api.getComposeFiles(p.serverId, p.name)
                            yaml = f.compose_yaml || ''
                          } catch {
                            yaml = ''
                          }
                          setEeDeployTarget({ project: p, yaml })
                        },
                      },
                      { type: 'divider' as const },
                      ...(['stop', 'update', 'down'] as const).map((k) => ({
                        key: k,
                        label: ACTIONS[k].label,
                        danger: ACTIONS[k].danger,
                        disabled: k !== 'update' && p.containers.length === 0,
                        onClick: () => run(p, k),
                      })),
                      ...(p.managed && p.containers.length === 0
                        ? [
                            { type: 'divider' as const },
                            {
                              key: 'delete-record',
                              label: '移除项目记录',
                              danger: true,
                              onClick: () => setRemoveTarget(p),
                            },
                          ]
                        : []),
                    ],
                  }}
                >
                  <Button size="small" disabled={operationBlocked} icon={<MoreOutlined />} />
                </Dropdown>
              </Space>
            ),
          },
        ]}
      />
      {removeTarget && (
        <Modal
          open
          title={`移除项目记录：${removeTarget.name}（${removeTarget.serverName}）？`}
          onOk={() => void deleteProjectRecord()}
          onCancel={() => { if (!removeBusy) setRemoveTarget(null) }}
          confirmLoading={removeBusy}
          okText="确认移除"
          okButtonProps={{ danger: true }}
        >
          仅移除 OpsHub 数据库中的受管 Compose 项目元数据记录，不会删除主机目录 {removeTarget.workingDir || '-'} 下的已有文件或数据卷。
        </Modal>
      )}
      {confirmation && <Modal
        open
        title={`${ACTIONS[confirmation.action].label}：${confirmation.project.name}（${confirmation.project.serverName}）？`}
        onOk={() => confirm(confirmation)}
        onCancel={() => dismissConfirmation(confirmation)}
        okText={ACTIONS[confirmation.action].label}
        okButtonProps={{ danger: ACTIONS[confirmation.action].danger,
          disabled: operationBlocked || confirmation.expected !== ticket.panel }}
      >{ACTIONS[confirmation.action].confirm}</Modal>}
      <StreamOutput
        job={job}
        onClose={() => {
          if (!job || activeJob.current !== job || !overview || !scope.owns(overview.lease)) return
          activeJob.current = null
          setJob(null)
          void load()
        }}
      />

      {/* Wave 2: Create Compose Project Modal */}
      <Modal
        open={createOpen}
        title="新建 Docker Compose 项目"
        width={760}
        onCancel={() => { if (!createBusy) setCreateOpen(false) }}
        onOk={() => void submitCreateProject()}
        confirmLoading={createBusy}
        okText="保存并提交"
        destroyOnHidden
      >
        <Form form={createForm} layout="vertical">
          <Flex gap={12} wrap="wrap">
            {!serverId && (
              <Form.Item name="server_id" label="目标主机" style={{ flex: 1, minWidth: 180 }} rules={[{ required: true, message: '请选择主机' }]}>
                <Select
                  options={servers.map((s) => ({
                    value: s.id,
                    label: `${s.name}${s.online ? '' : ' (离线)'}`,
                  }))}
                />
              </Form.Item>
            )}
            <Form.Item
              name="name"
              label="项目名称"
              style={{ flex: 1, minWidth: 180 }}
              rules={[{ required: true, message: '请输入项目名（小写字母/数字/短横线）' }]}
            >
              <Input
                className="oh-mono"
                placeholder="my-stack"
                onChange={(e) => {
                  const nm = e.target.value.trim()
                  if (nm) createForm.setFieldValue('work_dir', `/opt/compose/${nm}`)
                }}
              />
            </Form.Item>
          </Flex>
          <Flex gap={12} wrap="wrap">
            <Form.Item name="work_dir" label="工作目录" style={{ flex: 2, minWidth: 240 }} rules={[{ required: true }]}>
              <Input className="oh-mono" placeholder="/opt/compose/my-stack" />
            </Form.Item>
            <Form.Item name="compose_file" label="Compose 文件名" style={{ flex: 1, minWidth: 160 }}>
              <Input className="oh-mono" placeholder="docker-compose.yml" />
            </Form.Item>
          </Flex>
          <Form.Item name="compose_yaml" label="docker-compose.yml" rules={[{ required: true, message: '请填写 Compose YAML' }]}>
            <CodeMirrorField language="yaml" height={220} />
          </Form.Item>
          <Form.Item name="env_content" label=".env 环境变量（可选）">
            <CodeMirrorField language="properties" height={110} placeholder="APP_PORT=8080" />
          </Form.Item>
          <Form.Item name="deploy" label="创建后立即执行 docker compose up -d 部署" valuePropName="checked" style={{ marginBottom: 4 }}>
            <Switch />
          </Form.Item>
        </Form>
        {createLog && (
          <pre
            className="oh-code-surface"
            style={{ maxHeight: 160, overflow: 'auto', margin: '8px 0 0', padding: 10, fontSize: 12 }}
          >
            {createLog}
          </pre>
        )}
      </Modal>

      {/* Wave 2: Online YAML & .env Editor Drawer */}
      <Drawer
        open={editTarget !== null}
        title={
          <Flex align="center" gap={8} wrap="wrap">
            <span>在线编辑 Compose · {editTarget?.name ?? ''}</span>
            {editFiles && <StatusPill tone="brand" dot={false} label={`rev r${editFiles.revision}`} mono />}
            {editFiles?.managed && <StatusPill tone="ok" dot={false} label="受管项目" />}
          </Flex>
        }
        width={820}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        onClose={() => { if (!editSaving) setEditTarget(null) }}
        extra={
          <Space>
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={editLoading}
              onClick={() => editTarget && void loadProjectFiles(editTarget)}
            >
              重新读取
            </Button>
            <Button
              size="small"
              icon={<SaveOutlined />}
              loading={editSaving}
              disabled={!editFiles}
              onClick={() => void saveProjectFiles(false)}
            >
              仅保存
            </Button>
            <Button
              size="small"
              type="primary"
              loading={editSaving}
              disabled={!editFiles}
              onClick={() => void saveProjectFiles(true)}
            >
              保存并重新部署
            </Button>
          </Space>
        }
      >
        <Flex vertical gap={12}>
          {editConflict && (
            <IncidentBanner
              severity="warning"
              dismissible={false}
              title="版本冲突 (409)：该 Compose 配置在服务端已被其他操作修改，请点击右上角「重新读取」后再保存。"
            />
          )}
          {editFiles && (
            <Typography.Text className="oh-mono" type="secondary" style={{ fontSize: 12 }}>
              {editFiles.work_dir}/{editFiles.compose_file}
              {editFiles.env_masked ? ' · .env 中敏感值已脱敏（留空或保持掩码不覆盖）' : ''}
            </Typography.Text>
          )}
          <Tabs
            activeKey={editTab}
            onChange={(k) => setEditTab(k as 'yaml' | 'env')}
            items={[
              {
                key: 'yaml',
                label: editFiles?.compose_file || 'docker-compose.yml',
                children: (
                  <CodeMirrorField
                    language="yaml"
                    height={420}
                    value={editYaml}
                    onChange={setEditYaml}
                  />
                ),
              },
              {
                key: 'env',
                label: '.env 环境变量',
                children: (
                  <CodeMirrorField
                    language="properties"
                    height={420}
                    value={editEnv}
                    onChange={setEditEnv}
                    placeholder="KEY=VALUE"
                  />
                ),
              },
            ]}
          />
          {editLog && (
            <Flex vertical gap={4}>
              <Typography.Text strong style={{ fontSize: 12.5 }}>部署流式日志</Typography.Text>
              <pre
                className="oh-code-surface"
                style={{ maxHeight: 200, overflow: 'auto', margin: 0, padding: 10, fontSize: 12 }}
              >
                {editLog}
              </pre>
            </Flex>
          )}
        </Flex>
      </Drawer>

      <ComposeEEDeployModal
        open={eeDeployTarget !== null}
        project={eeDeployTarget?.project ?? null}
        initialYaml={eeDeployTarget?.yaml}
        onClose={(deployed) => {
          setEeDeployTarget(null)
          if (deployed) void load()
        }}
      />
    </Flex>
  )
}
