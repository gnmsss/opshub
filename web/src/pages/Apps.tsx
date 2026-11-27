import { useHostScope } from '../contexts/HostScopeContext'
import { useRequestScope } from '../hooks/useRequestScope'
import { resolveServerDisplayIPs, serverAddressText } from '../utils/serverIp'
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import {
  App,
  Button,
  Card,
  Col,
  Descriptions,
  Flex,
  Form,
  Input,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Table,
  Tabs,
  Typography,
} from 'antd'
import {
  CloudSyncOutlined,
  CrownOutlined,
  DeleteOutlined,
  EditOutlined,
  LinkOutlined,
  ReloadOutlined,
  RocketOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { api, dockerApi, streams, type AppTemplate, type Server } from '../api'
import BrandIcon from '../components/common/BrandIcon'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import StreamOutput, { type StreamJob } from '../components/StreamOutput'
import { wave5Api, type InstalledApp } from '../services/wave5Api'

function randomSecret(n = 20) {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const bytes = crypto.getRandomValues(new Uint8Array(n))
  return Array.from(bytes, (b) => chars[b % chars.length]).join('')
}

function addressURL(ip: string | null, port: unknown) {
  if (!ip || !/^[1-9]\d{0,4}$/.test(String(port)) || Number(port) > 65535) return null
  return `http://${ip.includes(':') ? `[${ip}]` : ip}:${port}`
}

function DeployModal({
  app,
  servers,
  onClose,
  onStart,
}: {
  app: AppTemplate | null
  servers: Server[]
  onClose: () => void
  onStart: (job: StreamJob) => void
}) {
  const [form] = Form.useForm()
  const actions = useRequestScope(app)

  useEffect(() => {
    if (!app) return
    const params: Record<string, string> = {}
    app.params.forEach((p) => (params[p.key] = p.type === 'password' && p.default === 'random' ? randomSecret() : p.default))
    form.setFieldsValue({ name: app.id, server_ids: servers.length === 1 ? [servers[0].id] : [], params })
  }, [app, servers, form])

  if (!app) return null

  const submit = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current() || v.server_ids.some((id: string) => !servers.some(s => s.id === id))) return
    const targets = servers.filter((s) => v.server_ids.includes(s.id))
    onClose()
    onStart({
      title: `部署 ${app.name}：${v.name}`,
      servers: targets.map((s) => ({ id: s.id, name: s.name })),
      run: (on) => streams.deployApp({ app: app.id, name: v.name, server_ids: v.server_ids, params: v.params }, on),
      footer: (results, params) => {
        const ok = targets.filter((s) => results[s.id]?.state === 'ok')
        if (ok.length === 0 || !params) return null
        return (
          <Flex vertical gap={12}>
            {app.web_port && (
              <Flex vertical gap={4}>
                <Typography.Text strong>访问地址</Typography.Text>
                {ok.map((s) => {
                  const { publicIP, privateIP } = resolveServerDisplayIPs(s)
                  const addresses = [
                    { label: '公网 IP', url: addressURL(publicIP, params[app.web_port!]) },
                    { label: '内网 IP', url: addressURL(privateIP, params[app.web_port!]) },
                  ]
                  return (
                    <Flex key={s.id} wrap gap={10}>
                      <Typography.Text strong>{s.name}</Typography.Text>
                      {addresses.map(({ label, url }) => (
                        <Space key={label} size={4}>
                          <Typography.Text type="secondary">{label}</Typography.Text>
                          {url ? <Typography.Link href={url} target="_blank" rel="noopener noreferrer"><LinkOutlined /> {url}</Typography.Link> : <Typography.Text>-</Typography.Text>}
                        </Space>
                      ))}
                    </Flex>
                  )
                })}
              </Flex>
            )}
            <Descriptions
              size="small"
              bordered
              column={1}
              title="部署参数（已保存在服务器上该应用目录的 .env 文件中）"
              items={app.params.map((p) => ({
                key: p.key,
                label: p.label,
                children: <Typography.Text copyable>{params[p.key]}</Typography.Text>,
              }))}
            />
          </Flex>
        )
      },
    })
  }

  return (
    <Modal open title={`部署 ${app.name}`} onCancel={onClose} onOk={submit} okText="开始部署" width={560} destroyOnHidden>
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="name"
          label="应用名称"
          extra="作为 Compose 项目名和目录名，同一台服务器上不能重复"
          rules={[
            { required: true, message: '请输入名称' },
            { pattern: /^[a-z0-9][a-z0-9_-]{0,62}$/, message: '只能包含小写字母、数字、- 和 _' },
          ]}
        >
          <Input />
        </Form.Item>
        <Form.Item
          name="server_ids"
          label="部署到"
          rules={[{ required: true, message: '请选择至少一台服务器' }]}
          extra="支持多选，同时部署到多台服务器"
        >
          <Select mode="multiple" showSearch={{ optionFilterProp: 'label' }}
            options={servers.map(s => ({ value: s.id, label: `${s.name} · ${serverAddressText(s)}` }))} placeholder="选择服务器" />
        </Form.Item>
        {app.params.map((p) => (
          <Form.Item
            key={p.key}
            name={['params', p.key]}
            label={p.label}
            rules={[
              { required: true, message: `请填写${p.label}` },
              ...(p.type === 'port'
                ? [{ pattern: /^\d{1,5}$/, message: '请输入端口号' }]
                : p.type === 'password'
                  ? [{ min: 8, message: '至少 8 位' }]
                  : []),
            ]}
          >
            {p.type === 'password' ? <Input.Password visibilityToggle /> : <Input />}
          </Form.Item>
        ))}
      </Form>
    </Modal>
  )
}

export default function AppsPage() {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const { scopeServerId } = useHostScope()
  const actions = useRequestScope(scopeServerId)
  const [apps, setApps] = useState<AppTemplate[] | null>(null)
  const [appsDir, setAppsDir] = useState('')
  const [servers, setServers] = useState<Server[]>([])
  const [category, setCategory] = useState('全部')
  const [keyword, setKeyword] = useState('')
  const [deploying, setDeploying] = useState<AppTemplate | null>(null)
  const [job, setJob] = useState<StreamJob | null>(null)

  // Catalog sync modal
  const [syncOpen, setSyncOpen] = useState(false)
  const [syncUrl, setSyncUrl] = useState('')
  const [syncingCatalog, setSyncingCatalog] = useState(false)

  // Installed apps ledger
  const [installed, setInstalled] = useState<InstalledApp[]>([])
  const [installedLoading, setInstalledLoading] = useState(false)
  const [editingInstalled, setEditingInstalled] = useState<InstalledApp | null>(null)
  const [editParamsText, setEditParamsText] = useState('')
  const [removingInstalled, setRemovingInstalled] = useState<InstalledApp | null>(null)

  const scopedInstalled = scopeServerId === 'all' ? installed : installed.filter(a => a.server_id === scopeServerId)
  const scopedServers = scopeServerId === 'all' ? servers : servers.filter(s => s.id === scopeServerId)
  useLayoutEffect(() => { setDeploying(null); setEditingInstalled(null); setRemovingInstalled(null) }, [scopeServerId])

  const loadCatalog = useCallback(async () => {
    try {
      const r = await dockerApi.apps()
      setApps(r.apps)
      setAppsDir(r.apps_dir)
    } catch (e) {
      message.error((e as Error).message)
    }
  }, [message])

  const loadInstalled = useCallback(async () => {
    setInstalledLoading(true)
    try {
      setInstalled(await wave5Api.listInstalledApps())
    } catch {
      setInstalled([])
    } finally {
      setInstalledLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadCatalog()
    void loadInstalled()
    api.listServers().then((list) => setServers(list.filter((s) => s.online)))
  }, [loadCatalog, loadInstalled])

  const categories = useMemo(() => ['全部', ...new Set((apps ?? []).map((a) => a.category))], [apps])
  if (!apps) return <Spin />

  const q = keyword.trim().toLowerCase()
  const shown = apps.filter(
    (a) =>
      (category === '全部' || a.category === category) &&
      (!q || a.name.toLowerCase().includes(q) || a.description.toLowerCase().includes(q) || a.id.toLowerCase().includes(q)),
  )

  const handleCatalogSync = async () => {
    setSyncingCatalog(true)
    try {
      const res = await wave5Api.syncAppCatalog(syncUrl.trim())
      message.success(`目录同步完成：共 ${res.total} 个模板（新增 ${res.added}，更新 ${res.updated}）`)
      setSyncOpen(false)
      void loadCatalog()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSyncingCatalog(false)
    }
  }

  const handleSaveInstalledParams = async () => {
    if (!editingInstalled) return
    const lease = actions.begin()
    if (!lease.current()) return
    const params: Record<string, string> = {}
    for (const line of editParamsText.split('\n')) {
      const idx = line.indexOf('=')
      if (idx > 0) params[line.slice(0, idx).trim()] = line.slice(idx + 1).trim()
    }
    try {
      await wave5Api.updateInstalledApp(editingInstalled.id, { params, apply: true })
      if (!lease.current()) return
      message.success('应用参数已更新并重新部署')
      setEditingInstalled(null)
      void loadInstalled()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="应用商店"
        badge={
          <StatusPill
            tone="brand"
            label={`Docker Compose · ${apps.length} 个模板`}
            tooltip={`应用以 Docker Compose 方式部署到目标主机 ${appsDir}/<应用名> 目录，部署后可在「已装应用台账」或「容器 → Compose 项目」中升级与卸载。`}
          />
        }
        subtitle="官方精选模板目录、已装应用版本升级台账，以及企业级 Git/HTTP 私有模板库"
        extra={
          <Space>
            <Button icon={<CloudSyncOutlined />} onClick={() => setSyncOpen(true)}>
              同步在线目录
            </Button>
            <Button icon={<ReloadOutlined />} onClick={() => { void loadCatalog(); void loadInstalled() }} />
          </Space>
        }
      />

      {scopedServers.length === 0 && (
        <IncidentBanner
          severity="warning"
          title="当前作用域没有在线服务器，上线所选主机后即可一键部署应用。"
          action={
            <Button size="small" onClick={() => navigate('/servers')}>
              去接入主机
            </Button>
          }
        />
      )}

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          items={[
            {
              key: 'catalog',
              label: `官方模板 (${apps.length})`,
              children: (
                <Flex vertical gap={12}>
                  <Flex gap={8} wrap align="center" justify="space-between">
                    <Segmented options={categories} value={category} onChange={(v) => setCategory(v as string)} />
                    <Input.Search
                      allowClear
                      placeholder="搜索模板名称 / 描述"
                      style={{ width: 240 }}
                      value={keyword}
                      onChange={(e) => setKeyword(e.target.value)}
                    />
                  </Flex>
                  <Row gutter={[14, 14]}>
                    {shown.map((a) => (
                      <Col key={a.id} xs={24} sm={12} lg={8} xxl={6}>
                        <Card
                          hoverable
                          size="small"
                          style={{ height: '100%' }}
                          styles={{ body: { display: 'flex', flexDirection: 'column', gap: 12, height: '100%' } }}
                        >
                          <Flex gap={10} align="center">
                            <BrandIcon name={a.name} category={a.category} size={34} />
                            <Flex vertical gap={2} style={{ minWidth: 0 }}>
                              <Typography.Text strong style={{ fontSize: 14.5 }} ellipsis>
                                {a.name}
                              </Typography.Text>
                              <StatusPill tone="neutral" dot={false} label={a.category} />
                            </Flex>
                          </Flex>
                          <Typography.Paragraph style={{ flex: 1, marginBottom: 0, fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
                            {a.description}
                          </Typography.Paragraph>
                          <Flex justify="space-between" align="center">
                            <Typography.Link href={a.website} target="_blank" style={{ fontSize: 12 }}>
                              项目官网
                            </Typography.Link>
                            <Button size="small" type="primary" disabled={scopedServers.length === 0} onClick={() => setDeploying(a)}>
                              跨机部署
                            </Button>
                          </Flex>
                        </Card>
                      </Col>
                    ))}
                  </Row>
                </Flex>
              ),
            },
            {
              key: 'installed',
              label: `已装应用台账 (${scopedInstalled.length})`,
              children: (
                <Table<InstalledApp>
                  rowKey="id"
                  size="small"
                  loading={installedLoading}
                  dataSource={scopedInstalled}
                  pagination={false}
                  scroll={{ x: 'max-content' }}
                  locale={{ emptyText: '暂无已安装应用记录，部署模板后自动纳管至台账' }}
                  columns={[
                    {
                      title: '应用名',
                      dataIndex: 'name',
                      render: (n: string, r) => (
                        <Space>
                          <BrandIcon name={r.app_key} size={24} />
                          <strong>{n}</strong>
                          <StatusPill tone="neutral" dot={false} label={r.app_key} mono />
                        </Space>
                      ),
                    },
                    { title: '主机', dataIndex: 'server_id', render: (sid: string) => servers.find((s) => s.id === sid)?.name ?? sid },
                    { title: '版本', dataIndex: 'version', render: (v: string) => <span className="oh-mono">{v || 'latest'}</span> },
                    {
                      title: '状态',
                      dataIndex: 'status',
                      render: (st: string) => <StatusPill tone={st === 'running' ? 'ok' : 'warn'} label={st || 'installed'} />,
                    },
                    {
                      title: '安装目录',
                      dataIndex: 'work_dir',
                      render: (d: string) => <span className="oh-mono" style={{ fontSize: 12 }}>{d}</span>,
                    },
                    {
                      title: '更新时间',
                      dataIndex: 'updated_at',
                      render: (ts: number) => <span className="oh-mono oh-tabular">{ts ? dayjs.unix(ts).format('MM-DD HH:mm') : '—'}</span>,
                    },
                    {
                      title: '操作',
                      key: 'act',
                      width: 220,
                      render: (_, r) => (
                        <Space size={4}>
                          <Button
                            size="small"
                            icon={<RocketOutlined />}
                            onClick={async () => {
                              try {
                                await wave5Api.upgradeInstalledApp(r.id)
                                message.success(`${r.name} 已执行镜像拉取与升级`)
                                void loadInstalled()
                              } catch (e) {
                                message.error((e as Error).message)
                              }
                            }}
                          >
                            升级
                          </Button>
                          <Button
                            size="small"
                            icon={<EditOutlined />}
                            onClick={() => {
                              setEditingInstalled(r)
                              setEditParamsText('')
                            }}
                          >
                            参数
                          </Button>
                          <Button size="small" danger icon={<DeleteOutlined />} onClick={() => setRemovingInstalled(r)}>
                            卸载
                          </Button>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'private',
              label: (
                <Space size={6}>
                  <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                  <span>企业私有模板库</span>
                </Space>
              ),
              children: (
                <EEFeaturePreview
                  title="企业私有应用商店模板库"
                  subtitle="对接企业内部 Git / HTTPS 模板仓库，支持 Token 加密同步与团队内部一键标准化发布。"
                  cards={[
                    { title: '私有仓库同步', description: '支持 Git 与 HTTPS 索引 JSON，定时或手动拉取内部 Compose 模板。' },
                    { title: '凭据加密托管', description: '仓库认证 Token 静态加密存储，从不在前端明文回显。' },
                    { title: '统一审批与台账', description: '内部模板同样纳入已装应用台账与 ChangeGate 变更审计。' },
                  ]}
                />
              ),
            },
          ]}
        />
      </Card>

      <DeployModal key={scopeServerId} app={deploying} servers={scopedServers} onClose={() => setDeploying(null)} onStart={setJob} />
      <StreamOutput
        job={job}
        onClose={(ok) => {
          setJob(null)
          if (ok) {
            message.success('部署完成，已纳入已装应用台账')
            void loadInstalled()
          }
        }}
      />

      <Modal
        open={syncOpen}
        title="同步在线应用商店目录"
        onCancel={() => setSyncOpen(false)}
        onOk={() => void handleCatalogSync()}
        confirmLoading={syncingCatalog}
        okText="开始同步"
      >
        <Flex vertical gap={8}>
          <Typography.Text type="secondary">留空将使用服务端默认官方索引源，也可指定自定义 HTTPS 索引 URL：</Typography.Text>
          <Input className="oh-mono" value={syncUrl} onChange={(e) => setSyncUrl(e.target.value)} placeholder="https://catalog.example.com/apps.json（可选）" />
        </Flex>
      </Modal>

      <Modal
        open={editingInstalled !== null}
        title={`编辑应用参数 · ${editingInstalled?.name ?? ''}`}
        onCancel={() => setEditingInstalled(null)}
        onOk={() => void handleSaveInstalledParams()}
        okText="保存并重新部署"
      >
        <Input.TextArea
          rows={8}
          className="oh-mono"
          value={editParamsText}
          onChange={(e) => setEditParamsText(e.target.value)}
          placeholder="KEY=VALUE（每行一个）"
        />
      </Modal>

      <DangerConfirmModal
        open={removingInstalled !== null}
        title={`卸载应用 · ${removingInstalled?.name ?? ''}`}
        impact="将停止并移除该应用对应的 Compose 容器与台账记录，请先确认业务数据已备份。"
        confirmTarget={removingInstalled?.name}
        okText="确认卸载"
        onCancel={() => setRemovingInstalled(null)}
        onConfirm={async () => {
          if (!removingInstalled) return
          const lease = actions.begin()
          if (!lease.current()) return
          await wave5Api.deleteInstalledApp(removingInstalled.id, { remove_volumes: false })
          if (!lease.current()) return
          message.success(`已卸载 ${removingInstalled.name}`)
          setRemovingInstalled(null)
          void loadInstalled()
        }}
      />
    </Flex>
  )
}
