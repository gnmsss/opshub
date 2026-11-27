import { useRequestScope } from '../../hooks/useRequestScope'
import { effectiveServerId } from '../../hostScope.mjs'
import { useCallback, useEffect, useLayoutEffect, useState } from 'react'
import {
  App,
  Button,
  Checkbox,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import {
  ClearOutlined,
  CrownOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
} from '@ant-design/icons'

import { api, formatBytes, type Container, type Server } from '../../api'
import {
  wave5Api,
  type DockerNetwork,
  type DockerRegistry,
  type DockerVolume,
  type PortMapping,
} from '../../services/wave5Api'
import EEFeaturePreview from '../common/EEFeaturePreview'
import FieldHint from '../common/FieldHint'
import StatusPill from '../common/StatusPill'

function parsePorts(raw: string): PortMapping[] {
  const out: PortMapping[] = []
  for (const line of raw.split('\n')) {
    const s = line.trim()
    if (!s) continue
    const [pair, proto] = s.split('/')
    const [hp, cp] = pair.split(':')
    const hostPort = Number(hp)
    const containerPort = Number(cp)
    if (hostPort > 0 && containerPort > 0) {
      out.push({
        host_port: hostPort,
        container_port: containerPort,
        protocol: proto === 'udp' ? 'udp' : 'tcp',
      })
    }
  }
  return out
}

function parseLines(raw?: string): string[] {
  return (raw ?? '')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
}

export function ContainerCreateRecreateModal({
  open,
  defaultServerId,
  recreateTarget,
  onClose,
}: {
  open: boolean
  defaultServerId?: string
  recreateTarget?: Container | null
  onClose: (changed: boolean) => void
}) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const actions = useRequestScope(`${open}:${defaultServerId}:${recreateTarget?.id}`)
  const [servers, setServers] = useState<Server[]>([])
  const [registries, setRegistries] = useState<DockerRegistry[]>([])
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!open) return
    let current = true
    api.listServers().then((list) => {
      if (!current) return
      const online = list.filter((s) => s.online)
      setServers(online)
      form.setFieldsValue({
        server_id: recreateTarget?.server_id ?? defaultServerId ?? online[0]?.id,
        image: recreateTarget?.image ?? '',
        name: recreateTarget?.name ?? '',
        restart_policy: 'unless-stopped',
        pull_image: true,
        auto_start: true,
      })
    })
    wave5Api.listRegistries().then(setRegistries).catch(() => setRegistries([]))
    return () => { current = false }
  }, [open, defaultServerId, recreateTarget, form])

  const submit = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current() || (defaultServerId && (recreateTarget?.server_id || v.server_id) !== defaultServerId)) return
    setSaving(true)
    try {
      const ports = parsePorts(v.ports_text ?? '')
      const env = parseLines(v.env_text)
      const binds = parseLines(v.binds_text)
      if (recreateTarget) {
        const res = await wave5Api.recreateContainer(recreateTarget.server_id, recreateTarget.id, {
          image: v.image || undefined,
          ports: ports.length ? ports : undefined,
          env: env.length ? env : undefined,
          binds: binds.length ? binds : undefined,
          network: v.network || undefined,
          restart_policy: v.restart_policy || undefined,
          cpu_limit: v.cpu_limit || undefined,
          memory_limit_mb: v.memory_limit_mb || undefined,
          pull_image: Boolean(v.pull_image),
          registry_id: v.registry_id || undefined,
        })
        message.success(res.rolled_back ? '重建失败已自动回滚原容器' : `已重建容器 ${res.name} (${res.new_id.slice(0, 12)})`)
      } else {
        const res = await wave5Api.createContainer(v.server_id, {
          image: v.image,
          name: v.name || undefined,
          ports,
          env,
          binds,
          network: v.network || undefined,
          restart_policy: v.restart_policy || undefined,
          cpu_limit: v.cpu_limit || undefined,
          memory_limit_mb: v.memory_limit_mb || undefined,
          pull_image: Boolean(v.pull_image),
          auto_start: Boolean(v.auto_start),
          registry_id: v.registry_id || undefined,
        })
        message.success(`已创建容器 ${res.name || res.id.slice(0, 12)}`)
      }
      onClose(true)
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={open}
      title={recreateTarget ? `重建容器 · ${recreateTarget.name}` : '可视化创建单容器'}
      onCancel={() => onClose(false)}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText={recreateTarget ? '重建容器' : '创建并启动'}
      width={620}
      destroyOnHidden
    >
      <Form form={form} layout="vertical">
        {!recreateTarget && (
          <Form.Item name="server_id" label="目标主机" rules={[{ required: true, message: '请选择目标主机' }]}>
            <Select disabled={!!defaultServerId}
              options={servers.filter(s => !defaultServerId || s.id === defaultServerId).map((s) => ({ value: s.id, label: s.name }))} />
          </Form.Item>
        )}
        <Flex gap={12}>
          <Form.Item name="image" label="镜像名称" style={{ flex: 2 }} rules={[{ required: true, message: '请输入镜像' }]}>
            <Input className="oh-mono" placeholder="nginx:alpine" />
          </Form.Item>
          {!recreateTarget && (
            <Form.Item name="name" label="容器名称（可选）" style={{ flex: 1 }}>
              <Input className="oh-mono" placeholder="web-edge" />
            </Form.Item>
          )}
        </Flex>
        <Flex gap={12}>
          <Form.Item name="registry_id" label="私有镜像仓库凭据（可选）" style={{ flex: 1 }}>
            <Select
              allowClear
              placeholder="自动按镜像地址匹配"
              options={registries.map((r) => ({ value: r.id, label: `${r.name} (${r.server_url})` }))}
            />
          </Form.Item>
          <Form.Item name="restart_policy" label="重启策略" style={{ flex: 1 }}>
            <Select
              options={[
                { value: 'unless-stopped', label: 'unless-stopped' },
                { value: 'always', label: 'always' },
                { value: 'on-failure', label: 'on-failure' },
                { value: 'no', label: 'no' },
              ]}
            />
          </Form.Item>
        </Flex>
        <Flex gap={12}>
          <Form.Item name="network" label="网络名称（可选）" style={{ flex: 1 }}>
            <Input className="oh-mono" placeholder="bridge" />
          </Form.Item>
          <Form.Item name="cpu_limit" label="CPU 核数上限" style={{ flex: 1 }}>
            <InputNumber min={0.1} max={128} step={0.5} style={{ width: '100%' }} placeholder="不限" />
          </Form.Item>
          <Form.Item name="memory_limit_mb" label="内存上限 (MB)" style={{ flex: 1 }}>
            <InputNumber min={16} max={524288} step={64} style={{ width: '100%' }} placeholder="不限" />
          </Form.Item>
        </Flex>
        <Form.Item name="ports_text" label="端口映射（每行一条 host:container[/tcp|udp]）">
          <Input.TextArea rows={2} className="oh-mono" placeholder={'8080:80/tcp\n8443:443/tcp'} />
        </Form.Item>
        <Form.Item name="binds_text" label="卷挂载（每行一条 source:target[:ro|rw]，禁止敏感系统路径）">
          <Input.TextArea rows={2} className="oh-mono" placeholder="/opt/data/nginx:/usr/share/nginx/html:ro" />
        </Form.Item>
        <Form.Item name="env_text" label="环境变量（每行一条 KEY=VALUE）">
          <Input.TextArea rows={2} className="oh-mono" placeholder="TZ=Asia/Shanghai" />
        </Form.Item>
        <Flex gap={16}>
          <Form.Item name="pull_image" valuePropName="checked" style={{ marginBottom: 0 }}>
            <Checkbox>创建前先拉取镜像</Checkbox>
          </Form.Item>
          {!recreateTarget && (
            <Form.Item name="auto_start" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Checkbox>创建后立即启动</Checkbox>
            </Form.Item>
          )}
        </Flex>
      </Form>
    </Modal>
  )
}

export function NetworksView({ serverId: fixedServer }: { serverId?: string }) {
  const { message } = App.useApp()
  const [servers, setServers] = useState<Server[]>([])
  const [localServerId, setServerId] = useState<string>()
  const serverId = effectiveServerId(fixedServer, localServerId)
  const reads = useRequestScope(serverId)
  const actions = useRequestScope(serverId)
  const [list, setList] = useState<DockerNetwork[]>([])
  const [loading, setLoading] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [form] = Form.useForm()

  useLayoutEffect(() => {
    setList([]); setCreateOpen(false); form.resetFields()
  }, [serverId, form])

  useEffect(() => {
    api.listServers().then((all) => {
      const online = all.filter((s) => s.online)
      setServers(online)
      if (!fixedServer && online.length > 0) setServerId((cur) => cur ?? online[0].id)
    })
  }, [fixedServer])

  const load = useCallback(async () => {
    if (!serverId) return
    setLoading(true)
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const list = await wave5Api.listNetworks(serverId)
      if (!lease.current()) return
      setList(list)
    } catch (e) {
      if (lease.current()) message.error((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [serverId, message, reads])

  useEffect(() => {
    void load()
  }, [load])

  const create = async () => {
    if (!serverId) return
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current()) return
    try {
      await wave5Api.createNetwork(serverId, v)
      message.success(`已创建网络 ${v.name}`)
      setCreateOpen(false)
      form.resetFields()
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex key={serverId} vertical gap={12}>
      <Flex gap={8} wrap align="center">
        {!fixedServer && (
          <Select
            style={{ width: 220 }}
            value={serverId}
            onChange={setServerId}
            placeholder="选择服务器"
            options={servers.map((s) => ({ value: s.id, label: s.name }))}
          />
        )}
        <StatusPill tone="brand" dot={false} label={`${list.length} 个网络`} />
        <div style={{ flex: 1 }} />
        <Button icon={<ReloadOutlined />} onClick={() => void load()} />
        <Button type="primary" icon={<PlusOutlined />} disabled={!serverId} onClick={() => setCreateOpen(true)}>
          新建网络
        </Button>
      </Flex>
      <Table<DockerNetwork>
        rowKey="id"
        size="small"
        loading={loading}
        dataSource={list}
        pagination={false}
        columns={[
          { title: '名称', dataIndex: 'name', render: (n: string) => <strong className="oh-mono">{n}</strong> },
          { title: '驱动', dataIndex: 'driver', render: (d: string) => <StatusPill tone="neutral" dot={false} label={d} /> },
          { title: '子网 / 网关', key: 'net', render: (_, n) => <span className="oh-mono oh-tabular">{n.subnet ? `${n.subnet}${n.gateway ? ` (${n.gateway})` : ''}` : '—'}</span> },
          { title: '关联容器', key: 'cnt', render: (_, n) => <span className="oh-tabular">{n.containers?.length ?? 0}</span> },
          {
            title: '属性',
            key: 'flags',
            render: (_, n) => (
              <Space size={4}>
                {n.internal && <Tag>internal</Tag>}
                {n.attachable && <Tag>attachable</Tag>}
                {n.enable_ipv6 && <Tag>IPv6</Tag>}
              </Space>
            ),
          },
          {
            title: '操作',
            key: 'act',
            width: 80,
            render: (_, n) =>
              ['bridge', 'host', 'none'].includes(n.name) ? (
                <Typography.Text type="secondary">内置</Typography.Text>
              ) : (
                <Popconfirm
                  title={`删除网络 ${n.name}？`}
                  okButtonProps={{ danger: true }}
                  onConfirm={async () => {
                    try {
                      await wave5Api.removeNetwork(serverId!, n.id)
                      message.success('已删除网络')
                      void load()
                    } catch (e) {
                      message.error((e as Error).message)
                    }
                  }}
                >
                  <Button type="text" size="small" danger icon={<DeleteOutlined />} />
                </Popconfirm>
              ),
          },
        ]}
      />
      <Modal open={createOpen} title="新建 Docker 网络" onCancel={() => setCreateOpen(false)} onOk={() => void create()} destroyOnHidden>
        <Form form={form} layout="vertical" initialValues={{ driver: 'bridge', attachable: true }}>
          <Form.Item name="name" label="网络名称" rules={[{ required: true }]}>
            <Input className="oh-mono" placeholder="app-internal" />
          </Form.Item>
          <Form.Item name="driver" label="驱动类型">
            <Select options={['bridge', 'overlay', 'macvlan', 'ipvlan'].map((d) => ({ value: d, label: d }))} />
          </Form.Item>
          <Flex gap={12}>
            <Form.Item name="subnet" label="子网 CIDR（可选）" style={{ flex: 1 }}>
              <Input className="oh-mono" placeholder="172.28.0.0/16" />
            </Form.Item>
            <Form.Item name="gateway" label="网关（可选）" style={{ flex: 1 }}>
              <Input className="oh-mono" placeholder="172.28.0.1" />
            </Form.Item>
          </Flex>
          <Flex gap={16}>
            <Form.Item name="internal" valuePropName="checked"><Checkbox>仅内部隔离 (internal)</Checkbox></Form.Item>
            <Form.Item name="attachable" valuePropName="checked"><Checkbox>允许手动挂载</Checkbox></Form.Item>
            <Form.Item name="enable_ipv6" valuePropName="checked"><Checkbox>启用 IPv6</Checkbox></Form.Item>
          </Flex>
        </Form>
      </Modal>
    </Flex>
  )
}

export function VolumesView({ serverId: fixedServer }: { serverId?: string }) {
  const { message } = App.useApp()
  const [servers, setServers] = useState<Server[]>([])
  const [localServerId, setServerId] = useState<string>()
  const serverId = effectiveServerId(fixedServer, localServerId)
  const reads = useRequestScope(serverId)
  const actions = useRequestScope(serverId)
  const [list, setList] = useState<DockerVolume[]>([])
  const [loading, setLoading] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [form] = Form.useForm()

  useLayoutEffect(() => {
    setList([]); setCreateOpen(false); form.resetFields()
  }, [serverId, form])

  useEffect(() => {
    api.listServers().then((all) => {
      const online = all.filter((s) => s.online)
      setServers(online)
      if (!fixedServer && online.length > 0) setServerId((cur) => cur ?? online[0].id)
    })
  }, [fixedServer])

  const load = useCallback(async () => {
    if (!serverId) return
    setLoading(true)
    const lease = reads.begin()
    if (!lease.current()) return
    try {
      const list = await wave5Api.listVolumes(serverId)
      if (!lease.current()) return
      setList(list)
    } catch (e) {
      if (lease.current()) message.error((e as Error).message)
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [serverId, message, reads])

  useEffect(() => {
    void load()
  }, [load])

  const create = async () => {
    if (!serverId) return
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current()) return
    try {
      await wave5Api.createVolume(serverId, v)
      message.success(`已创建数据卷 ${v.name}`)
      setCreateOpen(false)
      form.resetFields()
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex key={serverId} vertical gap={12}>
      <Flex gap={8} wrap align="center">
        {!fixedServer && (
          <Select
            style={{ width: 220 }}
            value={serverId}
            onChange={setServerId}
            placeholder="选择服务器"
            options={servers.map((s) => ({ value: s.id, label: s.name }))}
          />
        )}
        <StatusPill tone="brand" dot={false} label={`${list.length} 个数据卷`} />
        <div style={{ flex: 1 }} />
        <Button icon={<ReloadOutlined />} onClick={() => void load()} />
        <Popconfirm
          title="清理所有未被引用的空闲数据卷？"
          description="已挂载到运行中或已停止容器的数据卷不会被删除。"
          okText="清理"
          onConfirm={async () => {
            if (!serverId) return
            try {
              const r = await wave5Api.pruneVolumes(serverId)
              message.success(`已清理 ${r.volumes_deleted?.length ?? 0} 个数据卷，释放 ${formatBytes(r.space_reclaimed)}`)
              void load()
            } catch (e) {
              message.error((e as Error).message)
            }
          }}
        >
          <Button icon={<ClearOutlined />} disabled={!serverId}>清理空闲卷</Button>
        </Popconfirm>
        <Button type="primary" icon={<PlusOutlined />} disabled={!serverId} onClick={() => setCreateOpen(true)}>
          新建数据卷
        </Button>
      </Flex>
      <Table<DockerVolume>
        rowKey="name"
        size="small"
        loading={loading}
        dataSource={list}
        pagination={false}
        columns={[
          { title: '卷名称', dataIndex: 'name', render: (n: string) => <strong className="oh-mono">{n}</strong> },
          { title: '驱动', dataIndex: 'driver', width: 100 },
          { title: '挂载路径', dataIndex: 'mountpoint', ellipsis: true, render: (m: string) => <span className="oh-mono" style={{ fontSize: 12 }}>{m}</span> },
          {
            title: '使用状态',
            key: 'use',
            width: 120,
            render: (_, v) => <StatusPill tone={v.in_use ? 'ok' : 'neutral'} label={v.in_use ? `引用 ${v.ref_count}` : '空闲'} />,
          },
          {
            title: '大小',
            dataIndex: 'usage_size',
            width: 110,
            render: (s?: number) => <span className="oh-tabular">{s ? formatBytes(s) : '—'}</span>,
          },
          {
            title: '操作',
            key: 'act',
            width: 80,
            render: (_, v) => (
              <Popconfirm
                title={`删除数据卷 ${v.name}？`}
                okButtonProps={{ danger: true }}
                onConfirm={async () => {
                  try {
                    await wave5Api.removeVolume(serverId!, v.name)
                    message.success('已删除数据卷')
                    void load()
                  } catch (e) {
                    message.error((e as Error).message)
                  }
                }}
              >
                <Button type="text" size="small" danger icon={<DeleteOutlined />} />
              </Popconfirm>
            ),
          },
        ]}
      />
      <Modal open={createOpen} title="新建 Docker 数据卷" onCancel={() => setCreateOpen(false)} onOk={() => void create()} destroyOnHidden>
        <Form form={form} layout="vertical" initialValues={{ driver: 'local' }}>
          <Form.Item name="name" label="数据卷名称" rules={[{ required: true }]}>
            <Input className="oh-mono" placeholder="pg-data-prod" />
          </Form.Item>
          <Form.Item name="driver" label="驱动">
            <Input className="oh-mono" placeholder="local" />
          </Form.Item>
        </Form>
      </Modal>
    </Flex>
  )
}

export function RegistriesView() {
  const { message } = App.useApp()
  const [list, setList] = useState<DockerRegistry[]>([])
  const [loading, setLoading] = useState(true)
  const [editing, setEditing] = useState<DockerRegistry | null>(null)
  const [open, setOpen] = useState(false)
  const [form] = Form.useForm()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setList(await wave5Api.listRegistries())
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [message])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async () => {
    const v = await form.validateFields()
    try {
      if (editing) {
        await wave5Api.updateRegistry(editing.id, {
          name: v.name,
          server_url: v.server_url,
          username: v.username,
          password: v.password ? v.password : undefined,
          email: v.email,
          is_default: v.is_default,
        })
        message.success('已更新私有仓库凭据')
      } else {
        await wave5Api.createRegistry(v)
        message.success('已添加私有镜像仓库')
      }
      setOpen(false)
      setEditing(null)
      form.resetFields()
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex vertical gap={12}>
      <Flex justify="space-between" align="center" wrap gap={8}>
        <FieldHint>支持 Harbor / ACR / GHCR / 私有 Registry；密码采用 AAD 绑定加密落盘，仅在拉取/重建时通过安全元数据注入。</FieldHint>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={() => void load()} />
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={() => {
              setEditing(null)
              form.resetFields()
              setOpen(true)
            }}
          >
            添加镜像仓库
          </Button>
        </Space>
      </Flex>
      <Table<DockerRegistry>
        rowKey="id"
        size="small"
        loading={loading}
        dataSource={list}
        pagination={false}
        columns={[
          {
            title: '名称',
            dataIndex: 'name',
            render: (n: string, r) => (
              <Space>
                <strong>{n}</strong>
                {r.is_default && <StatusPill tone="brand" dot={false} label="默认" />}
              </Space>
            ),
          },
          { title: '仓库地址', dataIndex: 'server_url', render: (u: string) => <span className="oh-mono">{u}</span> },
          { title: '用户名', dataIndex: 'username', render: (u: string) => <span className="oh-mono">{u || '—'}</span> },
          {
            title: '密码凭据',
            key: 'pw',
            render: (_, r) => <StatusPill tone={r.has_password ? 'ok' : 'neutral'} label={r.has_password ? '已加密存储' : '匿名访问'} />,
          },
          {
            title: '操作',
            key: 'act',
            width: 110,
            render: (_, r) => (
              <Space size={0}>
                <Button
                  type="text"
                  size="small"
                  icon={<EditOutlined />}
                  onClick={() => {
                    setEditing(r)
                    form.setFieldsValue({
                      name: r.name,
                      server_url: r.server_url,
                      username: r.username,
                      email: r.email,
                      is_default: r.is_default,
                      password: '',
                    })
                    setOpen(true)
                  }}
                />
                <Popconfirm
                  title={`删除仓库 ${r.name}？`}
                  okButtonProps={{ danger: true }}
                  onConfirm={async () => {
                    await wave5Api.deleteRegistry(r.id)
                    message.success('已删除')
                    void load()
                  }}
                >
                  <Button type="text" size="small" danger icon={<DeleteOutlined />} />
                </Popconfirm>
              </Space>
            ),
          },
        ]}
      />
      <Modal
        open={open}
        title={editing ? `编辑镜像仓库 · ${editing.name}` : '添加私有镜像仓库'}
        onCancel={() => {
          setOpen(false)
          setEditing(null)
        }}
        onOk={() => void submit()}
        destroyOnHidden
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="显示名称" rules={[{ required: true }]}>
            <Input placeholder="公司内网 Harbor" />
          </Form.Item>
          <Form.Item name="server_url" label="仓库地址" rules={[{ required: true }]}>
            <Input className="oh-mono" placeholder="registry.corp.internal" />
          </Form.Item>
          <Form.Item name="username" label="用户名">
            <Input className="oh-mono" />
          </Form.Item>
          <Form.Item name="password" label={editing ? '密码 / Token（留空保持不变）' : '密码 / Token'}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="is_default" label="设为组织默认仓库" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Flex>
  )
}

export function ComposeEEDeployModal({
  open,
  project,
  onClose,
}: {
  open: boolean
  project: { serverId: string; name: string; workingDir: string; composeFile?: string; revision?: number } | null
  initialYaml?: string
  onClose: (deployed: boolean) => void
}) {
  if (!project) return null

  return (
    <Modal
      open={open}
      title={
        <Flex align="center" gap={8}>
          <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
          <span>EE 审批与健康探针发布 · {project.name}</span>
        </Flex>
      }
      onCancel={() => onClose(false)}
      footer={null}
      width={720}
      destroyOnHidden
    >
      <EEFeaturePreview
        title="Compose 审批流发布与探针失败自动回滚"
        subtitle="生产级 Compose 变更自动接入 ChangeGate 审批流，发布前落盘快照，HTTP/TCP/Docker 健康探针失败时自动回滚至旧版本。"
        cards={[
          { title: 'ChangeGate 审批拦截', description: '命中高危策略自动返回 202 提案，持 15m 一次性票据安全放行。' },
          { title: '多协议健康探针', description: '支持 HTTP 状态码、TCP 端口连通性与 Docker Healthy 状态检查。' },
          { title: '失败毫秒级自动回滚', description: '探针连续失败自动恢复发布前 docker-compose.yml 与 .env 并重新拉起。' },
        ]}
      />
    </Modal>
  )
}
