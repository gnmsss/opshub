import { useRequestScope } from '../../hooks/useRequestScope'
import { useCallback, useEffect, useState } from 'react'
import {
  App,
  Button,
  Card,
  Col,
  Empty,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import {
  DeleteOutlined,
  KeyOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  StopOutlined,
} from '@ant-design/icons'

import type { Server, Site } from '../../api'
import {
  wave5Api,
  type Fail2banStatus,
  type SSHAuthorizedKey,
  type SSHHardeningState,
  type SSHLoginEvent,
} from '../../services/wave5Api'
import DangerConfirmModal from '../common/DangerConfirmModal'
import EEFeaturePreview from '../common/EEFeaturePreview'
import FieldHint from '../common/FieldHint'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

export function SSHHardeningTab({ serverId, online }: { serverId?: string; online?: boolean }) {
  const actions = useRequestScope(serverId)
  const { message } = App.useApp()
  const [status, setStatus] = useState<SSHHardeningState | null>(null)
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [form] = Form.useForm()
  const [keyModal, setKeyModal] = useState(false)
  const [keyForm] = Form.useForm()
  const [lockoutWarnOpen, setLockoutWarnOpen] = useState(false)
  const [pendingValues, setPendingValues] = useState<Record<string, unknown> | null>(null)

  const load = useCallback(async () => {
    if (!serverId || !online) return
    setLoading(true)
    try {
      const res = await wave5Api.getSSHHardening(serverId)
      setStatus(res)
      form.setFieldsValue({
        port: res.config.port,
        password_authentication: res.config.password_authentication,
        permit_root_login: res.config.permit_root_login,
        pubkey_authentication: res.config.pubkey_authentication,
      })
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [serverId, online, form, message])

  useEffect(() => {
    void load()
  }, [load])

  if (!serverId) return <Empty description="请先在右上角选择目标主机" />
  if (!online) return <IncidentBanner severity="warning" dismissible={false} title="目标主机当前离线，无法读取 SSH 配置。" />

  const applyUpdate = async (vals: Record<string, unknown>) => {
    setSaving(true)
    try {
      const res = await wave5Api.updateSSHHardening(serverId, {
        port: vals.port as number,
        password_authentication: vals.password_authentication as boolean,
        permit_root_login: vals.permit_root_login as string,
        pubkey_authentication: vals.pubkey_authentication as boolean,
      })
      message.success(`SSH 配置已更新并通过 sshd -t 校验${res.reloaded ? '且已重载 sshd' : ''}`)
      if (res.firewall_warning) message.warning(res.firewall_warning)
      setLockoutWarnOpen(false)
      setPendingValues(null)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const handleSave = async () => {
    const lease = actions.begin()
    const vals = await form.validateFields()
    if (!lease.current()) return
    const keyCount = status?.authorized_keys?.length ?? 0
    if (vals.password_authentication === false && keyCount === 0) {
      setPendingValues(vals)
      setLockoutWarnOpen(true)
      return
    }
    await applyUpdate(vals)
  }

  const handleAddKey = async () => {
    const lease = actions.begin()
    const v = await keyForm.validateFields()
    if (!lease.current()) return
    try {
      await wave5Api.addSSHKey(serverId, String(v.public_key).trim())
      message.success('SSH 公钥已写入 authorized_keys')
      setKeyModal(false)
      keyForm.resetFields()
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Flex vertical gap={14}>
      <Row gutter={[14, 14]}>
        <Col xs={24} lg={11}>
          <Card
            size="small"
            title={
              <Space>
                <LockOutlined />
                <span>sshd_config 安全加固</span>
              </Space>
            }
            extra={<Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()} />}
          >
            <Form form={form} layout="vertical">
              <Flex gap={12}>
                <Form.Item name="port" label="SSH 端口" style={{ width: 130 }} rules={[{ required: true }]}>
                  <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                </Form.Item>
                <Form.Item name="permit_root_login" label="PermitRootLogin" style={{ flex: 1 }}>
                  <Select
                    options={[
                      { value: 'prohibit-password', label: 'prohibit-password（仅允许公钥）' },
                      { value: 'no', label: 'no（禁止 Root 登录）' },
                      { value: 'yes', label: 'yes（允许密码登录，不推荐）' },
                    ]}
                  />
                </Form.Item>
              </Flex>
              <Flex gap={24} wrap>
                <Form.Item name="password_authentication" label="密码登录 (PasswordAuthentication)" valuePropName="checked">
                  <Switch />
                </Form.Item>
                <Form.Item name="pubkey_authentication" label="公钥认证 (PubkeyAuthentication)" valuePropName="checked">
                  <Switch />
                </Form.Item>
              </Flex>
              <FieldHint>提交前后端自动执行 sshd -t 校验语法，校验失败立即回滚原配置，避免锁死服务器。</FieldHint>
              <Button type="primary" style={{ marginTop: 10 }} loading={saving} onClick={() => void handleSave()}>
                校验并应用 SSH 配置
              </Button>
            </Form>
          </Card>
        </Col>

        <Col xs={24} lg={13}>
          <Card
            size="small"
            title={
              <Space>
                <KeyOutlined />
                <span>已授权 SSH 公钥 ({status?.authorized_keys?.length ?? 0})</span>
              </Space>
            }
            extra={
              <Button size="small" type="primary" icon={<PlusOutlined />} onClick={() => setKeyModal(true)}>
                添加公钥
              </Button>
            }
          >
            <Table<SSHAuthorizedKey>
              rowKey="id"
              size="small"
              loading={loading}
              dataSource={status?.authorized_keys ?? []}
              pagination={false}
              locale={{ emptyText: '未发现已配置 SSH 公钥（关闭密码登录前请先添加至少一把公钥）' }}
              columns={[
                { title: '算法', dataIndex: 'key_type', width: 120, render: (t: string) => <Tag>{t}</Tag> },
                { title: '指纹 / 备注', key: 'fp', render: (_, k) => <span className="oh-mono" style={{ fontSize: 12 }}>{k.comment || k.fingerprint}</span> },
                {
                  title: '操作',
                  key: 'a',
                  width: 72,
                  render: (_, k) => (
                    <Popconfirm
                      title="移除此 SSH 公钥？"
                      onConfirm={async () => {
                        await wave5Api.deleteSSHKey(serverId, k.id)
                        message.success('已移除公钥')
                        void load()
                      }}
                    >
                      <Button size="small" type="text" danger icon={<DeleteOutlined />} />
                    </Popconfirm>
                  ),
                },
              ]}
            />
          </Card>
        </Col>
      </Row>

      <Card size="small" title={`近期 SSH 登录审计日志 (${status?.recent_logins?.length ?? 0})`}>
        <Table<SSHLoginEvent>
          rowKey={(r, i) => `${r.timestamp}-${r.ip}-${i}`}
          size="small"
          dataSource={status?.recent_logins ?? []}
          pagination={{ pageSize: 10, hideOnSinglePage: true }}
          locale={{ emptyText: '暂无登录审计记录' }}
          columns={[
            { title: '时间', dataIndex: 'timestamp', width: 165, render: (t: string) => <span className="oh-mono oh-tabular">{t}</span> },
            { title: '用户', dataIndex: 'user', width: 110, render: (u: string) => <span className="oh-mono">{u}</span> },
            { title: '来源 IP', dataIndex: 'ip', width: 150, render: (ip: string) => <span className="oh-mono">{ip}</span> },
            {
              title: '结果',
              dataIndex: 'status',
              width: 110,
              render: (st: string) => <StatusPill tone={st === 'success' || st === 'accepted' ? 'ok' : 'err'} label={st} />,
            },
            { title: '原始摘要', dataIndex: 'raw', ellipsis: true, render: (r: string) => <span className="oh-mono" style={{ fontSize: 11.5 }}>{r}</span> },
          ]}
        />
      </Card>

      <Modal open={keyModal} title="添加 SSH 公钥到 authorized_keys" onCancel={() => setKeyModal(false)} onOk={() => void handleAddKey()} okText="写入公钥" destroyOnHidden>
        <Form form={keyForm} layout="vertical">
          <Form.Item name="public_key" label="公钥内容 (ssh-ed25519 / ssh-rsa)" rules={[{ required: true }]}>
            <Input.TextArea rows={4} className="oh-mono" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..." />
          </Form.Item>
        </Form>
      </Modal>

      <DangerConfirmModal
        open={lockoutWarnOpen}
        title="高危防误锁警告：关闭 SSH 密码登录"
        impact="当前主机未检测到任何已授权 SSH 公钥！此时关闭 PasswordAuthentication 可能导致无法通过 SSH 登录宿主机。建议先添加公钥后再关闭。"
        confirmTarget="DISABLE-SSH-PASSWORD"
        okText="已知风险，仍强制应用"
        onCancel={() => {
          setLockoutWarnOpen(false)
          setPendingValues(null)
        }}
        onConfirm={async () => {
          if (pendingValues) await applyUpdate(pendingValues)
        }}
      />
    </Flex>
  )
}

export function Fail2banTab({ serverId, online }: { serverId?: string; online?: boolean }) {
  const actions = useRequestScope(serverId)
  const { message } = App.useApp()
  const [data, setData] = useState<Fail2banStatus | null>(null)
  const [loading, setLoading] = useState(false)
  const [banOpen, setBanOpen] = useState(false)
  const [banForm] = Form.useForm()
  const [jailOpen, setJailOpen] = useState<string | null>(null)
  const [jailForm] = Form.useForm()

  const load = useCallback(async () => {
    if (!serverId || !online) return
    setLoading(true)
    try {
      setData(await wave5Api.getFail2ban(serverId))
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [serverId, online, message])

  useEffect(() => {
    void load()
  }, [load])

  if (!serverId) return <Empty description="请先在右上角选择目标主机" />
  if (!online) return <IncidentBanner severity="warning" dismissible={false} title="目标主机离线，无法查询 Fail2ban 状态。" />

  return (
    <Flex vertical gap={14}>
      <Flex justify="space-between" align="center" wrap gap={8}>
        <StatusPill
          tone={data?.installed && data.running ? 'ok' : 'warn'}
          label={data?.installed ? (data.running ? 'Fail2ban 运行中' : 'Fail2ban 未启动') : '未安装 Fail2ban'}
        />
        <Space>
          <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>刷新</Button>
          <Button size="small" danger icon={<StopOutlined />} disabled={!data?.running} onClick={() => setBanOpen(true)}>
            手动封禁 IP
          </Button>
        </Space>
      </Flex>

      <Table
        rowKey="name"
        size="small"
        loading={loading}
        dataSource={data?.jails ?? []}
        pagination={false}
        locale={{ emptyText: '暂无启用的 Fail2ban Jail' }}
        columns={[
          { title: 'Jail 名称', dataIndex: 'name', render: (n: string) => <strong className="oh-mono">{n}</strong> },
          { title: '当前封禁', dataIndex: 'currently_banned', width: 96, render: (n: number) => <StatusPill tone={n > 0 ? 'warn' : 'ok'} label={`${n}`} mono /> },
          { title: '累计封禁', dataIndex: 'total_banned', width: 96, render: (n: number) => <span className="oh-tabular">{n}</span> },
          { title: '最大重试 / 封禁时长', key: 'cfg', render: (_, j) => <span className="oh-mono oh-tabular">{j.maxretry} 次 / {j.bantime}s</span> },
          {
            title: '已封禁 IP 列表（点击一键解封）',
            key: 'ips',
            render: (_, j) =>
              (j.banned_ips ?? []).length === 0 ? (
                <Typography.Text type="secondary">无</Typography.Text>
              ) : (
                <Space wrap size={4}>
                  {j.banned_ips.map((ip) => (
                    <Popconfirm
                      key={ip}
                      title={`确认在 ${j.name} 中解封 ${ip}？`}
                      onConfirm={async () => {
                        await wave5Api.unbanFail2banIP(serverId, j.name, ip)
                        message.success(`已解封 ${ip}`)
                        void load()
                      }}
                    >
                      <Tag color="red" style={{ cursor: 'pointer' }} className="oh-mono">
                        {ip} ×
                      </Tag>
                    </Popconfirm>
                  ))}
                </Space>
              ),
          },
          {
            title: '操作',
            key: 'act',
            width: 90,
            render: (_, j) => (
              <Button
                size="small"
                onClick={() => {
                  setJailOpen(j.name)
                  jailForm.setFieldsValue({
                    enabled: j.enabled,
                    maxretry: j.maxretry || 5,
                    bantime: j.bantime || 600,
                    findtime: j.findtime || 600,
                  })
                }}
              >
                配置
              </Button>
            ),
          },
        ]}
      />

      <Modal
        open={banOpen}
        title="手动封禁攻击来源 IP"
        onCancel={() => setBanOpen(false)}
        onOk={async () => {
          const lease = actions.begin()
          const v = await banForm.validateFields()
          if (!lease.current()) return
          await wave5Api.banFail2banIP(serverId, v.jail, v.ip)
          message.success(`已封禁 ${v.ip}`)
          setBanOpen(false)
          banForm.resetFields()
          void load()
        }}
        okText="确认封禁"
        okButtonProps={{ danger: true }}
        destroyOnHidden
      >
        <Form form={banForm} layout="vertical" initialValues={{ jail: data?.jails?.[0]?.name || 'sshd' }}>
          <Form.Item name="jail" label="目标 Jail" rules={[{ required: true }]}>
            <Input className="oh-mono" />
          </Form.Item>
          <Form.Item name="ip" label="封禁 IP" rules={[{ required: true }]}>
            <Input className="oh-mono" placeholder="203.0.113.10" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={jailOpen !== null}
        title={`编辑 Fail2ban Jail · ${jailOpen ?? ''}`}
        onCancel={() => setJailOpen(null)}
        onOk={async () => {
          if (!jailOpen) return
          const lease = actions.begin()
          const v = await jailForm.validateFields()
          if (!lease.current()) return
          await wave5Api.updateFail2banJail(serverId, jailOpen, v)
          message.success(`已更新 Jail ${jailOpen}`)
          setJailOpen(null)
          void load()
        }}
        okText="保存配置"
        destroyOnHidden
      >
        <Form form={jailForm} layout="vertical">
          <Form.Item name="enabled" label="启用 Jail" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Flex gap={12}>
            <Form.Item name="maxretry" label="最大失败次数" style={{ flex: 1 }}>
              <InputNumber min={1} max={100} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="findtime" label="检测窗口 (s)" style={{ flex: 1 }}>
              <InputNumber min={60} max={86400} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="bantime" label="封禁时长 (s)" style={{ flex: 1 }}>
              <InputNumber min={60} max={604800} style={{ width: '100%' }} />
            </Form.Item>
          </Flex>
        </Form>
      </Modal>
    </Flex>
  )
}

export function WAFTamperTab(_props: { sites?: Site[]; servers?: Server[]; scopeServerId?: string }) {
  return (
    <EEFeaturePreview
      title="企业版 Nginx WAF 与核心目录防篡改"
      subtitle="面向生产业务提供应用层攻击拦截、CC 频率限制与核心代码目录实时防篡改守护。"
      cards={[
        { title: 'OWASP 规则集与 CC 防护', description: '一键防御 SQL 注入、XSS、目录穿越与恶意爬虫高频请求。' },
        { title: '网站目录实时防篡改', description: '锁定 /www/wwwroot 关键代码文件，SHA-256 异常漂移秒级告警。' },
        { title: '攻击事件溯源与下发', description: '将规则直接下发至目标站点 Nginx 并自动执行 nginx -t 校验重载。' },
      ]}
    />
  )
}

export function CISBaselineTab(_props: { servers?: Server[]; defaultServerId?: string; serverId?: string }) {
  return (
    <EEFeaturePreview
      title="CIS Linux Benchmark & 等保 2.0 安全基线体检"
      subtitle="内置只读安全探针定期巡检弱口令、高危监听端口、异常 SUID / Crontab 与高危未修复补丁，量化健康分并直达一键加固。"
      cards={[
        { title: '量化评分与风险分级', description: '0–100 综合安全分与高/中/低危风险清单，追踪修复前后得分趋势。' },
        { title: '一键直达加固指引', description: '每个待整改项附带完整核查证据与标准化修复命令。' },
        { title: '等保 2.0 / CIS L1 双基线', description: '覆盖 SSH 配置、内核参数、权限掩码、日志审计与防火墙基线。' },
      ]}
    />
  )
}
