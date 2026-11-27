import { effectiveServerId } from '../../hostScope.mjs'
import { useRequestScope } from '../../hooks/useRequestScope'
import { useEffect, useLayoutEffect, useState } from 'react'
import { App, Button, Form, Input, InputNumber, Modal, Radio, Select, Space, Table, Tabs, Tag, Typography } from 'antd'

import { api, dbApi, type DBCandidate, type DBType, type Server } from '../../api'
import IncidentBanner from '../common/IncidentBanner'

export const DB_LABEL: Record<DBType, string> = {
  mysql: 'MySQL',
  postgres: 'PostgreSQL',
  redis: 'Redis',
  mongodb: 'MongoDB',
}
const DEFAULT_PORT: Record<DBType, number> = { mysql: 3306, postgres: 5432, redis: 6379, mongodb: 27017 }
const DEFAULT_USER: Record<DBType, string> = { mysql: 'root', postgres: 'postgres', redis: '', mongodb: 'root' }

/** Register a database: adopt a discovered container, or connect by address. */
export default function AddInstanceModal({ open, onClose, scopeServerId = 'all' }: { scopeServerId?: string; open: boolean; onClose: (added: boolean) => void }) {
  const { message } = App.useApp()
  const [servers, setServers] = useState<Server[]>([])
  const [serverError, setServerError] = useState<string | null>(null)
  const [localServerId, setServerId] = useState<string>()
  const serverId = effectiveServerId(scopeServerId, localServerId)
  const targetServer = servers.find(s => s.id === serverId)
  const targetOnline = Boolean(targetServer?.online) && !serverError
  const actions = useRequestScope(`${open}:${serverId}`)
  const [cands, setCands] = useState<DBCandidate[] | null>(null)
  const [candErr, setCandErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [pwFor, setPwFor] = useState<DBCandidate | null>(null)
  const [manualPw, setManualPw] = useState('')
  const [form] = Form.useForm()
  const type: DBType = Form.useWatch('type', form) ?? 'mysql'

  useLayoutEffect(() => {
    setCands(null); setCandErr(null); setPwFor(null); setManualPw(''); setBusy(null)
    form.resetFields()
    form.setFieldsValue({ type: 'mysql', host: '127.0.0.1', port: 3306, username: 'root' })
  }, [serverId, open, form])

  useEffect(() => {
    if (!open) return
    let current = true
    setServers([])
    setServerError(null)
    api.listServers().then((list) => {
      if (!current) return
      const online = list.filter((s) => s.online)
      setServers(list)
      setServerId((cur) => online.some(s => s.id === cur) ? cur : online[0]?.id)
    }).catch((e: Error) => {
      if (!current) return
      setServers([])
      setServerError(`无法读取主机列表：${e.message}`)
    })
    form.setFieldsValue({ type: 'mysql', host: '127.0.0.1', port: 3306, username: 'root' })
    return () => { current = false }
  }, [open, form])

  useEffect(() => {
    if (!open || !serverId || !targetOnline) return
    let current = true
    setCands(null)
    setCandErr(null)
    dbApi
      .discover(serverId)
      .then(rows => { if (current) setCands(rows) })
      .catch((e: Error) => { if (current) setCandErr(e.message) })
    return () => { current = false }
  }, [open, serverId, targetOnline])

  const adopt = async (c: DBCandidate, password = '') => {
    if (!serverId || !targetOnline || !cands?.includes(c)) return
    const lease = actions.begin()
    if (!lease.current()) return
    setBusy(c.container)
    try {
      await dbApi.create({
        server_id: serverId,
        type: c.type,
        mode: 'container',
        container: c.container,
        username: c.username,
        password,
        from_container: true,
      })
      if (!lease.current()) return
      message.success(`已添加 ${c.container}`)
      setPwFor(null)
      onClose(true)
    } catch (e) {
      if (!lease.current()) return
      const msg = (e as Error).message
      // No password in the container config: ask for it.
      if (!password && !c.has_password) setPwFor(c)
      else message.error(msg)
    } finally {
      if (lease.current()) setBusy(null)
    }
  }

  const addManual = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current() || !serverId || !targetOnline) return
    setBusy('manual')
    try {
      await dbApi.create({ ...v, server_id: serverId, mode: 'host' })
      if (!lease.current()) return
      message.success('已添加')
      onClose(true)
    } catch (e) {
      if (lease.current()) message.error((e as Error).message)
    } finally {
      if (lease.current()) setBusy(null)
    }
  }

  return (
    <Modal open={open} title="添加数据库" onCancel={() => onClose(false)} footer={null} width={760} destroyOnHidden>
      <Space style={{ marginBottom: 12 }}>
        <span>服务器</span>
        <Select
          style={{ width: 260 }}
          value={serverId}
          onChange={setServerId}
          disabled={scopeServerId !== 'all'}
          options={servers.filter(s => scopeServerId === 'all' ? s.online : s.id === scopeServerId).map((s) => ({ value: s.id, label: `${s.name}${s.online ? '' : ' (离线)'}` }))}
        />
      </Space>
      {serverError && <IncidentBanner severity="warning" title={serverError} dismissible={false} />}
      {!serverError && targetServer && !targetOnline && <IncidentBanner severity="warning" title={`${targetServer.name} 已离线，恢复在线后可添加数据库`} dismissible={false} />}
      <Tabs
        items={[
          {
            key: 'discover',
            label: 'Docker 容器（自动发现）',
            children: candErr ? (
              <IncidentBanner severity="warning" title={candErr} dismissible={false} />
            ) : (
              <>
                <Table
                  rowKey="container"
                  size="small"
                  loading={targetOnline && cands === null}
                  dataSource={cands ?? []}
                  pagination={false}
                  locale={{ emptyText: '这台服务器上没有发现 MySQL / PostgreSQL / Redis 容器。可以去应用商店部署一个。' }}
                  columns={[
                    { title: '容器', dataIndex: 'container', render: (c: string) => <b>{c}</b> },
                    { title: '类型', dataIndex: 'type', render: (t: DBType) => <Tag>{DB_LABEL[t]}</Tag> },
                    { title: '镜像', dataIndex: 'image', ellipsis: true },
                    {
                      title: '凭据',
                      key: 'cred',
                      render: (_, c) =>
                        c.has_password ? (
                          <Typography.Text type="success">已自动识别</Typography.Text>
                        ) : (
                          <Typography.Text type="secondary">需手动填写</Typography.Text>
                        ),
                    },
                    {
                      title: '',
                      key: 'a',
                      width: 90,
                      render: (_, c) =>
                        c.managed ? (
                          <Typography.Text type="secondary">已添加</Typography.Text>
                        ) : (
                          <Button
                            size="small"
                            type="primary"
                            disabled={!targetOnline || c.state !== 'running'}
                            loading={busy === c.container}
                            onClick={() => (c.has_password ? adopt(c) : setPwFor(c))}
                          >
                            添加
                          </Button>
                        ),
                    },
                  ]}
                />
                {pwFor && (
                  <Space style={{ marginTop: 12 }}>
                    <span>
                      {pwFor.container} 的{pwFor.type === 'redis' ? '' : ` ${pwFor.username || DEFAULT_USER[pwFor.type]} `}密码：
                    </span>
                    <Input.Password value={manualPw} onChange={(e) => setManualPw(e.target.value)} style={{ width: 220 }} />
                    <Button type="primary" loading={busy === pwFor.container} onClick={() => adopt(pwFor, manualPw)}>
                      连接
                    </Button>
                  </Space>
                )}
              </>
            ),
          },
          {
            key: 'manual',
            label: '按地址连接',
            children: (
              <Form form={form} layout="vertical">
                <Typography.Paragraph type="secondary">
                  用于服务器上直接安装的数据库（非 Docker）。需要该服务器上有对应的命令行客户端（mysql / psql / redis-cli / mongosh）。
                </Typography.Paragraph>
                <Form.Item name="type" label="类型">
                  <Radio.Group
                    optionType="button"
                    options={(['mysql', 'postgres', 'redis', 'mongodb'] as DBType[]).map((t) => ({ value: t, label: DB_LABEL[t] }))}
                    onChange={(e) =>
                      form.setFieldsValue({
                        port: DEFAULT_PORT[e.target.value as DBType],
                        username: DEFAULT_USER[e.target.value as DBType],
                        auth_source: e.target.value === 'mongodb' ? 'admin' : undefined,
                      })
                    }
                  />
                </Form.Item>
                <Space>
                  <Form.Item name="host" label="地址" rules={[{ required: true }]}>
                    <Input style={{ width: 220 }} />
                  </Form.Item>
                  <Form.Item name="port" label="端口" rules={[{ required: true }]}>
                    <InputNumber min={1} max={65535} />
                  </Form.Item>
                </Space>
                {type !== 'redis' && (
                  <Form.Item name="username" label="管理员用户" rules={[{ required: true }]}>
                    <Input style={{ width: 220 }} />
                  </Form.Item>
                )}
                {type === 'mongodb' && (
                  <Form.Item name="auth_source" label="认证库 (authSource)" initialValue="admin">
                    <Input style={{ width: 220 }} placeholder="admin" />
                  </Form.Item>
                )}
                <Form.Item name="password" label="密码">
                  <Input.Password style={{ width: 220 }} />
                </Form.Item>
                <Form.Item name="name" label="显示名称（可选）">
                  <Input style={{ width: 220 }} />
                </Form.Item>
                <Button type="primary" disabled={!targetOnline} loading={busy === 'manual'} onClick={addManual}>
                  测试连接并添加
                </Button>
              </Form>
            ),
          },
        ]}
      />
    </Modal>
  )
}
