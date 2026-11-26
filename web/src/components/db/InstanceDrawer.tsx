import { useCallback, useEffect, useRef, useState } from 'react'
import {
  App,
  Button,
  Descriptions,
  Drawer,
  Flex,
  Form,
  Input,
  Modal,
  Popconfirm,
  Progress,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import { CloudUploadOutlined, DeleteOutlined, KeyOutlined, PlusOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons'

import {
  backupApi,
  dbApi,
  formatBytes,
  formatUptime,
  importSQL,
  type BackupStorage,
  type DBDatabase,
  type DBInstance,
  type DBUser,
} from '../../api'
import { DB_LABEL } from './AddInstanceModal'
import { DBMetricsAndTuningTab, RedisBrowserTab, SQLConsoleTab } from './DatabaseWorkbenchTabs'
import { wave5Api } from '../../services/wave5Api'

function randomPassword(n = 16) {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => chars[b % chars.length]).join('')
}

const pwRule = {
  pattern: /^[A-Za-z0-9!@#%^&*()_+=.,:;?~-]{8,128}$/,
  message: '8-128 位，可用字母、数字和 !@#%^&*()_+=.,:;?~-',
}
const nameRule = { pattern: /^[A-Za-z0-9_]{1,64}$/, message: '只能包含字母、数字和下划线' }

/** Manage databases and users of one instance. */
export default function InstanceDrawer({ inst, onClose }: { inst: DBInstance | null; onClose: () => void }) {
  const { message, modal } = App.useApp()
  const [dbs, setDbs] = useState<DBDatabase[] | null>(null)
  const [users, setUsers] = useState<DBUser[] | null>(null)
  const [info, setInfo] = useState<Record<string, string> | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [storages, setStorages] = useState<BackupStorage[]>([])
  const [creating, setCreating] = useState(false)
  const [creatingUser, setCreatingUser] = useState(false)
  const [importing, setImporting] = useState<{ db: string; percent: number } | null>(null)
  const [form] = Form.useForm()
  const [userForm] = Form.useForm()
  const fileInput = useRef<HTMLInputElement>(null)
  const importTarget = useRef('')

  const load = useCallback(async () => {
    if (!inst) return
    setErr(null)
    try {
      const [d, i] = await Promise.all([dbApi.databases(inst.id), dbApi.info(inst.id)])
      setDbs(d)
      setInfo(i)
      if (inst.type !== 'redis') setUsers(await dbApi.users(inst.id))
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [inst])

  useEffect(() => {
    setDbs(null)
    setUsers(null)
    setInfo(null)
    load()
    backupApi.storages().then(setStorages)
  }, [load])

  if (!inst) return null
  const sql = inst.type !== 'redis'

  const createDb = async () => {
    const v = await form.validateFields()
    try {
      await dbApi.createDatabase(inst.id, v.name, v.user ?? '', v.password ?? '')
      message.success('已创建')
      setCreating(false)
      form.resetFields()
      load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const createUser = async () => {
    const v = await userForm.validateFields()
    try {
      await wave5Api.createDBUser(inst.id, {
        user: v.username,
        password: v.password,
        host: v.host || undefined,
        database: v.database || undefined,
        roles: v.role ? [v.role] : undefined,
      })
      message.success(`已创建用户 ${v.username}`)
      setCreatingUser(false)
      userForm.resetFields()
      load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const backupNow = (db: string) => {
    let storageId = storages[0]?.id
    modal.confirm({
      title: `备份 ${db || '全部数据'}`,
      icon: null,
      content: (
        <Space orientation="vertical" style={{ width: '100%' }}>
          <span>保存到：</span>
          <Select
            style={{ width: '100%' }}
            defaultValue={storageId}
            onChange={(v) => (storageId = v)}
            options={storages.map((s) => ({ value: s.id, label: s.name }))}
          />
          <Typography.Text type="secondary">备份在后台进行，可在「备份 → 备份记录」中查看进度和下载。</Typography.Text>
        </Space>
      ),
      okText: '开始备份',
      onOk: async () => {
        try {
          await dbApi.backup(inst.id, db, storageId!)
          message.success('备份已开始')
        } catch (e) {
          message.error((e as Error).message)
        }
      },
    })
  }

  const startImport = (db: string) => {
    importTarget.current = db
    fileInput.current?.click()
  }

  const doImport = (file: File) => {
    const db = importTarget.current
    modal.confirm({
      title: `导入到 ${db}？`,
      content: `将执行 ${file.name}（${formatBytes(file.size)}）中的 SQL。如果其中包含 DROP / CREATE 语句，可能覆盖现有数据。`,
      okText: '导入',
      onOk: async () => {
        setImporting({ db, percent: 0 })
        try {
          await importSQL(inst.id, db, file, (percent) => setImporting({ db, percent }))
          message.success('导入完成')
          load()
        } catch (e) {
          modal.error({ title: '导入失败', content: <pre style={{ whiteSpace: 'pre-wrap' }}>{(e as Error).message}</pre> })
        } finally {
          setImporting(null)
        }
      },
    })
  }

  const changePassword = (u: DBUser) => {
    let pw = randomPassword()
    modal.confirm({
      title: `修改 ${u.name}${u.host ? `@${u.host}` : ''} 的密码`,
      icon: null,
      content: (
        <Input.Password defaultValue={pw} onChange={(e) => (pw = e.target.value)} visibilityToggle />
      ),
      okText: '修改',
      onOk: async () => {
        try {
          await dbApi.setPassword(inst.id, u.name, u.host ?? '', pw)
          message.success('密码已修改')
        } catch (e) {
          message.error((e as Error).message)
          throw e
        }
      },
    })
  }

  const dbColumns = [
    {
      title: inst.type === 'redis' ? '库' : '数据库',
      dataIndex: 'name',
      render: (n: string, d: DBDatabase) => (
        <Space>
          <b>{n}</b>
          {d.system && <Tag>系统</Tag>}
        </Space>
      ),
    },
    inst.type === 'redis'
      ? { title: 'Key 数量', dataIndex: 'keys' }
      : { title: '大小', dataIndex: 'size', render: (n: number) => formatBytes(n) },
    ...(sql
      ? [
          {
            title: '操作',
            key: 'a',
            width: 200,
            render: (_: unknown, d: DBDatabase) =>
              d.system ? null : (
                <Space size={0}>
                  <Tooltip title="立即备份">
                    <Button type="text" icon={<SaveOutlined />} onClick={() => backupNow(d.name)} />
                  </Tooltip>
                  <Tooltip title="导入 .sql / .sql.gz">
                    <Button type="text" icon={<CloudUploadOutlined />} onClick={() => startImport(d.name)} />
                  </Tooltip>
                  <Popconfirm
                    title={`删除数据库 ${d.name}？`}
                    description="数据将永久删除，建议先备份。"
                    okText="删除"
                    okButtonProps={{ danger: true }}
                    onConfirm={async () => {
                      try {
                        await dbApi.dropDatabase(inst.id, d.name)
                        message.success('已删除')
                        load()
                      } catch (e) {
                        message.error((e as Error).message)
                      }
                    }}
                  >
                    <Button type="text" danger icon={<DeleteOutlined />} />
                  </Popconfirm>
                </Space>
              ),
          },
        ]
      : []),
  ]

  return (
    <Drawer
      open
      width={860}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      onClose={onClose}
      title={
        <Space>
          <Tag color="blue">{DB_LABEL[inst.type]}</Tag>
          {inst.name}
          <Typography.Text type="secondary">{inst.server_name}</Typography.Text>
        </Space>
      }
      extra={<Button icon={<ReloadOutlined />} onClick={load} />}
    >
      {err && <Typography.Paragraph type="danger">{err}</Typography.Paragraph>}
      <Descriptions
        size="small"
        column={3}
        style={{ marginBottom: 16 }}
        items={[
          { key: 'v', label: '版本', children: inst.version },
          {
            key: 'c',
            label: '连接',
            children: inst.mode === 'container' ? `容器 ${inst.container}` : `${inst.host}:${inst.port}`,
          },
          ...(inst.type === 'redis' && info
            ? [
                { key: 'm', label: '内存', children: info.used_memory_human },
                { key: 'cl', label: '连接数', children: info.connected_clients },
                { key: 'u', label: '运行时间', children: formatUptime(Number(info.uptime_in_seconds)) },
                { key: 'a', label: 'AOF', children: info.aof_enabled === '1' ? '开启' : '关闭' },
              ]
            : [{ key: 'u', label: '管理员', children: inst.username }]),
        ]}
      />
      {importing && (
        <Flex gap={8} align="center" style={{ marginBottom: 12 }}>
          <span>导入 {importing.db}：</span>
          <Progress percent={importing.percent} style={{ flex: 1, margin: 0 }} status="active" />
          {importing.percent === 100 && <Typography.Text type="secondary">执行 SQL 中…</Typography.Text>}
        </Flex>
      )}
      <Tabs
        items={[
          {
            key: 'db',
            label: inst.type === 'redis' ? '数据' : '数据库',
            children: (
              <Flex vertical gap={12}>
                <Flex gap={8}>
                  {sql && (
                    <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreating(true)}>
                      新建数据库
                    </Button>
                  )}
                  <Button icon={<SaveOutlined />} onClick={() => backupNow('')}>
                    {sql ? '备份全部数据库' : '立即备份（RDB 快照）'}
                  </Button>
                </Flex>
                <Table rowKey="name" size="small" loading={dbs === null && !err} dataSource={dbs ?? []} pagination={false} columns={dbColumns} />
              </Flex>
            ),
          },
          ...(sql
            ? [
                {
                  key: 'users',
                  label: '用户',
                  children: (
                    <Flex vertical gap={10}>
                      <Flex justify="end">
                        <Button type="primary" size="small" icon={<PlusOutlined />} onClick={() => setCreatingUser(true)}>
                          新建用户
                        </Button>
                      </Flex>
                      <Table
                        rowKey={(u: DBUser) => `${u.name}@${u.host ?? ''}`}
                        size="small"
                        loading={users === null && !err}
                        dataSource={users ?? []}
                        pagination={false}
                        columns={[
                          {
                            title: '用户',
                            key: 'n',
                            render: (_: unknown, u: DBUser) => (
                              <Space>
                                <b>{u.name}</b>
                                {u.host && <Typography.Text type="secondary">@{u.host}</Typography.Text>}
                                {u.system && <Tag>{u.name === inst.username ? '管理员' : '系统'}</Tag>}
                              </Space>
                            ),
                          },
                          {
                            title: '操作',
                            key: 'a',
                            width: 160,
                            render: (_: unknown, u: DBUser) =>
                              u.name.startsWith('mysql.') ? null : (
                                <Space size={0}>
                                  <Tooltip title="修改密码">
                                    <Button type="text" icon={<KeyOutlined />} onClick={() => changePassword(u)} />
                                  </Tooltip>
                                  {!u.system && (
                                    <Popconfirm
                                      title={`删除用户 ${u.name}？`}
                                      okText="删除"
                                      okButtonProps={{ danger: true }}
                                      onConfirm={async () => {
                                        try {
                                          await dbApi.dropUser(inst.id, u.name, u.host)
                                          message.success('已删除')
                                          load()
                                        } catch (e) {
                                          message.error((e as Error).message)
                                        }
                                      }}
                                    >
                                      <Button type="text" danger icon={<DeleteOutlined />} />
                                    </Popconfirm>
                                  )}
                                </Space>
                              ),
                          },
                        ]}
                      />
                    </Flex>
                  ),
                },
              ]
            : []),
          ...(inst.type === 'mysql' || inst.type === 'postgres'
            ? [
                {
                  key: 'sql',
                  label: '在线 SQL 控制台',
                  children: <SQLConsoleTab inst={inst} dbs={dbs ?? []} />,
                },
              ]
            : []),
          ...(inst.type === 'redis'
            ? [
                {
                  key: 'redis-keys',
                  label: 'Redis Key 浏览器',
                  children: <RedisBrowserTab inst={inst} />,
                },
              ]
            : []),
          {
            key: 'metrics',
            label: '性能监控、慢日志与调优',
            children: <DBMetricsAndTuningTab inst={inst} />,
          },
        ]}
      />
      <input
        ref={fileInput}
        type="file"
        accept=".sql,.gz"
        hidden
        onChange={(e) => {
          const f = e.target.files?.[0]
          if (f) doImport(f)
          e.target.value = ''
        }}
      />
      <Modal open={creating} title="新建数据库" onCancel={() => setCreating(false)} onOk={createDb} okText="创建" destroyOnHidden>
        <Form form={form} layout="vertical" preserve={false} initialValues={{ password: randomPassword() }}>
          <Form.Item name="name" label="数据库名" rules={[{ required: true, message: '请输入数据库名' }, nameRule]}>
            <Input />
          </Form.Item>
          <Form.Item
            name="user"
            label="同时创建用户（可选）"
            extra={inst.type === 'mysql' ? '该用户拥有这个数据库的全部权限，可从任意地址连接' : '该用户是这个数据库的所有者'}
            rules={[nameRule]}
          >
            <Input placeholder="留空则不创建用户" />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(a, b) => a.user !== b.user}>
            {({ getFieldValue }) =>
              getFieldValue('user') ? (
                <Form.Item name="password" label="用户密码" rules={[{ required: true }, pwRule]}>
                  <Input.Password visibilityToggle />
                </Form.Item>
              ) : null
            }
          </Form.Item>
        </Form>
      </Modal>
      <Modal
        open={creatingUser}
        title={`新建 ${DB_LABEL[inst.type]} 用户`}
        onCancel={() => setCreatingUser(false)}
        onOk={createUser}
        okText="创建"
        destroyOnHidden
      >
        <Form
          form={userForm}
          layout="vertical"
          preserve={false}
          initialValues={{ password: randomPassword(), host: '%', role: inst.type === 'mongodb' ? 'readWrite' : '' }}
        >
          <Form.Item name="username" label="用户名" rules={[{ required: true, message: '请输入用户名' }, nameRule]}>
            <Input />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true }, pwRule]}>
            <Input.Password visibilityToggle />
          </Form.Item>
          {inst.type === 'mysql' && (
            <Form.Item name="host" label="允许连接来源 (Host)">
              <Input className="oh-mono" placeholder="%" />
            </Form.Item>
          )}
          <Form.Item name="database" label="授权数据库（可选）">
            <Select allowClear options={(dbs ?? []).filter((d) => !d.system).map((d) => ({ value: d.name, label: d.name }))} />
          </Form.Item>
          {inst.type === 'mongodb' && (
            <Form.Item name="role" label="MongoDB 角色">
              <Select
                options={[
                  { value: 'readWrite', label: 'readWrite' },
                  { value: 'read', label: 'read' },
                  { value: 'dbAdmin', label: 'dbAdmin' },
                ]}
              />
            </Form.Item>
          )}
        </Form>
      </Modal>
    </Drawer>
  )
}
