import { useRequestScope } from '../../hooks/useRequestScope'
import { useEffect, useMemo, useState } from 'react'
import { App, Flex, Form, Input, InputNumber, Modal, Radio, Segmented, Select, Space, Switch, Tag, TimePicker } from 'antd'
import { ClockCircleOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'

import {
  api,
  backupApi,
  dbApi,
  type BackupJob,
  type BackupJobInput,
  type BackupKind,
  type BackupStorage,
  type DBDatabase,
  type DBInstance,
  type Server,
} from '../../api'
import { wave2Api, type CronPreviewResponse } from '../../services/wave2Api'
import FieldHint from '../common/FieldHint'
import StatusPill from '../common/StatusPill'

const KINDS: { value: BackupKind; label: string }[] = [
  { value: 'mysql', label: 'MySQL' },
  { value: 'postgres', label: 'PostgreSQL' },
  { value: 'redis', label: 'Redis' },
  { value: 'dir', label: '目录 / 网站' },
]

interface Props {
  scopeServerId?: string
  open: boolean
  job: BackupJob | null
  storages: BackupStorage[]
  onClose: (saved: boolean) => void
}

export default function JobFormModal({ open, job, storages, onClose, scopeServerId = 'all' }: Props) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [servers, setServers] = useState<Server[]>([])
  const [instances, setInstances] = useState<DBInstance[]>([])
  const [dbs, setDbs] = useState<DBDatabase[]>([])
  const [saving, setSaving] = useState(false)
  const [schedMode, setSchedMode] = useState<'preset' | 'cron'>('preset')
  const [cronPreview, setCronPreview] = useState<CronPreviewResponse | null>(null)
  const [cronErr, setCronErr] = useState<string | null>(null)

  const serverId: string | undefined = Form.useWatch('server_id', form)
  const actions = useRequestScope(`${open}:${scopeServerId}`)
  const kind: BackupKind = Form.useWatch('kind', form) ?? 'mysql'
  const instanceId: number | undefined = Form.useWatch(['source', 'instance_id'], form)
  const schedKind: string = Form.useWatch(['schedule', 'kind'], form) ?? 'daily'
  const watchedCron: string = Form.useWatch('cron_expr', form) ?? ''

  useEffect(() => {
    if (!open) return
    api.listServers().then(setServers)
    dbApi.instances().then(setInstances)
    form.resetFields()
    if (job) {
      const hasCron = Boolean(job.cron_expr && job.cron_expr.trim())
      setSchedMode(hasCron ? 'cron' : 'preset')
      form.setFieldsValue({
        ...job,
        cron_expr: job.cron_expr || '0 3 * * *',
        time: dayjs().hour(job.schedule.hour).minute(job.schedule.minute),
      })
    } else {
      setSchedMode('preset')
      form.setFieldsValue({
        server_id: scopeServerId === 'all' ? undefined : scopeServerId,
        kind: 'mysql',
        storage_id: storages[0]?.id,
        schedule: { kind: 'daily', every: 6, weekday: 0 },
        cron_expr: '0 3 * * *',
        time: dayjs().hour(3).minute(0),
        keep: 7,
        enabled: true,
        source: { database: '' },
      })
    }
  }, [open, job, storages, form, scopeServerId])

  useEffect(() => {
    if (!open || schedMode !== 'cron') {
      setCronPreview(null)
      setCronErr(null)
      return
    }
    const expr = (watchedCron || '').trim()
    if (!expr) {
      setCronPreview(null)
      setCronErr(null)
      return
    }
    const ctrl = new AbortController()
    const timer = window.setTimeout(() => {
      void wave2Api
        .previewCron(expr, 'Asia/Shanghai', 5, ctrl.signal)
        .then((res) => {
          setCronPreview(res)
          setCronErr(res.valid ? null : '无效的 5 字段 Cron 表达式')
        })
        .catch((e: Error) => {
          if (ctrl.signal.aborted) return
          setCronPreview(null)
          setCronErr(e.message || 'Cron 表达式校验失败')
        })
    }, 260)
    return () => {
      window.clearTimeout(timer)
      ctrl.abort()
    }
  }, [open, schedMode, watchedCron])

  const insts = useMemo(
    () => instances.filter((i) => i.server_id === serverId && i.type === kind),
    [instances, serverId, kind],
  )

  useEffect(() => {
    setDbs([])
    if (!instanceId || kind === 'redis' || kind === 'dir') return
    let current = true
    dbApi
      .databases(instanceId)
      .then((d) => { if (current) setDbs(d.filter((x) => !x.system)) })
      .catch(() => {})
    return () => { current = false }
  }, [instanceId, kind, serverId])

  const submit = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current() || (scopeServerId !== 'all' && v.server_id !== scopeServerId)) return
    const t = (v.time as dayjs.Dayjs | undefined) ?? dayjs().hour(3).minute(0)
    const input: BackupJobInput = {
      name: v.name ?? '',
      server_id: v.server_id,
      kind: v.kind,
      source: v.source ?? {},
      storage_id: v.storage_id,
      schedule: { ...(v.schedule ?? { kind: 'daily' }), hour: t.hour(), minute: t.minute() },
      cron_expr: schedMode === 'cron' ? String(v.cron_expr ?? '').trim() : '',
      keep: v.keep,
      enabled: v.enabled,
    }
    setSaving(true)
    try {
      if (job) await backupApi.updateJob(job.id, input)
      else await backupApi.createJob(input)
      message.success('已保存')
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
      title={job ? '编辑备份任务' : '新建备份任务'}
      onCancel={() => onClose(false)}
      onOk={submit}
      confirmLoading={saving}
      okText="保存"
      width={640}
      destroyOnHidden
    >
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item name="server_id" label="服务器" rules={[{ required: true, message: '请选择服务器' }]}>
          <Select options={servers.filter(s => scopeServerId === 'all' || s.id === scopeServerId).map((s) => ({ value: s.id, label: s.name }))} placeholder="选择服务器" />
        </Form.Item>
        <Form.Item name="kind" label="备份内容">
          <Radio.Group optionType="button" options={KINDS} onChange={() => form.setFieldValue(['source', 'instance_id'], undefined)} />
        </Form.Item>
        {kind === 'dir' ? (
          <Form.Item
            name={['source', 'path']}
            label="目录"
            extra="打包为 .tar.gz，例如网站目录 /opt/opshub/www/example.com"
            rules={[{ required: true, message: '请填写目录' }, { pattern: /^\/.+/, message: '必须是绝对路径' }]}
          >
            <Input placeholder="/var/www/example.com" />
          </Form.Item>
        ) : (
          <>
            <Form.Item name={['source', 'instance_id']} label="数据库实例" rules={[{ required: true, message: '请选择实例' }]}>
              <Select
                placeholder={serverId ? '选择实例' : '先选择服务器'}
                options={insts.map((i) => ({ value: i.id, label: `${i.name}（${i.version}）` }))}
                notFoundContent="该服务器上还没有添加这类数据库，请先在「数据库」页面添加"
              />
            </Form.Item>
            {kind !== 'redis' && (
              <Form.Item name={['source', 'database']} label="数据库">
                <Select
                  options={[{ value: '', label: '全部数据库' }, ...dbs.map((d) => ({ value: d.name, label: d.name }))]}
                />
              </Form.Item>
            )}
          </>
        )}
        <Form.Item name="storage_id" label="保存到" rules={[{ required: true }]}>
          <Select options={storages.map((s) => ({ value: s.id, label: s.name }))} />
        </Form.Item>

        <div style={{ marginBottom: 12 }}>
          <Segmented
            size="small"
            value={schedMode}
            onChange={(m) => setSchedMode(m as 'preset' | 'cron')}
            options={[
              { value: 'preset', label: '快捷周期' },
              { value: 'cron', label: '自定义 5 字段 Cron' },
            ]}
          />
        </div>

        {schedMode === 'preset' ? (
          <Space wrap align="start">
            <Form.Item name={['schedule', 'kind']} label="执行周期">
              <Select
                style={{ width: 120 }}
                options={[
                  { value: 'hourly', label: '每隔几小时' },
                  { value: 'daily', label: '每天' },
                  { value: 'weekly', label: '每周' },
                ]}
              />
            </Form.Item>
            {schedKind === 'hourly' && (
              <Form.Item name={['schedule', 'every']} label="间隔（小时）">
                <InputNumber min={1} max={24} />
              </Form.Item>
            )}
            {schedKind === 'weekly' && (
              <Form.Item name={['schedule', 'weekday']} label="星期">
                <Select
                  style={{ width: 100 }}
                  options={['周日', '周一', '周二', '周三', '周四', '周五', '周六'].map((l, i) => ({ value: i, label: l }))}
                />
              </Form.Item>
            )}
            <Form.Item name="time" label={schedKind === 'hourly' ? '分钟' : '时间'}>
              <TimePicker format={schedKind === 'hourly' ? 'mm' : 'HH:mm'} allowClear={false} />
            </Form.Item>
            <Form.Item name="keep" label="保留份数">
              <InputNumber min={1} max={1000} />
            </Form.Item>
          </Space>
        ) : (
          <Flex vertical gap={8} style={{ marginBottom: 12 }}>
            <Flex gap={12} align="start" wrap="wrap">
              <Form.Item
                name="cron_expr"
                label="5 字段 Cron 表达式（分 时 日 月 周）"
                style={{ flex: 1, minWidth: 240, marginBottom: 4 }}
                rules={[{ required: true, message: '请输入 5 字段 Cron 表达式' }]}
              >
                <Input className="oh-mono" placeholder="0 3 * * *" />
              </Form.Item>
              <Form.Item name="keep" label="保留份数" style={{ width: 120, marginBottom: 4 }}>
                <InputNumber min={1} max={1000} style={{ width: '100%' }} />
              </Form.Item>
            </Flex>
            {(cronPreview || cronErr) && (
              <div
                style={{
                  padding: '8px 10px',
                  borderRadius: 6,
                  border: '1px solid var(--oh-border)',
                  background: 'var(--oh-bg-elevated)',
                }}
              >
                {cronErr ? (
                  <StatusPill tone="err" label={cronErr} />
                ) : (
                  <Flex vertical gap={4}>
                    <Flex align="center" gap={6}>
                      <ClockCircleOutlined style={{ color: 'var(--oh-brand)' }} />
                      <strong style={{ fontSize: 12.5 }}>{cronPreview?.description}</strong>
                    </Flex>
                    <Flex gap={4} wrap="wrap">
                      {(cronPreview?.next_runs ?? []).map((ts) => (
                        <Tag key={ts} style={{ marginInlineEnd: 0 }}>
                          <span className="oh-mono oh-tabular" style={{ fontSize: 11 }}>{ts}</span>
                        </Tag>
                      ))}
                    </Flex>
                  </Flex>
                )}
              </div>
            )}
          </Flex>
        )}

        <Form.Item name="name" label="任务名称（可选）">
          <Input placeholder="留空则自动生成" />
        </Form.Item>
        <Form.Item name="enabled" label="启用" valuePropName="checked">
          <Switch />
        </Form.Item>
        <FieldHint>超过保留份数时，最旧的备份文件会被自动删除；备份产物自动计算 SHA-256 摘要校验。</FieldHint>
      </Form>
    </Modal>
  )
}
