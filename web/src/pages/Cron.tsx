import { useRequestScope } from '../hooks/useRequestScope'
import { useCallback, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import {
  App,
  Button,
  Card,
  Col,
  Drawer,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from 'antd'
import {
  ClockCircleOutlined,
  CrownOutlined,
  DeleteOutlined,
  EditOutlined,
  HistoryOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { backupApi, type BackupJob } from '../api'
import CodeMirrorField from '../components/common/CodeMirrorField'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import { FleetCronTab } from '../components/servers/FleetBatchAndAgentDrawers'
import { useHostScope } from '../contexts/HostScopeContext'
import {
  wave2Api,
  type CronExecutionRecord,
  type CronJobRecord,
  type CronPayload,
  type CronPreviewResponse,
  type CronTaskType,
} from '../services/wave2Api'

const TYPE_META: Record<CronTaskType, { label: string; color: string }> = {
  shell: { label: 'Shell 脚本', color: 'blue' },
  url: { label: 'URL 巡检', color: 'cyan' },
  log_rotate: { label: '日志切割', color: 'gold' },
  backup_trigger: { label: '触发备份', color: 'green' },
}

const CRON_PRESETS = [
  { label: '每 5 分钟', expr: '*/5 * * * *' },
  { label: '每小时整点', expr: '0 * * * *' },
  { label: '每天 03:00', expr: '0 3 * * *' },
  { label: '每周日 04:00', expr: '0 4 * * 0' },
]

function summarizePayload(job: CronJobRecord): string {
  const p = job.payload || {}
  if (job.task_type === 'shell') {
    const firstLine = String(p.script ?? '').split('\n').find((l) => l.trim()) || ''
    return firstLine.trim() || 'Shell 脚本'
  }
  if (job.task_type === 'url') {
    return `${String(p.method || 'GET')} ${String(p.url || '')}`
  }
  if (job.task_type === 'log_rotate') {
    return `${String(p.path || '')} (保留 ${String(p.keep ?? 7)} 份)`
  }
  return `备份任务 #${String(p.backup_job_id ?? '')}`
}

export default function CronPage() {
  const { message } = App.useApp()
  const { servers, scopeServerId } = useHostScope()

  const [jobs, setJobs] = useState<CronJobRecord[]>([])
  const [backupJobs, setBackupJobs] = useState<BackupJob[]>([])
  const [loading, setLoading] = useState(true)
  const [typeFilter, setTypeFilter] = useState<'all' | CronTaskType>('all')
  const [query, setQuery] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)

  // Create / Edit Modal
  const [modalOpen, setModalOpen] = useState(false)
  const [editingJob, setEditingJob] = useState<CronJobRecord | null>(null)
  const [saving, setSaving] = useState(false)
  const [form] = Form.useForm()
  const watchedServerId: string | undefined = Form.useWatch('server_id', form)
  const targetServerId = editingJob?.server_id || (scopeServerId !== 'all' ? scopeServerId : watchedServerId)
  const scopedBackupJobs = backupJobs.filter(job => job.server_id === targetServerId)
  const taskType: CronTaskType = Form.useWatch('task_type', form) ?? 'shell'
  const watchedCronExpr: string = Form.useWatch('cron_expr', form) ?? ''
  const watchedTz: string = Form.useWatch('timezone', form) ?? 'Asia/Shanghai'

  // Live Cron Preview
  const [preview, setPreview] = useState<CronPreviewResponse | null>(null)
  const [previewErr, setPreviewErr] = useState<string | null>(null)

  // Executions Drawer
  const [execJob, setExecJob] = useState<CronJobRecord | null>(null)
  const [executions, setExecutions] = useState<CronExecutionRecord[]>([])
  const [execTotal, setExecTotal] = useState(0)
  const [execPage, setExecPage] = useState(1)
  const [execLoading, setExecLoading] = useState(false)
  const [selectedExec, setSelectedExec] = useState<CronExecutionRecord | null>(null)

  // Delete L2
  const [deleteTarget, setDeleteTarget] = useState<CronJobRecord | null>(null)

  const reads = useRequestScope(scopeServerId)
  const actions = useRequestScope(scopeServerId)
  const executionReads = useRequestScope(scopeServerId)
  useLayoutEffect(() => {
    setJobs([]); setModalOpen(false); setEditingJob(null); setExecJob(null)
    setSelectedExec(null); setExecutions([]); setDeleteTarget(null); setSaving(false)
    setBusyId(null); setPreview(null); setPreviewErr(null)
  }, [scopeServerId])

  const serverMap = useMemo(() => new Map(servers.map((s) => [s.id, s])), [servers])

  const load = useCallback(async () => {
    const lease = reads.begin()
    if (!lease.current()) return
    setLoading(true)
    try {
      const [res, bJobs] = await Promise.all([
        wave2Api.listCronJobs({
          server_id: scopeServerId !== 'all' ? scopeServerId : undefined,
          task_type: typeFilter !== 'all' ? typeFilter : undefined,
        }),
        backupApi.jobs().catch(() => []),
      ])
      if (!lease.current()) return
      setJobs(Array.isArray(res.items) ? res.items : [])
      setBackupJobs(Array.isArray(bJobs) ? bJobs : [])
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setLoading(false)
    }
  }, [scopeServerId, typeFilter, reads])

  useEffect(() => {
    void load()
  }, [load])

  // Debounced live /api/cron/preview
  useEffect(() => {
    if (!modalOpen) return
    const expr = (watchedCronExpr || '').trim()
    if (!expr) {
      setPreview(null)
      setPreviewErr(null)
      return
    }
    const ctrl = new AbortController()
    const timer = window.setTimeout(() => {
      void wave2Api
        .previewCron(expr, watchedTz || 'Asia/Shanghai', 5, ctrl.signal)
        .then((res) => {
          if (ctrl.signal.aborted) return
          setPreview(res)
          setPreviewErr(res.valid ? null : '无效的 5 字段 Cron 表达式')
        })
        .catch((e: Error) => {
          if (ctrl.signal.aborted) return
          setPreview(null)
          setPreviewErr(e.message || 'Cron 表达式校验失败')
        })
    }, 260)
    return () => {
      window.clearTimeout(timer)
      ctrl.abort()
    }
  }, [modalOpen, watchedCronExpr, watchedTz])

  const openCreate = () => {
    setEditingJob(null)
    form.resetFields()
    const defaultSrv = scopeServerId !== 'all' ? scopeServerId : servers.find((s) => s.online)?.id ?? servers[0]?.id
    form.setFieldsValue({
      server_id: defaultSrv,
      task_type: 'shell',
      cron_expr: '0 3 * * *',
      timezone: 'Asia/Shanghai',
      timeout_seconds: 300,
      enabled: true,
      script: '#!/usr/bin/env bash\nset -euo pipefail\necho "Cron job running at $(date)"\n',
      work_dir: '/tmp',
      url_method: 'GET',
      expected_status: 200,
      log_keep: 7,
      log_compress: true,
      log_truncate: false,
    })
    setModalOpen(true)
  }

  const openEdit = (job: CronJobRecord) => {
    setEditingJob(job)
    form.resetFields()
    const p = job.payload || {}
    form.setFieldsValue({
      server_id: job.server_id,
      name: job.name,
      task_type: job.task_type,
      cron_expr: job.cron_expr,
      timezone: job.timezone || 'Asia/Shanghai',
      timeout_seconds: job.timeout_seconds || 300,
      enabled: job.enabled,
      description: job.description || '',
      script: String(p.script ?? ''),
      work_dir: String(p.work_dir ?? ''),
      url: String(p.url ?? ''),
      url_method: String(p.method ?? 'GET'),
      url_body: String(p.body ?? ''),
      expected_status: Number(p.expected_status ?? 200),
      log_path: String(p.path ?? ''),
      log_keep: Number(p.keep ?? 7),
      log_compress: p.compress !== false,
      log_truncate: Boolean(p.truncate),
      backup_job_id: p.backup_job_id ? Number(p.backup_job_id) : undefined,
    })
    setModalOpen(true)
  }

  const submitJob = async () => {
    const lease = actions.begin()
    const v = await form.validateFields()
    if (!lease.current() || (scopeServerId !== 'all' && (editingJob?.server_id || v.server_id) !== scopeServerId)) return
    let payload: CronPayload
    if (v.task_type === 'shell') {
      payload = { script: String(v.script ?? ''), work_dir: String(v.work_dir ?? '').trim() || undefined }
    } else if (v.task_type === 'url') {
      payload = {
        url: String(v.url ?? '').trim(),
        method: v.url_method || 'GET',
        body: v.url_body || undefined,
        expected_status: Number(v.expected_status) || 200,
      }
    } else if (v.task_type === 'log_rotate') {
      payload = {
        path: String(v.log_path ?? '').trim(),
        keep: Number(v.log_keep) || 7,
        compress: Boolean(v.log_compress),
        truncate: Boolean(v.log_truncate),
      }
    } else {
      const target = editingJob?.server_id || v.server_id
      if (!backupJobs.some(job => job.id === Number(v.backup_job_id) && job.server_id === target)) {
        message.warning('请选择当前主机的备份任务')
        return
      }
      payload = { backup_job_id: Number(v.backup_job_id) }
    }

    setSaving(true)
    try {
      if (editingJob) {
        await wave2Api.updateCronJob(editingJob.id, {
          name: String(v.name).trim(),
          task_type: v.task_type,
          cron_expr: String(v.cron_expr).trim(),
          timezone: String(v.timezone || 'Asia/Shanghai').trim(),
          description: String(v.description ?? '').trim() || undefined,
          timeout_seconds: Number(v.timeout_seconds) || 300,
          enabled: Boolean(v.enabled),
          payload,
        })
        if (!lease.current()) return
        message.success(`计划任务 ${v.name} 已更新`)
      } else {
        await wave2Api.createCronJob({
          server_id: v.server_id,
          name: String(v.name).trim(),
          task_type: v.task_type,
          cron_expr: String(v.cron_expr).trim(),
          timezone: String(v.timezone || 'Asia/Shanghai').trim(),
          description: String(v.description ?? '').trim() || undefined,
          timeout_seconds: Number(v.timeout_seconds) || 300,
          enabled: Boolean(v.enabled),
          payload,
        })
        if (!lease.current()) return
        message.success(`计划任务 ${v.name} 已创建`)
      }
      setModalOpen(false)
      await load()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setSaving(false)
    }
  }

  const toggleJob = async (job: CronJobRecord, enabled: boolean) => {
    const lease = actions.begin()
    if (!lease.current()) return
    setBusyId(job.id)
    try {
      await wave2Api.toggleCronJob(job.id, enabled)
      if (!lease.current()) return
      message.success(enabled ? `已启用 ${job.name}` : `已停用 ${job.name}`)
      await load()
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setBusyId(null)
    }
  }

  const runNow = async (job: CronJobRecord) => {
    const lease = actions.begin()
    if (!lease.current()) return
    setBusyId(job.id)
    try {
      const exec = await wave2Api.runCronJobNow(job.id)
      if (!lease.current()) return
      message.success(`任务 ${job.name} 执行完成（状态：${exec.status}，退出码 ${exec.exit_code}）`)
      await load()
      if (!lease.current()) return
      setExecJob(job)
      setSelectedExec(exec)
      void loadExecutions(job, 1)
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setBusyId(null)
    }
  }

  const loadExecutions = useCallback(async (job: CronJobRecord, page: number) => {
    const lease = executionReads.begin()
    if (!lease.current()) return
    setExecLoading(true)
    try {
      const res = await wave2Api.listCronExecutions(job.id, page, 20)
      if (!lease.current()) return
      const items = Array.isArray(res.items) ? res.items : []
      setExecutions(items)
      setExecTotal(res.total || items.length)
      setExecPage(res.page || page)
      setSelectedExec((prev) => prev ?? items[0] ?? null)
    } catch {
      // handled globally
    } finally {
      if (lease.current()) setExecLoading(false)
    }
  }, [executionReads])

  const openExecutions = (job: CronJobRecord) => {
    setExecJob(job)
    setSelectedExec(null)
    void loadExecutions(job, 1)
  }

  const visibleJobs = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return jobs
    return jobs.filter(
      (j) =>
        j.name.toLowerCase().includes(q) ||
        j.cron_expr.toLowerCase().includes(q) ||
        summarizePayload(j).toLowerCase().includes(q),
    )
  }, [jobs, query])

  const enabledCount = jobs.filter((j) => j.enabled).length

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="计划任务 (Cron)"
        badge={
          <StatusPill
            tone={enabledCount > 0 ? 'ok' : 'neutral'}
            label={`${enabledCount} / ${jobs.length} 启用中`}
            tooltip="由主控端统一调度，支持 5 字段 Cron 实时预览、Shell 脚本 / URL 巡检 / 日志切割 / 触发备份"
          />
        }
        subtitle="跨主机集中式计划任务调度、中文自然语言预览、立即触发执行与完整输出历史审计"
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()} />
            <Button type="primary" icon={<PlusOutlined />} disabled={servers.length === 0} onClick={openCreate}>
              新建计划任务
            </Button>
          </Space>
        }
      />

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          items={[
            {
              key: 'single',
              label: `单机计划任务 (${jobs.length})`,
              children: (
                <>
                  <Flex justify="space-between" align="center" wrap="wrap" gap={8} style={{ marginBottom: 12 }}>
                    <Segmented
                      size="small"
                      value={typeFilter}
                      onChange={(v) => setTypeFilter(v as typeof typeFilter)}
                      options={[
                        { value: 'all', label: '全部类型' },
                        { value: 'shell', label: 'Shell 脚本' },
                        { value: 'url', label: 'URL 巡检' },
                        { value: 'log_rotate', label: '日志切割' },
                        { value: 'backup_trigger', label: '触发备份' },
                      ]}
                    />
                    <Input.Search
                      allowClear
                      size="small"
                      placeholder="搜索任务名 / Cron / 内容"
                      style={{ width: 240 }}
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                    />
                  </Flex>

                  <Table<CronJobRecord>
          rowKey="id"
          size="small"
          loading={loading}
          pagination={{ pageSize: 25, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          dataSource={visibleJobs}
          locale={{ emptyText: '暂无计划任务，点击右上角「新建计划任务」创建首条定时任务' }}
          columns={[
            {
              title: '任务名称',
              key: 'name',
              width: 360,
              render: (_, r) => {
                const fullCmd =
                  r.task_type === 'shell'
                    ? String(r.payload?.script ?? '').trim() || summarizePayload(r)
                    : summarizePayload(r)
                const preview = summarizePayload(r)
                return (
                  <Flex vertical gap={2} style={{ maxWidth: 340, minWidth: 0 }}>
                    <Space size={6}>
                      <strong>{r.name}</strong>
                      <Tag color={TYPE_META[r.task_type]?.color}>{TYPE_META[r.task_type]?.label ?? r.task_type}</Tag>
                    </Space>
                    <Tooltip title={<span className="oh-mono" style={{ whiteSpace: 'pre-wrap' }}>{fullCmd}</span>}>
                      <Typography.Text
                        className="oh-mono"
                        ellipsis
                        style={{ fontSize: 11.5, color: 'var(--oh-text-muted)', maxWidth: 340, display: 'block' }}
                      >
                        {preview}
                      </Typography.Text>
                    </Tooltip>
                  </Flex>
                )
              },
            },
            {
              title: '目标主机',
              dataIndex: 'server_id',
              width: 135,
              ellipsis: true,
              render: (sid: string) => serverMap.get(sid)?.name ?? sid,
            },
            {
              title: '调度周期',
              key: 'cron',
              width: 170,
              render: (_, r) => (
                <Flex vertical gap={2}>
                  <span className="oh-mono oh-tabular" style={{ fontWeight: 600 }}>
                    {r.cron_expr}
                  </span>
                  <span style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                    {r.next_run_at ? `下次：${dayjs.unix(r.next_run_at).format('MM-DD HH:mm')}` : r.timezone}
                  </span>
                </Flex>
              ),
            },
            {
              title: '最近执行',
              key: 'last',
              width: 155,
              render: (_, r) =>
                r.last_run_at ? (
                  <Flex vertical gap={2}>
                    <StatusPill
                      tone={r.last_status === 'succeeded' ? 'ok' : r.last_status === 'failed' ? 'err' : 'warn'}
                      label={r.last_status === 'succeeded' ? '成功' : r.last_status === 'failed' ? '失败' : r.last_status || '运行中'}
                    />
                    <span className="oh-mono oh-tabular" style={{ fontSize: 11, color: 'var(--oh-text-muted)' }}>
                      {dayjs.unix(r.last_run_at).format('MM-DD HH:mm:ss')}
                    </span>
                  </Flex>
                ) : (
                  <Typography.Text type="secondary">尚未执行</Typography.Text>
                ),
            },
            {
              title: '启用',
              dataIndex: 'enabled',
              width: 72,
              render: (on: boolean, r) => (
                <Switch
                  size="small"
                  checked={on}
                  loading={busyId === r.id}
                  onChange={(v) => void toggleJob(r, v)}
                />
              ),
            },
            {
              title: '操作',
              key: 'act',
              width: 160,
              render: (_, r) => (
                <Space size={2}>
                  <Tooltip title="立即执行一次">
                    <Button
                      size="small"
                      type="text"
                      icon={<PlayCircleOutlined />}
                      loading={busyId === r.id}
                      onClick={() => void runNow(r)}
                    />
                  </Tooltip>
                  <Tooltip title="执行历史与输出日志">
                    <Button size="small" type="text" icon={<HistoryOutlined />} onClick={() => openExecutions(r)} />
                  </Tooltip>
                  <Tooltip title="编辑">
                    <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openEdit(r)} />
                  </Tooltip>
                  <Tooltip title="删除">
                    <Button
                      size="small"
                      type="text"
                      danger
                      icon={<DeleteOutlined />}
                      onClick={() => setDeleteTarget(r)}
                    />
                  </Tooltip>
                </Space>
              ),
            },
          ]}
        />
                </>
              ),
            },
            {
              key: 'fleet',
              label: (
                <Space size={6}>
                  <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                  <span>跨机统一作业调度 (EE)</span>
                </Space>
              ),
              children: <FleetCronTab servers={servers} />,
            },
          ]}
        />
      </Card>

      {/* Create / Edit Modal */}
      <Modal
        open={modalOpen}
        title={editingJob ? `编辑计划任务 · ${editingJob.name}` : '新建计划任务'}
        onCancel={() => setModalOpen(false)}
        onOk={() => void submitJob()}
        confirmLoading={saving}
        okText={editingJob ? '保存修改' : '创建任务'}
        width={680}
        destroyOnHidden
      >
        <Form form={form} layout="vertical">
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="name" label="任务名称" rules={[{ required: true, message: '请输入任务名称' }]}>
                <Input placeholder="每日清理临时日志" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="server_id" label="执行主机" rules={[{ required: true, message: '请选择主机' }]}>
                <Select
                  disabled={Boolean(editingJob) || scopeServerId !== 'all'}
                  options={servers.filter(s => scopeServerId === 'all' || s.id === scopeServerId).map((s) => ({
                    value: s.id,
                    label: `${s.name}${s.online ? '' : ' (离线)'}`,
                  }))}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="task_type" label="任务类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'shell', label: 'Shell 脚本' },
                    { value: 'url', label: 'URL 健康巡检' },
                    { value: 'log_rotate', label: '日志文件切割与压缩' },
                    { value: 'backup_trigger', label: '触发备份策略' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={7}>
              <Form.Item name="timezone" label="时区">
                <Input className="oh-mono" placeholder="Asia/Shanghai" />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item name="timeout_seconds" label="超时 (秒)">
                <InputNumber min={5} max={86400} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="cron_expr"
            label={
              <Flex align="center" gap={8} wrap="wrap">
                <span>5 字段 Cron 表达式（分 时 日 月 周）</span>
                {CRON_PRESETS.map((p) => (
                  <Tag
                    key={p.expr}
                    style={{ cursor: 'pointer', marginInlineEnd: 0 }}
                    onClick={() => form.setFieldValue('cron_expr', p.expr)}
                  >
                    {p.label}
                  </Tag>
                ))}
              </Flex>
            }
            rules={[{ required: true, message: '请输入 5 字段 Cron 表达式' }]}
          >
            <Input className="oh-mono" placeholder="0 3 * * *" />
          </Form.Item>

          {/* Live /api/cron/preview panel */}
          {(preview || previewErr) && (
            <div
              style={{
                marginBottom: 14,
                padding: '8px 12px',
                borderRadius: 6,
                border: '1px solid var(--oh-border)',
                background: 'var(--oh-bg-elevated)',
              }}
            >
              {previewErr ? (
                <StatusPill tone="err" label={previewErr} />
              ) : (
                <Flex vertical gap={6}>
                  <Flex align="center" gap={8} wrap="wrap">
                    <ClockCircleOutlined style={{ color: 'var(--oh-brand)' }} />
                    <strong>{preview?.description}</strong>
                  </Flex>
                  {preview?.next_runs && preview.next_runs.length > 0 && (
                    <Flex gap={6} wrap="wrap">
                      <span style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>接下来 5 次执行：</span>
                      {preview.next_runs.map((t) => (
                        <Tag key={t} style={{ marginInlineEnd: 0 }}>
                          <span className="oh-mono oh-tabular" style={{ fontSize: 11 }}>{t}</span>
                        </Tag>
                      ))}
                    </Flex>
                  )}
                </Flex>
              )}
            </div>
          )}

          {taskType === 'shell' && (
            <>
              <Form.Item name="work_dir" label="工作目录（可选）">
                <Input className="oh-mono" placeholder="/var/www" />
              </Form.Item>
              <Form.Item name="script" label="Shell 脚本内容" rules={[{ required: true, message: '请填写脚本内容' }]}>
                <CodeMirrorField language="shell" height={180} placeholder="#!/usr/bin/env bash" />
              </Form.Item>
            </>
          )}

          {taskType === 'url' && (
            <>
              <Row gutter={12}>
                <Col span={17}>
                  <Form.Item name="url" label="请求 URL" rules={[{ required: true, message: '请输入 HTTP/HTTPS URL' }]}>
                    <Input className="oh-mono" placeholder="https://example.com/healthz" />
                  </Form.Item>
                </Col>
                <Col span={7}>
                  <Form.Item name="url_method" label="HTTP 方法">
                    <Select options={['GET', 'POST', 'PUT', 'HEAD'].map((m) => ({ value: m, label: m }))} />
                  </Form.Item>
                </Col>
              </Row>
              <Row gutter={12}>
                <Col span={8}>
                  <Form.Item name="expected_status" label="期望状态码">
                    <InputNumber min={100} max={599} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={16}>
                  <Form.Item name="url_body" label="请求体（可选）">
                    <Input className="oh-mono" placeholder='{"ping":true}' />
                  </Form.Item>
                </Col>
              </Row>
            </>
          )}

          {taskType === 'log_rotate' && (
            <>
              <Form.Item name="log_path" label="目标日志文件路径" rules={[{ required: true, message: '请输入日志文件路径' }]}>
                <Input className="oh-mono" placeholder="/var/log/nginx/access.log" />
              </Form.Item>
              <Flex gap={16} align="center" wrap="wrap">
                <Form.Item name="log_keep" label="保留历史份数" style={{ width: 140 }}>
                  <InputNumber min={1} max={365} style={{ width: '100%' }} />
                </Form.Item>
                <Form.Item name="log_compress" label="Gzip 压缩归档" valuePropName="checked">
                  <Switch />
                </Form.Item>
                <Form.Item name="log_truncate" label="copytruncate 原地截断" valuePropName="checked">
                  <Switch />
                </Form.Item>
              </Flex>
            </>
          )}

          {taskType === 'backup_trigger' && (
            <Form.Item name="backup_job_id" label="关联的备份任务" rules={[{ required: true, message: '请选择备份任务' }]}>
              <Select
                placeholder="选择已有备份策略"
                notFoundContent="尚未创建备份策略，请先在「数据备份」页面创建"
                options={scopedBackupJobs.map((b) => ({
                  value: b.id,
                  label: `#${b.id} ${b.name} (${b.server_name} · ${b.kind})`,
                }))}
              />
            </Form.Item>
          )}

          <Form.Item name="enabled" label="立即启用调度" valuePropName="checked" style={{ marginBottom: 0 }}>
            <Switch />
          </Form.Item>
        </Form>
      </Modal>

      {/* Executions History Drawer */}
      <Drawer
        open={execJob !== null}
        title={`执行历史 · ${execJob?.name ?? ''}`}
        width={820}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        onClose={() => setExecJob(null)}
        extra={
          <Space>
            <Button
              size="small"
              icon={<PlayCircleOutlined />}
              loading={busyId === execJob?.id}
              onClick={() => execJob && void runNow(execJob)}
            >
              立即执行
            </Button>
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={execLoading}
              onClick={() => execJob && void loadExecutions(execJob, execPage)}
            >
              刷新
            </Button>
          </Space>
        }
      >
        <Flex vertical gap={12}>
          <Table<CronExecutionRecord>
            rowKey="id"
            size="small"
            loading={execLoading}
            dataSource={executions}
            pagination={{
              current: execPage,
              pageSize: 20,
              total: execTotal,
              onChange: (p) => execJob && void loadExecutions(execJob, p),
            }}
            onRow={(r) => ({
              onClick: () => setSelectedExec(r),
              style: {
                cursor: 'pointer',
                background: selectedExec?.id === r.id ? 'var(--oh-brand-soft)' : undefined,
              },
            })}
            columns={[
              {
                title: '开始时间',
                dataIndex: 'started_at',
                width: 155,
                render: (ts: number) => (
                  <span className="oh-mono oh-tabular">{ts ? dayjs.unix(ts).format('MM-DD HH:mm:ss') : '—'}</span>
                ),
              },
              {
                title: '触发方式',
                dataIndex: 'trigger',
                width: 90,
                render: (tr: string) => <Tag>{tr === 'manual' ? '手动' : '定时'}</Tag>,
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 95,
                render: (st: string) => (
                  <StatusPill
                    tone={st === 'succeeded' ? 'ok' : st === 'failed' ? 'err' : 'warn'}
                    label={st === 'succeeded' ? '成功' : st === 'failed' ? '失败' : '运行中'}
                  />
                ),
              },
              {
                title: '退出码',
                dataIndex: 'exit_code',
                width: 76,
                render: (c: number) => <span className="oh-mono oh-tabular">{c}</span>,
              },
              {
                title: '耗时',
                dataIndex: 'duration_ms',
                width: 95,
                render: (ms: number) => <span className="oh-mono oh-tabular">{ms} ms</span>,
              },
            ]}
          />

          {selectedExec && (
            <Flex vertical gap={6}>
              <Typography.Text strong style={{ fontSize: 12.5 }}>
                标准输出与错误日志（执行 ID: <span className="oh-mono">{selectedExec.id}</span>）
              </Typography.Text>
              <pre
                className="oh-code-surface"
                style={{
                  maxHeight: 320,
                  overflow: 'auto',
                  margin: 0,
                  padding: 12,
                  border: '1px solid var(--oh-code-border)',
                  borderRadius: 8,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                {selectedExec.output_text || '（无输出内容）'}
              </pre>
            </Flex>
          )}
        </Flex>
      </Drawer>

      <DangerConfirmModal
        open={deleteTarget !== null}
        title={`删除计划任务 ${deleteTarget?.name ?? ''}？`}
        impact="将立即停止后续定时触发，并清理该任务调度配置。"
        okText="确认删除"
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return
          const lease = actions.begin()
          if (!lease.current()) return
          await wave2Api.deleteCronJob(deleteTarget.id)
          if (!lease.current()) return
          message.success(`已删除任务 ${deleteTarget.name}`)
          setDeleteTarget(null)
          await load()
        }}
      />
    </Flex>
  )
}
