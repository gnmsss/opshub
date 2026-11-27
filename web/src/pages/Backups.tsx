import { useRequestScope } from '../hooks/useRequestScope'
import { useScopedModal } from '../hooks/useScopedModal'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { App, Button, Card, Descriptions, Flex, Modal, Popconfirm, Space, Switch, Table, Tabs, Tag, Tooltip, Typography } from 'antd'
import {
  CheckCircleOutlined,
  CloseCircleOutlined,
  CopyOutlined,
  CrownOutlined,
  DeleteOutlined,
  DownloadOutlined,
  EditOutlined,
  HistoryOutlined,
  LoadingOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  RollbackOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'
import { requestMySQLRestore } from '../mysqlRestoreObservation.mjs'

import {
  backupApi,
  describeSchedule,
  formatBytes,
  type BackupJob,
  type BackupRecord,
  type BackupStorage,
} from '../api'
import DangerConfirmModal from '../components/common/DangerConfirmModal'
import EEFeaturePreview from '../components/common/EEFeaturePreview'
import IncidentBanner from '../components/common/IncidentBanner'
import PageHeader from '../components/common/PageHeader'
import StatusPill from '../components/common/StatusPill'
import JobFormModal from '../components/backup/JobFormModal'
import StorageModal from '../components/backup/StorageModal'
import { useHostScope } from '../contexts/HostScopeContext'
import {
  backupJobFilter, backupRecordEvidence, copyBackupRecordEvidence, createBackupClipboardGate, createBackupReadGate, findBackupRecord,
} from '../backupRecordEvidence.mjs'

type BackupSnapshot = {
  scope: string; phase: 'ready'; token: symbol; jobs: BackupJob[]; records: BackupRecord[]; storages: BackupStorage[]
}
type ReadState =
  | { scope: string; phase: 'loading'; previous?: BackupSnapshot }
  | { scope: string; phase: 'failed' }
  | BackupSnapshot
type EvidenceSelection = { id: number; view: string }
type CopyState = 'copying' | 'copied' | 'failed'

const KIND_LABEL: Record<string, string> = {
  mysql: 'MySQL',
  postgres: 'PostgreSQL',
  redis: 'Redis',
  mongodb: 'MongoDB',
  dir: '目录',
  site: '整站',
}

function RecordStatus({ r }: { r: BackupRecord }) {
  if (r.status === 'running')
    return (
      <Tag icon={<LoadingOutlined />} color="processing">
        进行中
      </Tag>
    )
  if (r.status === 'success')
    return (
      <Tag icon={<CheckCircleOutlined />} color="success">
        成功
      </Tag>
    )
  return (
    <Tooltip title={r.error}>
      <Tag icon={<CloseCircleOutlined />} color="error">
        失败
      </Tag>
    </Tooltip>
  )
}

function duration(r: BackupRecord) {
  if (!r.finished_at) return '-'
  const s = r.finished_at - r.started_at
  return s < 60 ? `${s} 秒` : `${Math.floor(s / 60)} 分 ${s % 60} 秒`
}

export default function BackupsPage() {
  const { message } = App.useApp()
  const { scopeServerId } = useHostScope()
  const modal = useScopedModal(scopeServerId)
  const actions = useRequestScope(scopeServerId)
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'jobs'
  const filters = params.getAll('job')
  const jobFilter = backupJobFilter(filters)
  const scope = JSON.stringify([scopeServerId, jobFilter === undefined ? 'invalid' : jobFilter])
  const view = JSON.stringify([scopeServerId, tab, filters])
  const gate = useRef(createBackupReadGate()).current
  const clipboardGate = useRef(createBackupClipboardGate()).current
  const mounted = useRef(false)
  const activeView = useRef<string | null>(null)
  const [read, setRead] = useState<ReadState>({ scope, phase: 'loading' })
  const [runningScope, setRunningScope] = useState<string | null>(null)
  const selectedRef = useRef<EvidenceSelection | null>(null)
  const [selected, setSelected] = useState<EvidenceSelection | null>(null)
  const copyRef = useRef<symbol | null>(null)
  const [copyState, setCopyState] = useState<CopyState | null>(null)
  const [clipboardBusy, setClipboardBusy] = useState(false)
  const [editingJob, setEditingJob] = useState<{ job: BackupJob | null } | null>(null)
  const [editingStorage, setEditingStorage] = useState<{ storage: BackupStorage | null } | null>(null)
  const [restoreTarget, setRestoreTarget] = useState<BackupRecord | null>(null)

  useLayoutEffect(() => { setEditingJob(null); setRestoreTarget(null) }, [scopeServerId])

  const resetCopy = useCallback(() => {
    copyRef.current = null
    setCopyState(null)
  }, [])

  const clearEvidence = useCallback(() => {
    selectedRef.current = null
    setSelected(null)
    resetCopy()
  }, [resetCopy])

  useLayoutEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useLayoutEffect(() => {
    gate.activate(scope)
    setRunningScope(null)
    return () => gate.activate(null)
  }, [gate, scope])

  useLayoutEffect(() => {
    activeView.current = view
    clearEvidence()
    return () => { activeView.current = null; selectedRef.current = null; copyRef.current = null }
  }, [clearEvidence, view])

  const load = useCallback(async (background = false) => {
    if (jobFilter === undefined) return
    const token = gate.begin(scope, background)
    if (!token) return
    resetCopy()
    setRead((previous) => ({
      scope, phase: 'loading',
      ...(background && previous.scope === scope && previous.phase === 'ready' ? { previous } : {}),
    }))
    try {
      const [jobs, records, storages] = await Promise.all([
        backupApi.jobs(), backupApi.records(jobFilter ?? undefined), backupApi.storages(),
      ])
      if (!gate.matches(token)) return
      if (!Array.isArray(jobs) || !Array.isArray(records) || !Array.isArray(storages) ||
          records.some((r) => !r || typeof r !== 'object' || (jobFilter !== null && r.job_id !== jobFilter))) {
        setRead({ scope, phase: 'failed' })
        return
      }
      setRead({ scope, phase: 'ready', token, jobs, records, storages })
      setRunningScope(records.some((r) => r.status === 'running') ? scope : null)
    } catch {
      if (gate.matches(token)) setRead({ scope, phase: 'failed' })
    } finally {
      gate.finish(token)
    }
  }, [gate, jobFilter, resetCopy, scope])

  useEffect(() => { void load() }, [load])

  const snapshot = read.scope === scope && read.phase === 'ready' && gate.matches(read.token) ? read : null
  const invalidFilter = jobFilter === undefined
  const failed = read.scope === scope && read.phase === 'failed'
  const loading = !invalidFilter && !snapshot && !failed
  // Preserve same-scope table layout during a poll, but old rows cannot supply evidence.
  const displayed = snapshot ?? (read.scope === scope && read.phase === 'loading' ? read.previous : null)
  const jobs = displayed?.jobs ?? []
  const records = displayed?.records ?? []
  const storages = displayed?.storages ?? []
  const scopedJobs = scopeServerId === 'all' ? jobs : jobs.filter((j) => j.server_id === scopeServerId)
  const scopedRecords = scopeServerId === 'all' ? records : records.filter((r) => r.server_id === scopeServerId)

  // Keep the existing polling while the last accepted response in this scope had a running backup.
  // A failed read hides rows/evidence but does not erase that polling intent.
  useEffect(() => {
    if (runningScope !== scope) return
    const t = setInterval(() => { void load(true) }, 3000)
    return () => clearInterval(t)
  }, [runningScope, scope, load])

  const chooseEvidence = (row: BackupRecord) => {
    if (tab !== 'records' || activeView.current !== view || !snapshot || !gate.matches(snapshot.token) ||
        findBackupRecord(snapshot.records, row.id, jobFilter) !== row) return
    resetCopy()
    const choice = { id: row.id, view }
    selectedRef.current = choice
    setSelected(choice)
  }
  const showingEvidence = selected?.view === view && tab === 'records'
  const selectedRow = showingEvidence && snapshot ? findBackupRecord(scopedRecords, selected.id, jobFilter) : null
  const evidence = selectedRow ? backupRecordEvidence(selectedRow) : null
  const copyEvidence = async () => {
    if (!selected || !selectedRow || evidence?.state !== 'recorded' || !snapshot || copyRef.current) return
    const current = () => activeView.current === view && selectedRef.current === selected && gate.matches(snapshot.token)
    if (!current()) return
    const operation = clipboardGate.begin()
    if (!operation) return
    copyRef.current = operation
    setCopyState('copying')
    setClipboardBusy(true)
    try {
      const result = await copyBackupRecordEvidence(selectedRow, () => current() && copyRef.current === operation, async (text) => {
        const clipboard = navigator.clipboard
        if (typeof clipboard?.writeText !== 'function') throw new Error('Clipboard unavailable')
        await clipboard.writeText(text)
      })
      if (!current() || copyRef.current !== operation) return
      copyRef.current = null
      if (result === 'copied' || result === 'failed') setCopyState(result)
      else setCopyState(null)
    } finally {
      clipboardGate.finish(operation)
      if (mounted.current) setClipboardBusy(false)
    }
  }

  const runJob = async (j: BackupJob) => {
    try {
      await backupApi.runJob(j.id)
      message.success('已开始备份')
      load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const restore = (r: BackupRecord) => {
    setRestoreTarget(r)
  }

  const executeRestore = async (r: BackupRecord) => {
    const lease = actions.begin()
    if (!lease.current()) return
    if (r.kind === 'mysql') {
      const observed = await requestMySQLRestore(r.id)
      if (!lease.current()) return
      const notice = { title: observed.title, content: observed.detail }
      setRestoreTarget(null)
      if (observed.status === 'command_exit_zero_unverified' || observed.status === 'not_dispatched') modal.info(notice)
      else modal.warning(notice)
      return
    }
    const targetName = r.label || r.source?.database || r.source?.path || `record:${r.id}`
    try {
      await backupApi.restore(r.id, { confirm_target: targetName, require_confirm: true })
      if (!lease.current()) return
      message.success(r.kind === 'redis' ? 'Redis 在线恢复命令已执行完成' : '恢复完成')
      setRestoreTarget(null)
    } catch (e) {
      if (!lease.current()) return
      setRestoreTarget(null)
      modal.error({ title: '恢复失败', content: <pre style={{ whiteSpace: 'pre-wrap' }}>{(e as Error).message}</pre> })
    }
  }

  const navigate = (next: Record<string, string>) => {
    clearEvidence()
    const nextView = JSON.stringify([scopeServerId, next.tab || 'jobs', next.job ? [next.job] : []])
    if (nextView !== view) activeView.current = null
    setParams(next)
  }
  const showRecords = (j: BackupJob) => navigate({ tab: 'records', job: String(j.id) })

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title="备份与容灾恢复"
        badge={<StatusPill tone="brand" label={`${scopedJobs.length} 任务 · ${storages.length} 存储源`} />}
        subtitle="支持目录与数据库定时备份、本地与 S3/MinIO 存储、SHA-256 证据核对与安全恢复"
        extra={
          <Space>
            <Button aria-label="刷新备份列表" icon={<ReloadOutlined />} onClick={() => void load()} />
            {tab === 'jobs' && (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditingJob({ job: null })}>
                新建备份任务
              </Button>
            )}
            {tab === 'storages' && (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditingStorage({ storage: null })}>
                添加存储
              </Button>
            )}
          </Space>
        }
      />

      {invalidFilter && (
        <IncidentBanner
          severity="warning"
          title="任务筛选无效，未读取备份列表。"
          dismissible={false}
          action={
            <Button size="small" onClick={() => navigate({ tab: 'records' })}>
              清除任务筛选
            </Button>
          }
        />
      )}
      {failed && !invalidFilter && (
        <IncidentBanner
          severity="warning"
          title="未能读取备份列表。"
          dismissible={false}
          action={
            <Button size="small" onClick={() => void load()}>
              重试读取
            </Button>
          }
        />
      )}

      <Card size="small" styles={{ body: { paddingTop: 4 } }}>
        <Tabs
          activeKey={tab}
          onChange={(t) => navigate({ tab: t })}
          items={[
          {
            key: 'jobs',
            label: '备份任务',
            children: (
              <Table
                rowKey="id"
                loading={loading}
                dataSource={scopedJobs}
                pagination={false}
                scroll={{ x: 'max-content' }}
                locale={{ emptyText: invalidFilter || failed ? '备份任务不可用' : '还没有定时备份任务' }}
                columns={[
                  { title: '任务', dataIndex: 'name', render: (n: string) => <b>{n}</b> },
                  {
                    title: '内容',
                    key: 'src',
                    render: (_, j) => (
                      <Space>
                        <Tag>{KIND_LABEL[j.kind]}</Tag>
                        {j.label}
                      </Space>
                    ),
                  },
                  { title: '服务器', dataIndex: 'server_name' },
                  {
                    title: '周期',
                    key: 's',
                    render: (_, j) =>
                      j.cron_expr ? (
                        <Tooltip title="自定义 5 字段 Cron">
                          <span className="oh-mono oh-tabular">{j.cron_expr}</span>
                        </Tooltip>
                      ) : (
                        describeSchedule(j.schedule)
                      ),
                  },
                  {
                    title: '保存到',
                    key: 'st',
                    render: (_, j) => `${storages.find((s) => s.id === j.storage_id)?.name ?? '-'}（保留 ${j.keep} 份）`,
                  },
                  {
                    title: '上次',
                    key: 'last',
                    render: (_, j) =>
                      j.last_record ? (
                        <Space>
                          <RecordStatus r={j.last_record} />
                          <Typography.Text type="secondary">{dayjs.unix(j.last_record.started_at).fromNow()}</Typography.Text>
                        </Space>
                      ) : (
                        <Typography.Text type="secondary">从未执行</Typography.Text>
                      ),
                  },
                  {
                    title: '下次',
                    key: 'next',
                    render: (_, j) => (
                      <span className="oh-tabular">{j.enabled ? dayjs.unix(j.next_run_at).format('MM-DD HH:mm') : '-'}</span>
                    ),
                  },
                  {
                    title: '启用',
                    key: 'en',
                    render: (_, j) => (
                      <Switch
                        size="small"
                        checked={j.enabled}
                        onChange={async (enabled) => {
                          try {
                            await backupApi.updateJob(j.id, {
                              name: j.name,
                              server_id: j.server_id,
                              kind: j.kind,
                              source: j.source,
                              storage_id: j.storage_id,
                              schedule: j.schedule,
                              cron_expr: j.cron_expr,
                              keep: j.keep,
                              enabled,
                            })
                            load()
                          } catch (e) {
                            message.error((e as Error).message)
                          }
                        }}
                      />
                    ),
                  },
                  {
                    title: '操作',
                    key: 'a',
                    render: (_, j) => (
                      <Space size={0}>
                        <Tooltip title="立即执行">
                          <Button type="text" icon={<PlayCircleOutlined />} onClick={() => runJob(j)} />
                        </Tooltip>
                        <Tooltip title="备份记录">
                          <Button type="text" icon={<HistoryOutlined />} onClick={() => showRecords(j)} />
                        </Tooltip>
                        <Tooltip title="编辑">
                          <Button type="text" icon={<EditOutlined />} onClick={() => setEditingJob({ job: j })} />
                        </Tooltip>
                        <Popconfirm
                          title="删除任务？"
                          description="已生成的备份文件会保留，可在备份记录中管理。"
                          okText="删除"
                          onConfirm={async () => {
                            await backupApi.deleteJob(j.id)
                            load()
                          }}
                        >
                          <Button type="text" danger icon={<DeleteOutlined />} />
                        </Popconfirm>
                      </Space>
                    ),
                  },
                ]}
              />
            ),
          },
          {
            key: 'records',
            label: '备份记录',
            children: (
              <>
                {jobFilter && (
                  <Space style={{ marginBottom: 12 }}>
                    <span>任务：{scopedJobs.find((j) => j.id === jobFilter)?.name}</span>
                    <Typography.Link onClick={() => navigate({ tab: 'records' })}>显示全部</Typography.Link>
                  </Space>
                )}
                <Table
                  rowKey="id"
                  loading={loading}
                  dataSource={scopedRecords}
                  pagination={{ pageSize: 50, hideOnSinglePage: true }}
                  scroll={{ x: 'max-content' }}
                  locale={{ emptyText: invalidFilter || failed ? '记录不可用' : loading ? '正在读取' : '还没有备份' }}
                  columns={[
                    {
                      title: '时间',
                      dataIndex: 'started_at',
                      render: (t: number) => (
                        <span className="oh-mono oh-tabular">{dayjs.unix(t).format('YYYY-MM-DD HH:mm:ss')}</span>
                      ),
                    },
                    {
                      title: '内容',
                      key: 'l',
                      render: (_, r) => (
                        <Space>
                          <Tag>{KIND_LABEL[r.kind] ?? r.kind}</Tag>
                          {r.label}
                        </Space>
                      ),
                    },
                    { title: '服务器', dataIndex: 'server_name' },
                    { title: '存储', dataIndex: 'storage_name' },
                    {
                      title: '大小',
                      dataIndex: 'size',
                      render: (n: number, r) => (
                        <span className="oh-tabular">{r.status === 'success' ? formatBytes(n) : '-'}</span>
                      ),
                    },
                    {
                      title: '耗时',
                      key: 'd',
                      render: (_, r) => <span className="oh-tabular">{duration(r)}</span>,
                    },
                    {
                      title: '状态与校验',
                      key: 's',
                      render: (_, r) => (
                        <Space size={4} wrap>
                          <RecordStatus r={r} />
                          {r.status === 'success' && (r.sha256 || r.artifact_sha256) && (
                            <StatusPill
                              tone={r.verify_outcome === 'failed' ? 'err' : 'ok'}
                              dot={false}
                              label={r.verify_outcome === 'failed' ? 'SHA-256 异常' : 'SHA-256 已登记'}
                            />
                          )}
                        </Space>
                      ),
                    },
                    {
                      title: '操作',
                      key: 'a',
                      render: (_, r) => (
                          <Space size={0}>
                            <Button type="link" size="small"
                              disabled={!snapshot || findBackupRecord(records, r.id, jobFilter) !== r}
                              onClick={() => chooseEvidence(r)}>核对信息</Button>
                            {snapshot && r.status !== 'running' && <>
                            {r.status === 'success' && (
                              <>
                                <Tooltip title="下载">
                                  <Button type="text" icon={<DownloadOutlined />} href={backupApi.downloadUrl(r.id)} />
                                </Tooltip>
                                <Tooltip title={r.kind === 'redis' ? 'Redis 在线恢复' : '恢复'}>
                                  <Button type="text" icon={<RollbackOutlined />} onClick={() => restore(r)} />
                                </Tooltip>
                              </>
                            )}
                            <Popconfirm
                              title="删除这个备份？"
                              description="备份文件会被一并删除。"
                              okText="删除"
                              okButtonProps={{ danger: true }}
                              onConfirm={async () => {
                                try {
                                  await backupApi.deleteRecord(r.id)
                                  load()
                                } catch (e) {
                                  message.error((e as Error).message)
                                }
                              }}
                            >
                              <Button type="text" danger icon={<DeleteOutlined />} />
                            </Popconfirm>
                            </>}
                          </Space>
                        ),
                    },
                  ]}
                />
              </>
            ),
          },
          {
            key: 'storages',
            label: '存储',
            children: (
              <Table
                rowKey="id"
                loading={loading}
                dataSource={storages}
                pagination={false}
                columns={[
                  { title: '名称', dataIndex: 'name', render: (n: string) => <b>{n}</b> },
                  {
                    title: '类型',
                    dataIndex: 'type',
                    render: (t: string) => <Tag>{t === 's3' ? '对象存储' : '服务器本地'}</Tag>,
                  },
                  {
                    title: '位置',
                    key: 'loc',
                    render: (_, s) =>
                      s.type === 'server' ? (
                        <Typography.Text code>{s.config.dir}</Typography.Text>
                      ) : (
                        <Typography.Text code>
                          {s.config.endpoint} / {s.config.bucket}
                          {s.config.prefix ? `/${s.config.prefix}` : ''}
                        </Typography.Text>
                      ),
                  },
                  {
                    title: '操作',
                    key: 'a',
                    render: (_, s) => (
                      <Space size={0}>
                        <Button type="text" icon={<EditOutlined />} onClick={() => setEditingStorage({ storage: s })} />
                        <Popconfirm
                          title="删除存储？"
                          okText="删除"
                          onConfirm={async () => {
                            try {
                              await backupApi.deleteStorage(s.id)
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
                ]}
              />
            ),
          },
          {
            key: 'dr',
            label: (
              <Space size={6}>
                <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
                <span>容灾加密与恢复演练</span>
              </Space>
            ),
            children: (
              <EEFeaturePreview
                title="EE 容灾加密、异地复制与自动化恢复演练"
                subtitle="为关键生产备份启用静态加密与跨存储异地冗余复制，定期自动抽检 SHA-256、密钥解密与沙箱恢复演练并输出可审计演练报告。"
                cards={[
                  { title: '静态加密与异地多副本', description: '基于组织密钥轮换加密归档并自动同步至异地 S3/MinIO 存储。' },
                  { title: '全自动沙箱恢复演练', description: '按 Cron 定时抽检备份文件，验证 SHA-256、解密与可恢复性。' },
                  { title: '演练证据链沉淀', description: '完整保留每次演练耗时与校验明细，满足金融/等保容灾审计要求。' },
                ]}
              />
            ),
          },
        ]}
      />
      <Modal open={showingEvidence} title="备份记录核对信息" onCancel={clearEvidence} footer={null} destroyOnHidden>
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <Typography.Paragraph type="secondary">
            这里只读已加载记录，不检查当前文件。登记的 SHA-256 是备份时记录的压缩字节摘要，不证明文件仍存在、内容可信或可以恢复。修订号是当时使用的存储配置修订，不是当前配置。
          </Typography.Paragraph>
          {evidence?.id != null && (
            <Descriptions size="small" column={1} items={[
              { key: 'id', label: '记录 ID', children: evidence.id },
              { key: 'size', label: '登记字节数', children: evidence.bytes ?? '未登记' },
            ]} />
          )}
          {!snapshot ? (
            <Typography.Text>{loading ? '正在重新读取，暂不可复制。' : '未能确认最新记录，暂不可复制。'}</Typography.Text>
          ) : evidence?.state === 'recorded' ? (
            <>
              <Descriptions size="small" column={1} items={[
                { key: 'hash', label: '登记的 SHA-256', children: <Typography.Text code style={{ overflowWrap: 'anywhere' }}>{evidence.sha256}</Typography.Text> },
                { key: 'revision', label: '存储配置修订（备份时）', children: evidence.storageRevision },
              ]} />
              <Button icon={<CopyOutlined />} loading={copyState === 'copying'} disabled={clipboardBusy}
                onClick={() => void copyEvidence()}>
                复制核对信息
              </Button>
              {clipboardBusy && copyState !== 'copying' && <Typography.Text type="secondary">上一笔复制尚在处理。</Typography.Text>}
              {copyState === 'copied' && <Typography.Text role="status">已复制核对信息。</Typography.Text>}
              {copyState === 'failed' && <Typography.Text role="status" type="warning">无法写入剪贴板，可手动选取所需字段。</Typography.Text>}
            </>
          ) : evidence?.state === 'missing' ? (
            <Typography.Text>此记录未登记可核对的备份证据，不能复制。</Typography.Text>
          ) : (
            <Typography.Text>无法确认这条记录或其备份证据，不能复制。</Typography.Text>
          )}
        </Space>
      </Modal>
      <JobFormModal
        key={scopeServerId}
        scopeServerId={scopeServerId}
        open={editingJob !== null}
        job={editingJob?.job ?? null}
        storages={storages}
        onClose={(saved) => {
          setEditingJob(null)
          if (saved) load()
        }}
      />
      <StorageModal
        open={editingStorage !== null}
        storage={editingStorage?.storage ?? null}
        onClose={(saved) => {
          setEditingStorage(null)
          if (saved) load()
        }}
      />
      <DangerConfirmModal
        open={restoreTarget !== null}
        title={`L2 高危恢复确认：${restoreTarget?.label ?? ''}`}
        impact={
          restoreTarget?.kind === 'dir'
            ? '将把备份中的文件解压回原目录并覆盖同名文件；建议先对当前目录留存快照。'
            : restoreTarget?.kind === 'redis'
              ? '将把 RDB 备份在线还原到目标 Redis 实例（会短暂重启/重载并覆盖现有键值），请确认无误后输入目标标识。'
              : restoreTarget?.kind === 'mysql'
                ? '会使用当前登记的 MySQL / MariaDB 连接，不能据旧记录确认仍是原端点。即使返回错误，也可能留下已改表或部分数据，不保证回滚。'
                : '会把备份导入回原数据库，当前数据中与备份冲突的表会被覆盖。'
        }
        diffSummary={
          restoreTarget
            ? `记录 ID: #${restoreTarget.id}\n目标: ${restoreTarget.label}\n类型: ${KIND_LABEL[restoreTarget.kind]}\n备份时间: ${dayjs.unix(restoreTarget.started_at).format('YYYY-MM-DD HH:mm:ss')}`
            : undefined
        }
        confirmTarget={
          restoreTarget
            ? restoreTarget.label || restoreTarget.source?.database || restoreTarget.source?.path || `record:${restoreTarget.id}`
            : undefined
        }
        okText="确认执行恢复"
        onCancel={() => setRestoreTarget(null)}
        onConfirm={async () => {
          if (!restoreTarget) return
          await executeRestore(restoreTarget)
        }}
      />
      </Card>
    </Flex>
  )
}
