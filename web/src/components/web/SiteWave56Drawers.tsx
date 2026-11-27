import { useRequestScope } from '../../hooks/useRequestScope'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  App,
  Button,
  Drawer,
  Flex,
  Form,
  Input,
  InputNumber,
  Modal,
  Segmented,
  Select,
  Switch,
  Table,
} from 'antd'
import {
  CrownOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  SaveOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import dayjs from 'dayjs'

import { backupApi, formatBytes, type BackupRecord, type BackupStorage, type Site } from '../../api'
import { wave5Api } from '../../services/wave5Api'
import DangerConfirmModal from '../common/DangerConfirmModal'
import EEFeaturePreview from '../common/EEFeaturePreview'
import StatusPill from '../common/StatusPill'

export function SiteLiveLogsDrawer({ site, onClose }: { site: Site | null; onClose: () => void }) {
  const actions = useRequestScope(site?.id)
  const { message } = App.useApp()
  const [logType, setLogType] = useState<'access' | 'error'>('access')
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [follow, setFollow] = useState(true)
  const [lines, setLines] = useState<string[]>([])
  const [streaming, setStreaming] = useState(false)
  const [rotateOpen, setRotateOpen] = useState(false)
  const [rotateForm] = Form.useForm()
  const abortRef = useRef<AbortController | null>(null)
  const preRef = useRef<HTMLPreElement>(null)

  const startStream = useCallback(() => {
    if (!site) return
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setLines([])
    setStreaming(true)
    void wave5Api
      .streamSiteLogs(
        site.id,
        { type: logType, q: query.trim() || undefined, status: statusFilter || undefined, lines: 150, follow },
        (ev) => {
          if (ev.type === 'line' && ev.line !== undefined) {
            setLines((prev) => [...prev.slice(-1000), ev.line!])
          } else if (ev.type === 'error' && ev.message) {
            message.error(ev.message)
          }
        },
        ctrl.signal,
      )
      .catch((e: Error) => {
        if (e.name !== 'AbortError') message.error(e.message)
      })
      .finally(() => setStreaming(false))
  }, [site, logType, query, statusFilter, follow, message])

  useEffect(() => {
    if (!site) return
    startStream()
    return () => abortRef.current?.abort()
  }, [site, startStream])

  useEffect(() => {
    if (preRef.current) preRef.current.scrollTop = preRef.current.scrollHeight
  }, [lines])

  const saveRotate = async () => {
    if (!site) return
    const lease = actions.begin()
    const v = await rotateForm.validateFields()
    if (!lease.current()) return
    try {
      const res = await wave5Api.configureSiteLogRotate(site.id, v)
      message.success(`已配置日志轮转：${res.config_path}`)
      setRotateOpen(false)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <Drawer
      open={site !== null}
      width={860}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      onClose={() => {
        abortRef.current?.abort()
        onClose()
      }}
      title={
        <Flex align="center" gap={8}>
          <span>实时日志流 (tail -f) · {site?.domains[0]}</span>
          <StatusPill tone={streaming ? 'ok' : 'neutral'} label={streaming ? '流式接收中' : '已停止'} />
        </Flex>
      }
      extra={
        <Button size="small" icon={<SettingOutlined />} onClick={() => setRotateOpen(true)}>
          日志轮转配置
        </Button>
      }
    >
      <Flex vertical gap={10}>
        <Flex gap={8} wrap align="center">
          <Segmented
            size="small"
            value={logType}
            onChange={(v) => setLogType(v as 'access' | 'error')}
            options={[
              { value: 'access', label: '访问日志' },
              { value: 'error', label: '错误日志' },
            ]}
          />
          <Input
            size="small"
            style={{ width: 180 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="关键字过滤"
            onPressEnter={startStream}
          />
          <Select
            size="small"
            style={{ width: 120 }}
            allowClear
            placeholder="状态码"
            value={statusFilter || undefined}
            onChange={(v) => setStatusFilter(v ?? '')}
            options={[
              { value: '2xx', label: '2xx' },
              { value: '3xx', label: '3xx' },
              { value: '4xx', label: '4xx' },
              { value: '5xx', label: '5xx' },
            ]}
          />
          <Switch size="small" checked={follow} onChange={setFollow} checkedChildren="Follow" unCheckedChildren="快照" />
          <Button size="small" icon={streaming ? <PauseCircleOutlined /> : <PlayCircleOutlined />} onClick={() => (streaming ? abortRef.current?.abort() : startStream())}>
            {streaming ? '暂停' : '重新连接'}
          </Button>
        </Flex>
        <pre
          ref={preRef}
          className="oh-code-surface"
          style={{ height: 480, overflow: 'auto', padding: 12, margin: 0, whiteSpace: 'pre-wrap' }}
        >
          {lines.length === 0 ? '等待日志输出...' : lines.join('\n')}
        </pre>
      </Flex>
      <Modal open={rotateOpen} title="配置 Nginx 日志轮转 (logrotate)" onCancel={() => setRotateOpen(false)} onOk={() => void saveRotate()} destroyOnHidden>
        <Form form={rotateForm} layout="vertical" initialValues={{ frequency: 'daily', rotate: 14, max_size: '100M', compress: true }}>
          <Form.Item name="frequency" label="轮转周期">
            <Select options={['daily', 'weekly', 'monthly'].map((f) => ({ value: f, label: f }))} />
          </Form.Item>
          <Form.Item name="rotate" label="保留份数">
            <InputNumber min={1} max={365} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="max_size" label="单文件上限">
            <Input className="oh-mono" placeholder="100M" />
          </Form.Item>
          <Form.Item name="compress" label="Gzip 压缩归档" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Drawer>
  )
}

export function SiteFullBackupModal({ site, onClose }: { site: Site | null; onClose: () => void }) {
  const { message } = App.useApp()
  const reads = useRequestScope(site?.id)
  const [storages, setStorages] = useState<BackupStorage[]>([])
  const [records, setRecords] = useState<BackupRecord[]>([])
  const [storageId, setStorageId] = useState<number>()
  const [backingUp, setBackingUp] = useState(false)
  const [restoreRec, setRestoreRec] = useState<BackupRecord | null>(null)

  const load = useCallback(async () => {
    if (!site) return
    const lease = reads.begin()
    if (!lease.current()) return
    const [sts, recs] = await Promise.all([backupApi.storages(), backupApi.records()])
    if (!lease.current()) return
    setStorages(sts)
    setStorageId((cur) => cur ?? sts[0]?.id)
    setRecords(recs.filter((r) => String(r.kind) === 'site' && r.server_id === site.server_id))
  }, [site, reads])

  useEffect(() => {
    if (site) void load()
  }, [site, load])

  if (!site) return null
  const primaryDomain = site.domains[0] || site.name

  return (
    <Modal open title={`整站一键备份与恢复 · ${primaryDomain}`} onCancel={onClose} footer={null} width={680} destroyOnHidden>
      <Flex vertical gap={12}>
        <Flex gap={8} align="center" wrap>
          <Select
            style={{ width: 220 }}
            value={storageId}
            onChange={setStorageId}
            placeholder="选择备份存储"
            options={storages.map((s) => ({ value: s.id, label: s.name }))}
          />
          <Button
            type="primary"
            icon={<SaveOutlined />}
            loading={backingUp}
            onClick={async () => {
              setBackingUp(true)
              try {
                const res = await wave5Api.backupSiteFull(site.id, storageId)
                message.success(`整站备份完成：${res.record.location}`)
                void load()
              } catch (e) {
                message.error((e as Error).message)
              } finally {
                setBackingUp(false)
              }
            }}
          >
            立即整站备份（代码 + Nginx 配置 + 证书元数据）
          </Button>
        </Flex>
        <Table<BackupRecord>
          rowKey="id"
          size="small"
          dataSource={records}
          pagination={false}
          locale={{ emptyText: '暂无整站备份记录' }}
          columns={[
            { title: '时间', dataIndex: 'started_at', render: (ts: number) => <span className="oh-mono oh-tabular">{dayjs.unix(ts).format('MM-DD HH:mm:ss')}</span> },
            { title: '归档路径', dataIndex: 'location', ellipsis: true, render: (l: string) => <span className="oh-mono" style={{ fontSize: 12 }}>{l}</span> },
            { title: '大小', dataIndex: 'size', width: 90, render: (s: number) => <span className="oh-tabular">{formatBytes(s)}</span> },
            { title: '状态', dataIndex: 'status', width: 88, render: (st: string) => <StatusPill tone={st === 'success' ? 'ok' : 'err'} label={st} /> },
            {
              title: '操作',
              key: 'act',
              width: 80,
              render: (_, r) => (
                <Button size="small" danger disabled={r.status !== 'success'} onClick={() => setRestoreRec(r)}>
                  恢复
                </Button>
              ),
            },
          ]}
        />
      </Flex>
      <DangerConfirmModal
        open={restoreRec !== null}
        title={`整站恢复 · ${primaryDomain}`}
        impact="将覆盖目标站点根目录与 Nginx 配置并校验 SHA-256 摘要，恢复前会自动校验完整性。"
        confirmTarget={primaryDomain}
        okText="确认整站恢复"
        onCancel={() => setRestoreRec(null)}
        onConfirm={async () => {
          if (!restoreRec) return
          await wave5Api.restoreSiteFull(site.id, restoreRec.id, primaryDomain)
          message.success('整站恢复完成')
          setRestoreRec(null)
        }}
      />
    </Modal>
  )
}

export function CertInspectAndSyncDrawer({
  open,
  onClose,
}: {
  open: boolean
  sites?: Site[]
  onClose: () => void
}) {
  return (
    <Drawer
      open={open}
      width={780}
      styles={{ wrapper: { maxWidth: '100vw' } }}
      onClose={onClose}
      title={
        <Flex align="center" gap={8}>
          <CrownOutlined style={{ color: 'var(--oh-ee)' }} />
          <span>线上 TLS 握手巡检与证书跨机同步</span>
        </Flex>
      }
    >
      <EEFeaturePreview
        title="证书线上握手巡检与跨机自动同步"
        subtitle="实时拨测线上域名 TLS 证书链与剩余天数，支持将证书原样加密分发至多台节点并按受控枚举钩子安全重载 Nginx / Caddy / Systemd。"
        cards={[
          { title: 'TLS 实时握手巡检', description: '检测实际对外生效证书与链完整性，识别过期、域名不匹配与自签风险。' },
          { title: '受控枚举钩子重载', description: '杜绝任意命令注入，仅允许 nginx_reload / caddy_reload / systemd_reload。' },
          { title: 'SHA-256 原子校验回滚', description: '私钥 0600 落盘并校验摘要，钩子失败自动回滚旧证书保障零中断。' },
        ]}
      />
    </Drawer>
  )
}
