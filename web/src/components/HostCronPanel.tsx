import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router'
import { App, Button, Drawer, Flex, Space, Switch, Table, Tag, Tooltip, Typography } from 'antd'
import { HistoryOutlined, PlayCircleOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import dayjs from 'dayjs'

import { wave2Api, type CronExecutionRecord, type CronJobRecord } from '../services/wave2Api'
import StatusPill from './common/StatusPill'

interface Props {
  serverId: string
  online?: boolean
}

const TYPE_LABEL: Record<string, string> = {
  shell: 'Shell 脚本',
  url: 'URL 巡检',
  log_rotate: '日志切割',
  backup_trigger: '触发备份',
}

export default function HostCronPanel({ serverId, online = true }: Props) {
  const { message } = App.useApp()
  const nav = useNavigate()
  const [jobs, setJobs] = useState<CronJobRecord[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [execJob, setExecJob] = useState<CronJobRecord | null>(null)
  const [executions, setExecutions] = useState<CronExecutionRecord[]>([])
  const [execLoading, setExecLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await wave2Api.listCronJobs({ server_id: serverId })
      setJobs(Array.isArray(res.items) ? res.items : [])
    } catch {
      // handled globally
    } finally {
      setLoading(false)
    }
  }, [serverId])

  useEffect(() => {
    void load()
  }, [load])

  const openLogs = async (job: CronJobRecord) => {
    setExecJob(job)
    setExecLoading(true)
    try {
      const res = await wave2Api.listCronExecutions(job.id, 1, 20)
      setExecutions(Array.isArray(res.items) ? res.items : [])
    } catch {
      setExecutions([])
    } finally {
      setExecLoading(false)
    }
  }

  return (
    <Flex vertical gap={12}>
      <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
        <StatusPill
          tone={jobs.length > 0 ? 'ok' : 'neutral'}
          label={`该主机已绑定 ${jobs.length} 条计划任务`}
        />
        <Space>
          <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            刷新
          </Button>
          <Button size="small" type="primary" icon={<PlusOutlined />} onClick={() => nav('/cron')}>
            前往计划任务中心管理
          </Button>
        </Space>
      </Flex>

      <Table<CronJobRecord>
        rowKey="id"
        size="small"
        loading={loading}
        pagination={false}
        scroll={{ x: 'max-content' }}
        dataSource={jobs}
        locale={{ emptyText: '该主机暂无计划任务，可点击右上角前往「计划任务」新建' }}
        columns={[
          {
            title: '任务名称',
            key: 'name',
            render: (_, r) => (
              <Space size={6}>
                <strong>{r.name}</strong>
                <Tag>{TYPE_LABEL[r.task_type] ?? r.task_type}</Tag>
              </Space>
            ),
          },
          {
            title: 'Cron 表达式',
            dataIndex: 'cron_expr',
            width: 145,
            render: (expr: string) => <span className="oh-mono oh-tabular">{expr}</span>,
          },
          {
            title: '最近状态',
            key: 'last',
            width: 165,
            render: (_, r) =>
              r.last_run_at ? (
                <Space size={6}>
                  <StatusPill
                    tone={r.last_status === 'succeeded' ? 'ok' : r.last_status === 'failed' ? 'err' : 'warn'}
                    label={r.last_status === 'succeeded' ? '成功' : r.last_status === 'failed' ? '失败' : r.last_status}
                  />
                  <span className="oh-mono oh-tabular" style={{ fontSize: 11.5, color: 'var(--oh-text-muted)' }}>
                    {dayjs.unix(r.last_run_at).format('MM-DD HH:mm')}
                  </span>
                </Space>
              ) : (
                <Typography.Text type="secondary">未执行</Typography.Text>
              ),
          },
          {
            title: '启用',
            dataIndex: 'enabled',
            width: 75,
            render: (on: boolean, r) => (
              <Switch
                size="small"
                checked={on}
                loading={busyId === r.id}
                onChange={async (v) => {
                  setBusyId(r.id)
                  try {
                    await wave2Api.toggleCronJob(r.id, v)
                    await load()
                  } finally {
                    setBusyId(null)
                  }
                }}
              />
            ),
          },
          {
            title: '操作',
            key: 'act',
            width: 120,
            render: (_, r) => (
              <Space size={4}>
                <Tooltip title={online ? '立即执行' : '主机离线'}>
                  <Button
                    size="small"
                    type="text"
                    disabled={!online}
                    loading={busyId === r.id}
                    icon={<PlayCircleOutlined />}
                    onClick={async () => {
                      setBusyId(r.id)
                      try {
                        const res = await wave2Api.runCronJobNow(r.id)
                        message.success(`执行完成（${res.status}，exit ${res.exit_code}）`)
                        await load()
                      } finally {
                        setBusyId(null)
                      }
                    }}
                  />
                </Tooltip>
                <Tooltip title="执行日志">
                  <Button size="small" type="text" icon={<HistoryOutlined />} onClick={() => void openLogs(r)} />
                </Tooltip>
              </Space>
            ),
          },
        ]}
      />

      <Drawer
        open={execJob !== null}
        title={`执行历史 · ${execJob?.name ?? ''}`}
        width={720}
        styles={{ wrapper: { maxWidth: '100vw' } }}
        onClose={() => setExecJob(null)}
      >
        <Table<CronExecutionRecord>
          rowKey="id"
          size="small"
          loading={execLoading}
          pagination={false}
          dataSource={executions}
          expandable={{
            expandedRowRender: (r) => (
              <pre
                className="oh-code-surface"
                style={{ maxHeight: 220, overflow: 'auto', margin: 0, padding: 10, whiteSpace: 'pre-wrap' }}
              >
                {r.output_text || '（无输出）'}
              </pre>
            ),
          }}
          columns={[
            {
              title: '时间',
              dataIndex: 'started_at',
              render: (ts: number) => <span className="oh-mono oh-tabular">{dayjs.unix(ts).format('MM-DD HH:mm:ss')}</span>,
            },
            {
              title: '状态',
              dataIndex: 'status',
              render: (st: string) => (
                <StatusPill tone={st === 'succeeded' ? 'ok' : st === 'failed' ? 'err' : 'warn'} label={st} />
              ),
            },
            {
              title: '耗时',
              dataIndex: 'duration_ms',
              render: (ms: number) => <span className="oh-mono oh-tabular">{ms} ms</span>,
            },
          ]}
        />
      </Drawer>
    </Flex>
  )
}
