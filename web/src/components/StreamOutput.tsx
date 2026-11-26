import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Button, Collapse, Flex, Modal, Typography } from 'antd'
import { CheckCircleFilled, CloseCircleFilled, LoadingOutlined } from '@ant-design/icons'

import type { StreamEvent } from '../api'
import { useOptionalTaskStream } from '../contexts/TaskStreamContext'
import { setupDiagnosticText } from '../nativeSetup.mjs'
import { finishComposeStream, updateStreamResult, updateStreamTarget, visibleStreamResult } from '../streamResultScope.mjs'
import IncidentBanner from './common/IncidentBanner'
import StatusPill from './common/StatusPill'

interface ServerRun {
  name: string
  log: string
  state: 'running' | 'ok' | 'failed' | 'unknown'
  error?: string
  setupDiagnostic?: unknown
}

export interface StreamJob {
  title: string
  nativeSetup?: boolean
  composeReceipt?: boolean
  servers: { id: string; name: string }[]
  run: (on: (e: StreamEvent) => void) => Promise<void>
  /** Rendered under the logs once everything finished (e.g. access links). */
  footer?: (results: Record<string, ServerRun>, params: Record<string, string> | null) => ReactNode
}

interface StreamResult {
  job: StreamJob
  activation: symbol
  runs: Record<string, ServerRun>
  params: Record<string, string> | null
  finished: boolean
  fatal: string | null
}

// Strip ANSI escapes and apply carriage returns so compose/pull progress
// output reads as plain lines.
const ANSI = /\x1b\[[0-9;?]*[A-Za-z]/g
function clean(s: string) {
  return s
    .replace(ANSI, '')
    .split('\n')
    .map((line) => line.slice(line.lastIndexOf('\r') + 1))
    .join('\n')
}

function LogBox({ text }: { text: string }) {
  const ref = useRef<HTMLPreElement>(null)
  useEffect(() => {
    const el = ref.current
    if (el) el.scrollTop = el.scrollHeight
  }, [text])
  return (
    <pre
      ref={ref}
      className="oh-code-surface"
      style={{
        margin: 0,
        maxHeight: 320,
        overflow: 'auto',
        padding: 12,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-all',
      }}
    >
      {text || '等待输出…'}
    </pre>
  )
}

/** Runs a long operation on one or more servers and shows live per-server output. */
export default function StreamOutput({ job, onClose }: { job: StreamJob | null; onClose: (ok: boolean) => void }) {
  const [view, setView] = useState<StreamResult | null>(null)
  const taskStream = useOptionalTaskStream()
  const taskStreamRef = useRef(taskStream)
  taskStreamRef.current = taskStream
  const activeTaskIdRef = useRef<string | null>(null)

  useEffect(() => {
    if (!job) {
      setView(null)
      activeTaskIdRef.current = null
      return
    }
    let current = true
    const activation = Symbol()
    const runs: Record<string, ServerRun> = {}
    job.servers.forEach((s) => (runs[s.id] = { name: s.name, log: '', state: 'running' }))
    setView({ job, activation, runs, params: null, finished: false, fatal: null })

    const serverLabel = job.servers.map((s) => s.name).join('、')
    const taskId = taskStreamRef.current?.recordTask({
      title: job.title,
      status: 'running',
      detail: serverLabel ? `目标：${serverLabel}` : undefined,
    }) ?? null
    activeTaskIdRef.current = taskId

    const update = (change: (old: StreamResult) => Partial<StreamResult>) => {
      if (!current) return
      setView((old) => updateStreamResult(old, activation, change))
    }
    job
      .run((e) => {
        if (e.type === 'params' && !job.composeReceipt) update(() => ({ params: e.params }))
        if (e.type === 'log' && !job.composeReceipt) update(({ runs }) => updateStreamTarget(runs, e.server_id, (target) => ({
          ...target, log: clean(target.log + e.data),
        })))
        if (e.type === 'done') update(({ runs }) => updateStreamTarget(runs, e.server_id, (target) => ({
          ...target, state: e.ok ? 'ok' : 'failed', error: job.composeReceipt ? undefined : e.error, setupDiagnostic: job.composeReceipt ? undefined : e.setup_diagnostic,
        })))
      })
      .catch((e: Error) => update(({ runs }) => ({
        fatal: job.composeReceipt ? '未能核对 Compose 命令结果' : e.message,
        ...(job.nativeSetup ? {
          runs: Object.fromEntries(Object.entries(runs).map(([id, v]) => [id, v.state === 'running' ? { ...v, state: 'unknown' as const } : v])),
        } : {}),
      })))
      .finally(() => update(({ runs }) => job.composeReceipt ? finishComposeStream(runs) : { finished: true }))
    return () => { current = false }
  }, [job])

  const result = visibleStreamResult(view, job)
  const { runs = {}, params = null, finished = false, fatal = null } = result ?? {}
  const list = Object.entries(runs)
  const allOk = finished && !fatal && list.length > 0 && list.every(([, r]) => r.state === 'ok')
  const okCount = list.filter(([, r]) => r.state === 'ok').length
  const failCount = list.filter(([, r]) => r.state === 'failed' || r.state === 'unknown').length
  const totalCount = list.length

  // Sync progress & terminal status into the topbar TaskStreamDrawer without re-firing on log chunks.
  useEffect(() => {
    const taskId = activeTaskIdRef.current
    if (!taskId || !job || totalCount === 0) return
    if (!finished) {
      if (okCount > 0 || failCount > 0) {
        taskStreamRef.current?.updateTask(taskId, {
          detail: `进度：${okCount + failCount}/${totalCount} 台主机已返回`,
        })
      }
      return
    }
    taskStreamRef.current?.updateTask(taskId, {
      status: allOk ? 'success' : 'failed',
      finishedAt: Date.now(),
      detail: fatal
        ? fatal
        : allOk
          ? `全部 ${totalCount} 台目标已完成`
          : `成功 ${okCount} 台 · 失败/待核对 ${failCount} 台`,
    })
  }, [job, finished, allOk, fatal, okCount, failCount, totalCount])

  const icon = (r: ServerRun) =>
    r.state === 'running' ? (
      <LoadingOutlined />
    ) : r.state === 'ok' ? (
      <CheckCircleFilled style={{ color: job?.composeReceipt ? 'var(--oh-brand)' : 'var(--oh-ok)' }} />
    ) : (
      <CloseCircleFilled style={{ color: 'var(--oh-err)' }} />
    )

  return (
    <Modal
      open={job !== null}
      title={job?.title}
      width={820}
      maskClosable={false}
      closable={finished}
      keyboard={!job?.composeReceipt || finished}
      onCancel={() => { if (!job?.composeReceipt || finished) onClose(allOk) }}
      footer={
        <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
          {taskStream ? (
            <Button size="small" type="text" onClick={() => taskStream.setDrawerOpen(true)}>
              查看后台任务流
            </Button>
          ) : (
            <span />
          )}
          <Button type="primary" disabled={!finished} onClick={() => onClose(allOk)}>
            {finished ? (job?.nativeSetup || job?.composeReceipt) ? '关闭结果' : '完成' : '执行中…'}
          </Button>
        </Flex>
      }
      destroyOnHidden
    >
      <Flex vertical gap={10}>
        {fatal && <IncidentBanner severity="error" title={fatal} dismissible={false} />}
        {job?.composeReceipt && allOk && (
          <div>
            <StatusPill
              tone="ok"
              label="已确认命令成功退出"
              tooltip="退出回执不代表容器健康、服务就绪或项目当前状态。关闭此结果不会再次执行命令。"
            />
          </div>
        )}
        {job?.composeReceipt && finished && !allOk && (
          <IncidentBanner
            severity="warning"
            title="Compose 结果需核对：关闭结果不会撤回操作，请在原服务器核对操作回执，不要重复提交。"
            dismissible={false}
          />
        )}
        {job?.nativeSetup && finished && !allOk && (
          <IncidentBanner
            severity="warning"
            title={`${setupDiagnosticText(list.length === 1 && !fatal ? list[0][1].setupDiagnostic : null)}（关闭显示不撤回操作，请人工核对远端公共配置及环境记录。）`}
            dismissible={false}
          />
        )}
        <Collapse
          defaultActiveKey={list.map(([id]) => id)}
          items={list.map(([id, r]) => ({
            key: id,
            label: (
              <Flex gap={8} align="center">
                {icon(r)}
                <span>{r.name}</span>
                {r.state === 'unknown' && <Typography.Text type="warning">结果未知，需人工核查</Typography.Text>}
                {r.state === 'failed' && <Typography.Text type="danger">{job?.composeReceipt ? '命令结果需核对' : r.error}</Typography.Text>}
              </Flex>
            ),
            children: job?.composeReceipt
              ? <Typography.Text type="secondary">这里只显示命令回执，不展示原始输出。</Typography.Text>
              : <LogBox text={r.log} />,
          }))}
        />
        {finished && job?.footer && <div style={{ marginTop: 6 }}>{job.footer(runs, params)}</div>}
      </Flex>
    </Modal>
  )
}
