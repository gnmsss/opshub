import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import { Button, Flex } from 'antd'
import {
  beginComposeByCapability, dismissConfirmedComposeTicket, readComposeCapability, readSavedComposeTicket,
  storedComposeTicket, ticketBelongsToView, type ComposeSavedTicket, type ComposeTicketCapability,
  type ComposeTicketPhase,
} from '../../composeTicketClient.mjs'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

type Panel =
  | { kind: 'loading' }
  | { kind: 'error' }
  | { kind: 'ready'; cap: ComposeTicketCapability; record: ComposeSavedTicket | null;
      phase: ComposeTicketPhase | 'read_error' | 'other_target' | 'disabled' | 'waiting' | null }

function browser(signal: AbortSignal) {
  return { signal, storage: window.localStorage, locks: navigator.locks }
}

export function useComposeTicketPanel(server?: string) {
  const [panel, setPanel] = useState<Panel>({ kind: 'loading' })
  const currentPanel = useRef<Panel>(panel)
  const show = useCallback((next: Panel) => {
    currentPanel.current = next
    setPanel(next)
  }, [])
  const [busy, setBusy] = useState(false)
  const reading = useRef<AbortController | null>(null)
  const action = useRef<AbortController | null>(null)
  const mounted = useRef(false)

  const refresh = useCallback(async () => {
    if (!mounted.current || action.current) return
    reading.current?.abort()
    const c = new AbortController()
    reading.current = c
    show({ kind: 'loading' })
    try {
      const cap = await readComposeCapability(c.signal)
      if (c.signal.aborted) return
      const deps = browser(c.signal)
      const record = storedComposeTicket(cap.actor, deps.storage)
      if (cap.enabled && !deps.locks?.request && !record) {
        throw new Error('浏览器不支持锁')
      }
      let phase: Extract<Panel, {kind:'ready'}>['phase'] = null
      if (record && !ticketBelongsToView(record, cap.actor, server)) phase = 'other_target'
      else if (record && !cap.enabled) phase = 'disabled'
      else if (record) {
        try { phase = (await readSavedComposeTicket(record, deps)).phase }
        catch { phase = 'read_error' }
      }
      if (reading.current === c && !c.signal.aborted) show({ kind: 'ready', cap, record, phase })
    } catch {
      if (reading.current === c && !c.signal.aborted) show({ kind: 'error' })
    } finally {
      if (reading.current === c) reading.current = null
    }
  }, [server, show])

  // End the scope in the commit that removes the view, before a stale
  // confirmation or transport callback can act against a later target.
  useLayoutEffect(() => {
    mounted.current = true
    void refresh()
    return () => {
      mounted.current = false
      reading.current?.abort()
      reading.current = null
      action.current?.abort()
      action.current = null
    }
  }, [refresh])

  const invoke = async (target: string, project: string, name: string, expected: Panel, lease: AbortSignal,
    legacy: (actor: string) => void) => {
    if (!mounted.current || action.current || currentPanel.current !== expected || expected.kind !== 'ready' ||
        expected.record || lease.aborted || (server !== undefined && server !== target)) return
    const c = new AbortController()
    const stop = () => c.abort()
    lease.addEventListener('abort', stop, { once: true })
    action.current = c
    setBusy(true)
    try {
      await beginComposeByCapability(expected.cap, { server:target, project, action:name }, browser(c.signal), (actor) => {
        if (action.current === c && !c.signal.aborted && !lease.aborted) legacy(actor)
      }, (record) => {
        if (action.current === c && !c.signal.aborted) show({ kind: 'ready', cap: expected.cap, record, phase: 'waiting' })
      })
    } catch (e) {
      if (!c.signal.aborted) throw e
    } finally {
      lease.removeEventListener('abort', stop)
      if (action.current === c) {
        action.current = null
        if (mounted.current) {
          setBusy(false)
          void refresh()
        }
      }
    }
  }

  const closeConfirmed = async (onError: (error: unknown) => void) => {
    if (!mounted.current || action.current || currentPanel.current !== panel || panel.kind !== 'ready' || !panel.cap.enabled ||
        !panel.record || !ticketBelongsToView(panel.record, panel.cap.actor, server) ||
        (panel.phase !== 'completed' && panel.phase !== 'not_started')) return
    const c = new AbortController()
    action.current = c
    setBusy(true)
    try {
      const cap = await readComposeCapability(c.signal)
      if (!cap.enabled || cap.actor !== panel.record.actor) throw new Error('当前会话或预览状态已变化')
      await dismissConfirmedComposeTicket(panel.record, browser(c.signal))
    } catch (e) {
      if (mounted.current && action.current === c && !c.signal.aborted) onError(e)
    } finally {
      if (action.current === c) {
        action.current = null
        if (mounted.current) {
          setBusy(false)
          void refresh()
        }
      }
    }
  }
  return { panel, busy, invoke, closeConfirmed, refresh }
}

const descriptions: Record<NonNullable<Extract<Panel, {kind:'ready'}>['phase']>, string> = {
  waiting: '票据已写入，正在等待这一次请求的答复。离开页面不代表远端操作已取消。',
  completed: '控制端已确认该次命令成功退出，不代表容器健康、服务就绪或项目当前状态。核对回执不会再次执行。',
  not_started: '控制端已确认这份票据未派发。',
  unresolved: '可能仍在执行、已部分执行，或未收到结果。请只核对，不要重试。',
  prepared: '只确认票据曾准备，不能确认浏览器是否送达执行请求。不要重发。',
  missing: '该票据可能已过期、不再可读或范围已变。不能据此认定未执行，不要重试。',
  read_error: '暂时不能核对结果。请只刷新状态，不要重试。',
  other_target: '本浏览器有一份其他服务器的票据。可从对应服务器或 Compose 总览核对。',
  disabled: '服务器已关闭预览，但浏览器仍留有未确认的票据。这时不退回旧操作入口。',
}

export function ComposeTicketPanel({ panel, busy, refresh, closeConfirmed, onError }: ReturnType<typeof useComposeTicketPanel> & {
  onError: (error: unknown) => void
}) {
  if (panel.kind === 'ready' && !panel.cap.enabled && !panel.record) return null
  if (panel.kind === 'loading') {
    return <StatusPill tone="brand" label="正在核对 Compose 操作入口…" />
  }
  if (panel.kind === 'error') {
    return (
      <IncidentBanner
        severity="warning"
        title="Compose 状态或浏览器存储无法核验，为避免重复执行，当前不接受操作。"
        dismissible={false}
        action={<Button size="small" onClick={() => void refresh()}>重新核对</Button>}
      />
    )
  }
  if (!panel.record) {
    return (
      <StatusPill
        tone="ok"
        label="Compose 单次票据预览已启用"
        tooltip="执行前先保存票据；响应中断后只读取这次结果，不自动重试。"
      />
    )
  }
  const terminal = panel.phase === 'completed' || panel.phase === 'not_started'
  const verifiedScope = terminal || panel.phase === 'prepared' || panel.phase === 'unresolved'
  const scopePrefix = verifiedScope ? `项目 ${panel.record.project} · ${panel.record.action} — ` : ''
  const detailText = panel.phase ? descriptions[panel.phase] : '请先核对，暂不重复操作。'

  if (terminal) {
    return (
      <Flex
        align="center"
        justify="space-between"
        wrap="wrap"
        gap={8}
        style={{
          padding: '8px 12px',
          borderRadius: 8,
          background: 'var(--oh-bg-subtle)',
          border: '1px solid var(--oh-border)',
        }}
      >
        <Flex align="center" gap={8} wrap="wrap" style={{ minWidth: 0, flex: 1 }}>
          <StatusPill tone="ok" label="已取得单次 Compose 票据结果" tooltip={detailText} />
          <span style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>
            {scopePrefix}{detailText}
          </span>
        </Flex>
        <Flex wrap gap={6}>
          <Button size="small" disabled={busy} onClick={() => void refresh()}>只读刷新</Button>
          <Button size="small" disabled={busy} onClick={() => void closeConfirmed(onError)}>关闭本地结果</Button>
        </Flex>
      </Flex>
    )
  }

  return (
    <IncidentBanner
      severity="warning"
      title={`已保存一份待核对的 Compose 票据：${scopePrefix}${detailText}`}
      dismissible={false}
      action={
        <Button size="small" disabled={busy} onClick={() => void refresh()}>
          只读刷新
        </Button>
      }
    />
  )
}
