import { useEffect, useImperativeHandle, useLayoutEffect, useRef, useState, forwardRef } from 'react'
import { Button, Flex, Typography } from 'antd'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'

import { getTerminalTheme } from '../theme/tokens'
import { useOpsHubTheme } from '../theme/ThemeProvider'

type State = 'connecting' | 'open' | 'closed'

export interface TerminalViewHandle {
  clear: () => void
  reconnect: () => void
  focus: () => void
  sendInput: (data: string) => void
}

interface Props {
  serverId: string
  active: boolean
  container?: string
  fontSize?: number
  onTitle?: (title: string) => void
  onStateChange?: (state: State) => void
}

/** One interactive shell session on a server, over a WebSocket. */
const TerminalView = forwardRef<TerminalViewHandle, Props>(function TerminalView(
  { serverId, active, container, fontSize = 14, onTitle, onStateChange },
  ref,
) {
  const { resolved } = useOpsHubTheme()
  const box = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const [state, setState] = useState<State>('connecting')
  const [attempt, setAttempt] = useState(0)
  const onTitleRef = useRef(onTitle)
  const onStateRef = useRef(onStateChange)
  onTitleRef.current = onTitle
  onStateRef.current = onStateChange

  useImperativeHandle(ref, () => ({
    clear: () => termRef.current?.clear(),
    reconnect: () => setAttempt((a) => a + 1),
    focus: () => termRef.current?.focus(),
    sendInput: (data: string) => {
      const ws = wsRef.current
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data))
      }
      termRef.current?.focus()
    },
  }))

  useEffect(() => {
    onStateRef.current?.(state)
  }, [state])

  useEffect(() => {
    const el = box.current!
    const term = new Terminal({
      cursorBlink: true,
      fontSize,
      fontFamily: '"JetBrains Mono", Menlo, Monaco, Consolas, monospace',
      scrollback: 10000,
      theme: getTerminalTheme(resolved),
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(el)
    fitRef.current = fit
    const safeFit = () => {
      if (el.clientWidth > 0 && el.clientHeight > 0) fit.fit()
    }
    safeFit()
    termRef.current = term
    setState('connecting')

    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const ws = new WebSocket(
      `${proto}://${location.host}/api/servers/${serverId}/terminal?cols=${term.cols}&rows=${term.rows}` +
        (container ? `&container=${encodeURIComponent(container)}` : ''),
    )
    ws.binaryType = 'arraybuffer'
    wsRef.current = ws
    const enc = new TextEncoder()

    ws.onopen = () => {
      setState('open')
      term.focus()
    }
    ws.onmessage = (e) => {
      if (typeof e.data === 'string') {
        const m = JSON.parse(e.data) as {
          type: string
          code?: number
          message?: string
          rule?: string
          reason?: string
          proposal_id?: string
        }
        if (m.type === 'exit') term.write(`\r\n\x1b[90m[会话已结束，退出码 ${m.code}]\x1b[0m\r\n`)
        if (m.type === 'error') term.write(`\r\n\x1b[31m${m.message}\x1b[0m\r\n`)
        if (m.type === 'command_blocked') {
          const detail = m.reason || m.message || '命中高危命令拦截策略，指令未下发至宿主机'
          const suffix = m.proposal_id ? ` (审批提案 ${m.proposal_id})` : ''
          term.write(`\r\n\x1b[31m[OpsHub 堡垒机阻断${m.rule ? ` · ${m.rule}` : ''}] ${detail}${suffix}\x1b[0m\r\n`)
        }
        return
      }
      term.write(new Uint8Array(e.data as ArrayBuffer))
    }
    ws.onclose = () => setState('closed')

    const subs = [
      term.onData((d) => ws.readyState === WebSocket.OPEN && ws.send(enc.encode(d))),
      term.onResize(({ cols, rows }) => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols, rows }))
      }),
      term.onTitleChange((t) => onTitleRef.current?.(t)),
    ]
    const ro = new ResizeObserver(safeFit)
    ro.observe(el)

    return () => {
      ro.disconnect()
      subs.forEach((s) => s.dispose())
      ws.close()
      if (wsRef.current === ws) wsRef.current = null
      term.dispose()
      termRef.current = null
      fitRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverId, container, attempt])

  useLayoutEffect(() => {
    if (!termRef.current) return
    termRef.current.options.theme = getTerminalTheme(resolved)
  }, [resolved])

  useEffect(() => {
    if (!termRef.current) return
    termRef.current.options.fontSize = fontSize
    if (box.current && box.current.clientWidth > 0 && box.current.clientHeight > 0) {
      fitRef.current?.fit()
    }
  }, [fontSize])

  useEffect(() => {
    if (active) termRef.current?.focus()
  }, [active])

  return (
    <div
      style={{
        position: 'relative',
        height: '100%',
        background: 'var(--oh-code-bg)',
        borderRadius: 8,
        padding: 8,
        border: '1px solid var(--oh-border)',
      }}
    >
      <div ref={box} style={{ height: '100%', width: '100%' }} />
      {state === 'closed' && (
        <Flex
          align="center"
          gap={12}
          style={{
            position: 'absolute',
            right: 16,
            bottom: 16,
            background: 'var(--oh-bg-surface)',
            border: '1px solid var(--oh-border-strong)',
            padding: '8px 12px',
            borderRadius: 8,
          }}
        >
          <Typography.Text>终端连接已断开</Typography.Text>
          <Button size="small" type="primary" onClick={() => setAttempt((a) => a + 1)}>
            重新连接
          </Button>
        </Flex>
      )}
    </div>
  )
})

export default TerminalView
