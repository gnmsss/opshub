import { useEffect, useLayoutEffect, useRef } from 'react'
import { Modal } from 'antd'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'

import { getTerminalTheme } from '../../theme/tokens'
import { useOpsHubTheme } from '../../theme/ThemeProvider'

export interface LogsTarget {
  serverId: string
  containerId: string
  name: string
}

function LogsView({ target }: { target: LogsTarget }) {
  const { resolved } = useOpsHubTheme()
  const box = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)

  useEffect(() => {
    const term = new Terminal({
      convertEol: true,
      disableStdin: true,
      scrollback: 20000,
      fontSize: 13,
      fontFamily: '"JetBrains Mono", Menlo, Monaco, Consolas, monospace',
      theme: getTerminalTheme(resolved),
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(box.current!)
    fit.fit()
    termRef.current = term
    const ro = new ResizeObserver(() => box.current?.clientWidth && fit.fit())
    ro.observe(box.current!)

    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const ws = new WebSocket(
      `${proto}://${location.host}/api/servers/${target.serverId}/docker/containers/${target.containerId}/logs?tail=1000`,
    )
    ws.binaryType = 'arraybuffer'
    let active = true
    ws.onmessage = (e) => {
      if (!active) return
      if (typeof e.data === 'string') {
        const m = JSON.parse(e.data) as { type: string; message?: string }
        if (m.type === 'end') term.write('\r\n\x1b[90m[日志流已结束]\x1b[0m\r\n')
        if (m.type === 'error') term.write(`\r\n\x1b[31m${m.message}\x1b[0m\r\n`)
        return
      }
      term.write(new Uint8Array(e.data as ArrayBuffer))
    }
    ws.onerror = () => active && term.write('\r\n\x1b[31m连接失败\x1b[0m\r\n')
    return () => {
      active = false
      ro.disconnect()
      ws.close()
      term.dispose()
      termRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target])

  useLayoutEffect(() => {
    if (termRef.current) termRef.current.options.theme = getTerminalTheme(resolved)
  }, [resolved])

  return (
    <div
      style={{
        background: 'var(--oh-code-bg)',
        border: '1px solid var(--oh-code-border)',
        padding: 8,
        borderRadius: 8,
        height: 'clamp(340px, 68dvh, 760px)',
      }}
    >
      <div ref={box} style={{ height: '100%' }} />
    </div>
  )
}

/** Live-tailing container logs (last 1000 lines, then follows). */
export default function LogsModal({ target: candidate, onClose, scopeServerId }: { scopeServerId?: string; target: LogsTarget | null; onClose: () => void }) {
  const target = candidate && (!scopeServerId || candidate.serverId === scopeServerId) ? candidate : null
  return (
    <Modal
      open={target !== null}
      onCancel={onClose}
      footer={null}
      width="90vw"
      style={{ top: 24 }}
      title={target && `日志：${target.name}（实时）`}
      destroyOnHidden
    >
      {target && <LogsView target={target} />}
    </Modal>
  )
}
