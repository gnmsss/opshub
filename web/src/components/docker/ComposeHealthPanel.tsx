import { useLayoutEffect, useRef, useState } from 'react'
import { Button, Flex } from 'antd'

import { readComposeHealth, type ComposeHealthResult } from '../../composeHealth.mjs'
import FieldHint from '../common/FieldHint'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

export default function ComposeHealthPanel({ server, project, lease, permits, disabled }: {
  server: string
  project: string
  lease: AbortSignal
  permits: () => boolean
  disabled: boolean
}) {
  const [result, setResult] = useState<ComposeHealthResult | null>(null)
  const [loading, setLoading] = useState(false)
  const active = useRef<AbortController | null>(null)
  const mountedLease = useRef<AbortSignal | null>(null)

  useLayoutEffect(() => {
    mountedLease.current = lease
    setResult(null)
    setLoading(false)
    return () => {
      mountedLease.current = null
      active.current?.abort()
      active.current = null
    }
  }, [server, project, lease])

  async function read() {
    if (mountedLease.current !== lease || disabled || active.current || lease.aborted || !permits()) return
    const request = new AbortController()
    active.current = request
    const cancel = () => request.abort()
    lease.addEventListener('abort', cancel, { once:true })
    setResult(null)
    setLoading(true)
    try {
      const value = await readComposeHealth(server, project, request.signal, permits)
      if (active.current === request && !lease.aborted && permits()) setResult(value)
    } finally {
      lease.removeEventListener('abort', cancel)
      if (active.current === request) {
        active.current = null
        if (!lease.aborted && permits()) setLoading(false)
      }
    }
  }

  return (
    <Flex vertical align="flex-start" gap={8}>
      <Flex align="center" gap={8} wrap="wrap">
        <Button size="small" disabled={disabled} loading={loading} onClick={() => void read()}>
          读取容器健康
        </Button>
        {result?.kind === 'unavailable' && (
          <StatusPill tone="neutral" label="此项目的健康观察未启用或不可用" />
        )}
      </Flex>
      {result?.kind === 'error' && (
        <IncidentBanner severity="warning" title="本次健康观察无法核验（没有自动重试）" dismissible={false} />
      )}
      {result?.kind === 'sample' && (
        <div
          style={{
            padding: '10px 12px',
            borderRadius: 8,
            background: 'var(--oh-bg-subtle)',
            border: '1px solid var(--oh-border)',
            width: '100%',
            fontSize: 12,
          }}
        >
          <Flex align="center" gap={8} wrap="wrap" style={{ marginBottom: 6 }}>
            <StatusPill
              tone={result.data.unhealthy > 0 ? 'warn' : 'ok'}
              label={`本次容器健康读数 · 明确读数 ${result.data.observed}`}
            />
            <span className="oh-tabular" style={{ color: 'var(--oh-text-secondary)' }}>
              健康 {result.data.healthy} · 不健康 {result.data.unhealthy} · 检查启动中 {result.data.starting} · 未运行{' '}
              {result.data.not_running}
              {result.data.probe_disabled !== undefined ? ` · 禁用探针 ${result.data.probe_disabled}` : ''}
            </span>
          </Flex>
          <FieldHint>
            未获得可靠状态 {result.data.unknown}；未纳入 {result.data.excluded}
            （范围、身份或检查数量上限）。这是本次观察，不代表项目就绪、预期副本或总体健康；零读数也不等于未部署。
          </FieldHint>
        </div>
      )}
    </Flex>
  )
}
