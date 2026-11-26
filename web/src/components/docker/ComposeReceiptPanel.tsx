import { useEffect, useState } from 'react'
import { Button, Flex, Space, Spin, Tag, Typography } from 'antd'

import { currentComposeReceiptState, readComposeReceipts, type ComposeReceiptResult } from '../../composeReceipts.mjs'
import FieldHint from '../common/FieldHint'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

/** Selected server only. This tab deliberately does not use Docker overview. */
export default function ComposeReceiptPanel({ server }: { server: string }) {
  const [generation, setGeneration] = useState(0)
  const [result, setResult] = useState<ComposeReceiptResult | null>(null)
  const current = currentComposeReceiptState(server, generation, result)
  useEffect(() => {
    const controller = new AbortController()
    void readComposeReceipts(server, controller.signal).then((read) => {
      if (!controller.signal.aborted) setResult({ server, generation, ...read })
    }).catch(() => {
      if (!controller.signal.aborted) setResult({ server, generation, state: 'error' })
    })
    return () => controller.abort()
  }, [server, generation])

  return (
    <Flex vertical gap={12}>
      <Flex align="center" justify="space-between" wrap="wrap" gap={8}>
        <Flex align="center" gap={8} wrap="wrap">
          {current.state === 'ready' && current.projects.length === 0 && (
            <StatusPill
              tone="ok"
              label="无已记录的未结清 Compose 操作"
              tooltip="这不是外部操作或历史结果已核验的证明。"
            />
          )}
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            打开或刷新时读取控制端记录，不是实时状态；此回执面板不会连接 Docker 或再次执行。
          </Typography.Text>
        </Flex>
        <Button size="small" onClick={() => setGeneration((n) => n + 1)} disabled={current.state === 'loading'}>
          刷新回执
        </Button>
      </Flex>
      {current.state === 'loading' && <Space role="status"><Spin size="small" />读取 Compose 回执…</Space>}
      {current.state === 'denied' && <IncidentBanner severity="warning" title="当前会话无权读取回执" dismissible={false} />}
      {current.state === 'missing' && <IncidentBanner severity="warning" title="该服务器不可读取 Compose 回执" dismissible={false} />}
      {current.state === 'error' && (
        <IncidentBanner severity="warning" title="暂时无法读取回执；这不代表没有未结清操作。" dismissible={false} />
      )}
      {current.state === 'ready' && current.projects.length > 0 && (
        <Flex vertical gap={8}>
          <IncidentBanner
            severity="warning"
            title="下列项目仍有未结清操作，结果需核对（即使项目不在容器列表中，也不要重试）"
            dismissible={false}
          />
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 8,
              background: 'var(--oh-bg-subtle)',
              border: '1px solid var(--oh-border)',
            }}
          >
            <Space wrap>{current.projects.map((name) => <Tag key={name}>{name}</Tag>)}</Space>
            <FieldHint>
              操作可能仍在执行、已经改变部分状态，或没有确认回执。
              {current.truncated ? ' 只显示前 100 个项目，列表并不完整。' : ''}
            </FieldHint>
          </div>
        </Flex>
      )}
    </Flex>
  )
}
