import { useEffect, useState } from 'react'
import { Button, Flex, Spin } from 'antd'

import { readExactComposeReceipt, type ExactComposeReceipt } from '../../composeReceipts.mjs'
import FieldHint from '../common/FieldHint'
import IncidentBanner from '../common/IncidentBanner'
import StatusPill from '../common/StatusPill'

export default function ComposeExactReceiptPanel({ server, audit, onExit }: {
  server: string
  audit: string
  onExit: () => void
}) {
  const [receipt, setReceipt] = useState<ExactComposeReceipt | { state: 'error' } | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    void readExactComposeReceipt(server, audit, controller.signal)
      .then((result) => { if (!controller.signal.aborted) setReceipt(result) })
      .catch(() => { if (!controller.signal.aborted) setReceipt({ state: 'error' }) })
    return () => controller.abort()
  }, [server, audit])

  return (
    <Flex vertical gap={12}>
      <div><Button size="small" onClick={onExit}>查看这台服务器的未结清项目</Button></div>
      {!receipt && <span role="status"><Spin size="small" /> 正在核对这一次操作…</span>}
      {receipt?.state === 'completed' && (
        <div
          style={{
            padding: '10px 12px',
            borderRadius: 8,
            background: 'var(--oh-bg-subtle)',
            border: '1px solid var(--oh-border)',
          }}
        >
          <StatusPill tone="ok" label="已确认这一次命令成功退出" />
          <FieldHint>
            项目 {receipt.project} · {receipt.action}：控制端收到该次操作全部步骤的成功退出，并保存了完成回执。不代表容器健康、服务就绪或项目当前状态，也不会再次执行。
          </FieldHint>
        </div>
      )}
      {receipt?.state === 'unresolved' && (
        <IncidentBanner
          severity="warning"
          title={`这一次操作尚未结清：项目 ${receipt.project} · ${receipt.action}（操作可能已执行全部或部分步骤，请核查，不要重试）`}
          dismissible={false}
        />
      )}
      {receipt?.state === 'missing' && (
        <div
          style={{
            padding: '10px 12px',
            borderRadius: 8,
            background: 'var(--oh-bg-subtle)',
            border: '1px solid var(--oh-border)',
          }}
        >
          <StatusPill tone="neutral" label="没有可核对的这一次操作回执" />
          <FieldHint>
            只支持原操作者，且只保留每个项目当前的一条回执。不能据此判断操作结果，请勿盲目重试。
          </FieldHint>
        </div>
      )}
      {receipt?.state === 'denied' && <IncidentBanner severity="warning" title="当前会话无权核对" dismissible={false} />}
      {receipt?.state === 'error' && (
        <IncidentBanner severity="warning" title="核对失败，不能据此判断操作结果" dismissible={false} />
      )}
    </Flex>
  )
}
