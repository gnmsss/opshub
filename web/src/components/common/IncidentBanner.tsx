import { useState, type ReactNode } from 'react'
import { Button, Flex } from 'antd'
import { CheckCircleFilled, CloseOutlined, ExclamationCircleFilled, InfoCircleFilled, WarningFilled } from '@ant-design/icons'

interface Props {
  severity?: 'error' | 'warning' | 'info' | 'success'
  title: ReactNode
  description?: ReactNode
  action?: ReactNode
  dismissible?: boolean
}

/** L3 Real Incident Banner: single dismissible strip using semantic --oh-* tokens. */
export default function IncidentBanner({ severity = 'warning', title, description, action, dismissible = true }: Props) {
  const [dismissed, setDismissed] = useState(false)
  if (dismissed) return null

  const fg =
    severity === 'error'
      ? 'var(--oh-err)'
      : severity === 'info'
        ? 'var(--oh-brand)'
        : severity === 'success'
          ? 'var(--oh-ok)'
          : 'var(--oh-warn)'
  const bg =
    severity === 'error'
      ? 'var(--oh-err-soft)'
      : severity === 'info'
        ? 'var(--oh-brand-soft)'
        : severity === 'success'
          ? 'var(--oh-ok-soft)'
          : 'var(--oh-warn-soft)'

  const icon =
    severity === 'error' ? (
      <ExclamationCircleFilled style={{ color: fg, fontSize: 14, flexShrink: 0 }} />
    ) : severity === 'info' ? (
      <InfoCircleFilled style={{ color: fg, fontSize: 14, flexShrink: 0 }} />
    ) : severity === 'success' ? (
      <CheckCircleFilled style={{ color: fg, fontSize: 14, flexShrink: 0 }} />
    ) : (
      <WarningFilled style={{ color: fg, fontSize: 14, flexShrink: 0 }} />
    )

  return (
    <Flex
      align="center"
      justify="space-between"
      gap={12}
      wrap="wrap"
      role="alert"
      style={{
        padding: '8px 14px',
        borderRadius: 8,
        background: bg,
        border: `1px solid ${fg}`,
        color: 'var(--oh-text-primary)',
        fontSize: 12.5,
      }}
    >
      <Flex align="flex-start" gap={8} style={{ minWidth: 0, flex: 1 }}>
        <span style={{ marginTop: 2 }}>{icon}</span>
        <Flex vertical gap={2} style={{ minWidth: 0, flex: 1 }}>
          <span style={{ fontWeight: 500 }}>{title}</span>
          {description && (
            <span style={{ fontSize: 12, color: 'var(--oh-text-secondary)' }}>{description}</span>
          )}
        </Flex>
      </Flex>
      <Flex align="center" gap={8} style={{ flexShrink: 0 }}>
        {action}
        {dismissible && (
          <Button
            type="text"
            size="small"
            icon={<CloseOutlined />}
            aria-label="关闭提示"
            onClick={() => setDismissed(true)}
            style={{ color: 'var(--oh-text-secondary)' }}
          />
        )}
      </Flex>
    </Flex>
  )
}
