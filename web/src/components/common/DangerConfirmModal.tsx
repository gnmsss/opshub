import { useRequestScope } from '../../hooks/useRequestScope'
import { useLayoutEffect, useState, type ReactNode } from 'react'
import { Button, Flex, Input, Modal, Typography } from 'antd'
import { ExclamationCircleOutlined } from '@ant-design/icons'

interface Props {
  open: boolean
  title: string
  impact: ReactNode
  diffSummary?: string
  confirmTarget?: string
  confirmLabel?: string
  okText?: string
  danger?: boolean
  loading?: boolean
  extraContent?: ReactNode
  onConfirm: () => Promise<void> | void
  onCancel: () => void
}

/** L2 High-Risk Confirmation Modal: impact scope + optional diff + target-name input confirmation. */
export default function DangerConfirmModal({
  open,
  title,
  impact,
  diffSummary,
  confirmTarget,
  confirmLabel,
  okText = '确认执行',
  danger = true,
  loading = false,
  extraContent,
  onConfirm,
  onCancel,
}: Props) {
  const requests = useRequestScope(JSON.stringify([open, title, confirmTarget]))
  const [typed, setTyped] = useState('')
  const [submitting, setSubmitting] = useState(false)

  useLayoutEffect(() => {
    setTyped('')
    setSubmitting(false)
  }, [open, title, confirmTarget])

  const needsTyping = Boolean(confirmTarget && confirmTarget.length > 0)
  const canConfirm = !needsTyping || typed.trim() === confirmTarget

  const handleOk = async () => {
    if (!canConfirm || submitting || loading) return
    const lease = requests.begin()
    if (!lease.current()) return
    setSubmitting(true)
    try {
      await onConfirm()
    } finally {
      if (lease.current()) setSubmitting(false)
    }
  }

  return (
    <Modal
      open={open}
      onCancel={onCancel}
      width={540}
      destroyOnHidden
      title={
        <Flex align="center" gap={8}>
          <ExclamationCircleOutlined style={{ color: danger ? 'var(--oh-err)' : 'var(--oh-warn)', fontSize: 16 }} />
          <span>{title}</span>
        </Flex>
      }
      footer={
        <Flex justify="end" gap={8}>
          <Button onClick={onCancel} disabled={submitting || loading}>
            取消
          </Button>
          <Button
            type="primary"
            danger={danger}
            loading={submitting || loading}
            disabled={!canConfirm}
            onClick={handleOk}
          >
            {okText}
          </Button>
        </Flex>
      }
    >
      <Flex vertical gap={12} style={{ marginTop: 8 }}>
        <div
          style={{
            padding: '10px 12px',
            borderRadius: 8,
            background: danger ? 'var(--oh-err-soft)' : 'var(--oh-warn-soft)',
            color: 'var(--oh-text-primary)',
            fontSize: 12.5,
            lineHeight: 1.55,
          }}
        >
          {impact}
        </div>

        {diffSummary && (
          <pre
            className="oh-code-surface"
            style={{
              margin: 0,
              padding: '10px 12px',
              maxHeight: 200,
              overflow: 'auto',
              whiteSpace: 'pre-wrap',
            }}
          >
            {diffSummary}
          </pre>
        )}

        {extraContent}

        {needsTyping && (
          <div>
            <Typography.Text style={{ fontSize: 12.5, display: 'block', marginBottom: 6 }}>
              {confirmLabel ?? (
                <>
                  请输入目标名称 <Typography.Text code>{confirmTarget}</Typography.Text> 以确认操作
                </>
              )}
            </Typography.Text>
            <Input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder={confirmTarget}
              autoComplete="off"
              onPressEnter={handleOk}
            />
          </div>
        )}
      </Flex>
    </Modal>
  )
}
