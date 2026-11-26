import type { ReactNode } from 'react'
import { Tooltip } from 'antd'
import { QuestionCircleOutlined } from '@ant-design/icons'

export type StatusTone = 'ok' | 'warn' | 'err' | 'brand' | 'ee' | 'neutral'

const TONE_VARS: Record<StatusTone, { bg: string; fg: string }> = {
  ok: { bg: 'var(--oh-ok-soft)', fg: 'var(--oh-ok)' },
  warn: { bg: 'var(--oh-warn-soft)', fg: 'var(--oh-warn)' },
  err: { bg: 'var(--oh-err-soft)', fg: 'var(--oh-err)' },
  brand: { bg: 'var(--oh-brand-soft)', fg: 'var(--oh-brand)' },
  ee: { bg: 'var(--oh-ee-soft)', fg: 'var(--oh-ee)' },
  neutral: { bg: 'var(--oh-neutral-soft)', fg: 'var(--oh-text-secondary)' },
}

interface Props {
  tone?: StatusTone
  label: ReactNode
  tooltip?: ReactNode
  dot?: boolean
  mono?: boolean
}

/** L0 Ambient Status Pill: 6px colored dot + concise label + optional `?` Tooltip. */
export default function StatusPill({ tone = 'neutral', label, tooltip, dot = true, mono = false }: Props) {
  const { bg, fg } = TONE_VARS[tone]
  return (
    <span
      className={mono ? 'oh-mono oh-tabular' : 'oh-tabular'}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: '2px 8px',
        borderRadius: 999,
        fontSize: 11.5,
        fontWeight: 600,
        lineHeight: 1.45,
        whiteSpace: 'nowrap',
        background: bg,
        color: fg,
      }}
    >
      {dot && (
        <span
          style={{
            width: 6,
            height: 6,
            borderRadius: '50%',
            background: 'currentColor',
            flexShrink: 0,
          }}
        />
      )}
      <span>{label}</span>
      {tooltip && (
        <Tooltip title={tooltip}>
          <QuestionCircleOutlined style={{ fontSize: 11, opacity: 0.78, cursor: 'help' }} />
        </Tooltip>
      )}
    </span>
  )
}
