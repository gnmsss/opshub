import type { ReactNode } from 'react'

interface Props {
  children: ReactNode
}

/** L1 Lightweight Hint: 12px muted single-line helper text (<= 30 chars recommended). */
export default function FieldHint({ children }: Props) {
  return (
    <div
      style={{
        fontSize: 12,
        lineHeight: 1.45,
        color: 'var(--oh-text-muted)',
        marginTop: 4,
      }}
    >
      {children}
    </div>
  )
}
