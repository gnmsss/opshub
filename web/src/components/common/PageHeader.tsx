import type { ReactNode } from 'react'
import { Flex, Typography } from 'antd'

interface Props {
  title: ReactNode
  badge?: ReactNode
  subtitle?: ReactNode
  extra?: ReactNode
}

export default function PageHeader({ title, badge, subtitle, extra }: Props) {
  return (
    <Flex justify="space-between" align="center" wrap="wrap" gap={12} style={{ marginBottom: 14 }}>
      <div style={{ minWidth: 0 }}>
        <Flex align="center" gap={8} wrap="wrap">
          <Typography.Title level={4} style={{ margin: 0, fontWeight: 700, letterSpacing: '-0.02em' }}>
            {title}
          </Typography.Title>
          {badge}
        </Flex>
        {subtitle && (
          <div style={{ fontSize: 12, color: 'var(--oh-text-muted)', marginTop: 2 }}>{subtitle}</div>
        )}
      </div>
      {extra && (
        <Flex align="center" gap={8} wrap="wrap">
          {extra}
        </Flex>
      )}
    </Flex>
  )
}
