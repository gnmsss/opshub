import { useNavigate } from 'react-router'
import { Button, Flex, Typography } from 'antd'
import { CrownOutlined } from '@ant-design/icons'

import StatusPill from './StatusPill'

export interface EEValueCard {
  title: string
  description: string
}

interface Props {
  title: string
  subtitle: string
  cards: [EEValueCard, EEValueCard, EEValueCard] | EEValueCard[]
}

/** Dignified EE feature preview empty-state with violet-gold badge & 3 value cards. */
export default function EEFeaturePreview({ title, subtitle, cards }: Props) {
  const navigate = useNavigate()

  return (
    <div
      style={{
        background: 'var(--oh-bg-surface)',
        border: '1px solid var(--oh-border)',
        borderRadius: 12,
        padding: '28px 24px',
        textAlign: 'center',
      }}
    >
      <Flex vertical align="center" gap={10} style={{ maxWidth: 720, margin: '0 auto' }}>
        <StatusPill tone="ee" dot={false} label="✦ EE 企业版专属能力" />
        <Typography.Title level={4} style={{ margin: '4px 0 0' }}>
          {title}
        </Typography.Title>
        <Typography.Paragraph style={{ margin: 0, color: 'var(--oh-text-secondary)', fontSize: 13 }}>
          {subtitle}
        </Typography.Paragraph>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
            gap: 12,
            width: '100%',
            marginTop: 14,
            textAlign: 'left',
          }}
        >
          {cards.slice(0, 3).map((card) => (
            <div
              key={card.title}
              style={{
                padding: 14,
                borderRadius: 10,
                background: 'var(--oh-bg-subtle)',
                border: '1px solid var(--oh-border)',
              }}
            >
              <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 6, color: 'var(--oh-text-primary)' }}>
                {card.title}
              </div>
              <div style={{ fontSize: 12, color: 'var(--oh-text-muted)', lineHeight: 1.6 }}>{card.description}</div>
            </div>
          ))}
        </div>

        <Flex gap={10} style={{ marginTop: 18 }}>
          <Button
            type="primary"
            className="oh-btn-ee"
            icon={<CrownOutlined />}
            onClick={() => navigate('/settings?tab=license')}
          >
            导入离线 License 激活
          </Button>
          <Button onClick={() => navigate('/settings?tab=license')}>查看 CE / EE 能力对比</Button>
        </Flex>
      </Flex>
    </div>
  )
}
