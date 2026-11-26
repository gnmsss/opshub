import { Navigate, useLocation, useNavigate } from 'react-router'
import { Button, Card, Flex, Spin, Typography } from 'antd'
import { CrownOutlined } from '@ant-design/icons'

import { useCapabilities } from '../../contexts/CapabilitiesContext'
import EEFeaturePreview from './EEFeaturePreview'
import PageHeader from './PageHeader'
import StatusPill from './StatusPill'

/**
 * Dynamic route resolver for capabilities.ui.extra_nav_items.
 * Ensures unknown paths fall back to `/` ONLY after verifying the path is not
 * registered as a live EE extension nav item in GET /api/system/capabilities.
 */
export default function DynamicExtraRoute() {
  const location = useLocation()
  const navigate = useNavigate()
  const { capabilities, loading } = useCapabilities()

  if (loading) {
    return (
      <Flex justify="center" align="center" style={{ padding: 64 }}>
        <Spin />
      </Flex>
    )
  }

  const matched = capabilities.ui.extra_nav_items.find(
    (item) => location.pathname === item.path || location.pathname.startsWith(`${item.path}/`),
  )

  if (!matched) {
    return <Navigate to="/" replace />
  }

  if (location.pathname === '/governance' || location.pathname.startsWith('/governance/')) {
    return <Navigate to="/governance" replace />
  }

  if (location.pathname === '/ee/cluster' || location.pathname.startsWith('/ee/cluster/')) {
    return <Navigate to="/settings?tab=ha" replace />
  }

  const requiredFeature = matched.required_feature as keyof typeof capabilities.features | undefined
  const featureEnabled =
    capabilities.edition === 'ee' && (!requiredFeature || Boolean(capabilities.features[requiredFeature]))

  if (!featureEnabled) {
    return (
      <Flex vertical gap={14}>
        <PageHeader
          title={matched.label}
          badge={<StatusPill tone="ee" dot={false} label={matched.badge || '✦ EE'} />}
          subtitle={`动态扩展路由：${matched.path}`}
        />
        <EEFeaturePreview
          title={`${matched.label}（企业版扩展能力）`}
          subtitle="该模块由企业版扩展动态注册，导入有效 Ed25519 离线 License 后即可直接激活使用。"
          cards={[
            { title: '动态能力注册', description: '由后端扩展注册表按授权能力动态下发导航与权限守卫。' },
            { title: '零侵入 CE 底座', description: '社区版存量功能与数据导出完全独立运行，平滑无损升级。' },
            { title: '统一主题与审计', description: '遵循 Design System v2.0 双主题规范并纳入全局操作审计。' },
          ]}
        />
      </Flex>
    )
  }

  return (
    <Flex vertical gap={14}>
      <PageHeader
        title={matched.label}
        badge={<StatusPill tone="ee" dot={false} label={matched.badge || 'EE 扩展'} />}
        subtitle={`已通过 capabilities.ui.extra_nav_items 动态挂载 · ${matched.path}`}
        extra={
          <Button type="primary" className="oh-btn-ee" icon={<CrownOutlined />} onClick={() => navigate('/governance')}>
            前往治理中心
          </Button>
        }
      />
      <Card size="small">
        <Flex vertical gap={8}>
          <Typography.Text strong>{matched.label} 扩展已就绪</Typography.Text>
          <Typography.Paragraph style={{ margin: 0, color: 'var(--oh-text-secondary)', fontSize: 13 }}>
            当前路由 <span className="oh-mono">{matched.path}</span> 已由企业扩展注册表接管，所属分组「
            {matched.group || '企业扩展'}」。可通过治理中心或对应扩展接口执行管理操作。
          </Typography.Paragraph>
        </Flex>
      </Card>
    </Flex>
  )
}
