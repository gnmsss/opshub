import { useNavigate } from 'react-router'
import { Button, Flex, Modal, Typography } from 'antd'
import { CheckCircleFilled, CrownOutlined } from '@ant-design/icons'

import { formatQuotaLimit, type SystemCapabilities } from '../../services/capabilities'

export type QuotaReason = 'hosts' | 'seats'

export interface QuotaModalContext {
  message?: string
  used?: number
  limit?: number
  requestId?: string
}

interface Props {
  open: boolean
  reason: QuotaReason
  detail?: QuotaModalContext
  capabilities: SystemCapabilities
  onClose: () => void
}

/** Graceful two-column CE soft-limit modal. */
export default function QuotaUpgradeModal({ open, reason, detail, capabilities, onClose }: Props) {
  const navigate = useNavigate()
  const hosts = capabilities.quotas.managed_hosts
  const seats = capabilities.quotas.admin_seats

  const used = detail?.used ?? (reason === 'seats' ? seats.used : hosts.used)
  const limit = detail?.limit ?? (reason === 'seats' ? seats.limit : hosts.limit)
  const limitText = formatQuotaLimit(limit)

  const title =
    reason === 'seats'
      ? `已达到社区版免费席位软上限（${used} / ${limitText} 席）`
      : `已达到社区版免费主机软上限（${used} / ${limitText} 台）`

  const goLicense = () => {
    onClose()
    navigate('/settings?tab=license')
  }

  const goManageHosts = () => {
    onClose()
    navigate('/servers')
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={620}
      destroyOnHidden
      title={
        <Flex align="center" gap={8}>
          <span>{title}</span>
        </Flex>
      }
      footer={
        <Flex justify="space-between" align="center" wrap="wrap" gap={8}>
          <Typography.Text style={{ fontSize: 12, color: 'var(--oh-text-muted)' }}>
            {reason === 'seats'
              ? '当前唯一管理员的登录、2FA 与全部运维不受影响'
              : '也可在服务器列表移除闲置节点后立即接入新主机'}
          </Typography.Text>
          <Flex gap={8}>
            {reason === 'seats' ? (
              <Button onClick={onClose}>返回安全设置</Button>
            ) : (
              <Button onClick={goManageHosts}>管理存量主机</Button>
            )}
            <Button
              type="primary"
              className="oh-btn-ee"
              icon={<CrownOutlined />}
              onClick={goLicense}
            >
              前往导入 EE License
            </Button>
          </Flex>
        </Flex>
      }
    >
      {detail?.message && (
        <Typography.Paragraph style={{ marginTop: 6, marginBottom: 8, fontSize: 12.5, color: 'var(--oh-text-secondary)' }}>
          {detail.message}
        </Typography.Paragraph>
      )}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
          gap: 12,
          marginTop: 10,
        }}
      >
        <div
          style={{
            padding: 14,
            borderRadius: 10,
            background: 'var(--oh-bg-subtle)',
            border: '1px solid var(--oh-border)',
          }}
        >
          <Flex align="center" gap={6} style={{ color: 'var(--oh-ok)', fontWeight: 700, marginBottom: 8 }}>
            <CheckCircleFilled />
            <span>存量运维 100% 不受限</span>
          </Flex>
          <Typography.Paragraph style={{ margin: 0, fontSize: 12.5, color: 'var(--oh-text-secondary)', lineHeight: 1.65 }}>
            {reason === 'seats'
              ? '社区单人版永久免费支持 1 个管理员席位与全套基础安全（2FA / IP 白名单 / 安全入口 / 审计导出），不会中断日常运维。'
              : `已接入的 ${used} 台存量主机监控、Web 终端、文件管理、备份恢复与数据导出永久 100% 可用，绝不锁死任何存量资产。`}
          </Typography.Paragraph>
        </div>

        <div
          style={{
            padding: 14,
            borderRadius: 10,
            background: 'var(--oh-ee-soft)',
            border: '1px solid var(--oh-ee-border)',
          }}
        >
          <Flex align="center" gap={6} style={{ color: 'var(--oh-ee)', fontWeight: 700, marginBottom: 8 }}>
            <span>✦ 企业版 EE 解锁能力</span>
          </Flex>
          <ul
            style={{
              margin: 0,
              paddingInlineStart: 18,
              fontSize: 12.5,
              color: 'var(--oh-text-secondary)',
              lineHeight: 1.75,
            }}
          >
            <li>无限纳管主机与团队多管理员席位</li>
            <li>多组织隔离与精细化 RBAC 权限矩阵</li>
            <li>高危操作双人变更审批流与终端操作录像</li>
            <li>WAF 防篡改、OIDC/LDAP SSO 与 SIEM 审计转发</li>
          </ul>
        </div>
      </div>
    </Modal>
  )
}
