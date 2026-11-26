import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router'
import { App, Button, Descriptions, Flex, Modal, Typography } from 'antd'
import { AuditOutlined, SafetyCertificateOutlined } from '@ant-design/icons'

import {
  setActiveOrgId as syncApiActiveOrgId,
  subscribeApiError,
  subscribeApprovalRequired,
  type ApiError,
  type ApprovalRequiredEvent,
} from '../api'
import FieldHint from '../components/common/FieldHint'
import QuotaUpgradeModal, { type QuotaModalContext, type QuotaReason } from '../components/common/QuotaUpgradeModal'
import StatusPill from '../components/common/StatusPill'
import {
  createFallbackCapabilities,
  fetchSystemCapabilities,
  isConflictError,
  isFeatureRequiresEEError,
  isQuotaExceededError,
  isSoDSelfApprovalError,
  isValidationError,
  type SystemCapabilities,
} from '../services/capabilities'
import { applyFaviconUrl, applyWhiteLabelCss } from '../utils/whitelabel'

interface CapabilitiesContextValue {
  capabilities: SystemCapabilities
  loading: boolean
  isFallback: boolean
  activeOrgId: string
  setActiveOrgId: (orgId: string) => void
  refresh: () => Promise<void>
  canAddHost: boolean
  canAddSeat: boolean
  hostsAtLimit: boolean
  seatsAtLimit: boolean
  openQuotaModal: (reason?: QuotaReason, detail?: QuotaModalContext) => void
}

const CapabilitiesContext = createContext<CapabilitiesContextValue | null>(null)

export function CapabilitiesProvider({ children }: { children: ReactNode }) {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const [capabilities, setCapabilities] = useState<SystemCapabilities>(() => createFallbackCapabilities(0))
  const [loading, setLoading] = useState(true)
  const [isFallback, setIsFallback] = useState(true)
  const [activeOrgId, setActiveOrgIdState] = useState<string>('')
  const [quotaModal, setQuotaModal] = useState<{ reason: QuotaReason; detail?: QuotaModalContext } | null>(null)
  const [approvalEvent, setApprovalEvent] = useState<ApprovalRequiredEvent | null>(null)

  const setActiveOrgId = useCallback((orgId: string) => {
    const clean = orgId.trim()
    setActiveOrgIdState(clean)
    syncApiActiveOrgId(clean)
  }, [])

  const refresh = useCallback(async () => {
    try {
      const res = await fetchSystemCapabilities()
      setCapabilities(res.capabilities)
      setIsFallback(res.isFallback)
      setActiveOrgIdState((prev) => {
        if (prev) return prev
        const nextOrg = res.capabilities.org_id || 'default'
        syncApiActiveOrgId(nextOrg)
        return nextOrg
      })
    } catch {
      /* ignore abort */
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchSystemCapabilities(controller.signal)
      .then((res) => {
        setCapabilities(res.capabilities)
        setIsFallback(res.isFallback)
        setActiveOrgIdState((prev) => {
          if (prev) return prev
          const nextOrg = res.capabilities.org_id || 'default'
          syncApiActiveOrgId(nextOrg)
          return nextOrg
        })
      })
      .catch(() => {})
      .finally(() => setLoading(false))
    return () => controller.abort()
  }, [])

  // Mount / update / clear sanitized enterprise white-label CSS and favicon globally
  useEffect(() => {
    applyWhiteLabelCss(capabilities.ui.custom_css)
    if (capabilities.ui.favicon_url) {
      applyFaviconUrl(capabilities.ui.favicon_url)
    }
    return () => {
      applyWhiteLabelCss(null)
    }
  }, [capabilities.ui.custom_css, capabilities.ui.favicon_url])

  const openQuotaModal = useCallback((reason: QuotaReason = 'hosts', detail?: QuotaModalContext) => {
    setQuotaModal({ reason, detail })
  }, [])

  // Globally intercept HTTP 202 APPROVAL_REQUIRED ChangeGate events
  useEffect(() => {
    return subscribeApprovalRequired((ev) => {
      setApprovalEvent(ev)
    })
  }, [])

  // Globally intercept standardized CTO error envelope codes
  useEffect(() => {
    return subscribeApiError((err: ApiError) => {
      if (
        err.code === 'APPROVAL_REQUIRED' ||
        err.code === 'SETUP_REQUIRED' ||
        err.code === 'SYSTEM_UPGRADING' ||
        err.code === 'UPGRADE_PUBKEY_MISMATCH'
      ) {
        return
      }
      if (isQuotaExceededError(err)) {
        const reason: QuotaReason = err.resource === 'admin_seats' ? 'seats' : 'hosts'
        setQuotaModal({
          reason,
          detail: {
            message: err.message,
            used: err.used,
            limit: err.limit,
            requestId: err.requestId,
          },
        })
      } else if (isFeatureRequiresEEError(err)) {
        message.warning(err.message || '该能力需要企业版 EE 授权，请在「系统设置 → 版本与授权」导入离线 License 解锁')
      } else if (isSoDSelfApprovalError(err)) {
        message.warning('SoD 职责分离约束：禁止审批本人提交的高危变更提案（403 SOD_SELF_APPROVAL_FORBIDDEN）')
      } else if (isConflictError(err)) {
        message.error(err.message || '目标资源版本已变化（409 CONFLICT），已中止执行以防陈旧覆盖')
      } else if (isValidationError(err) && err.details) {
        const detailText = typeof err.details === 'string' ? err.details : JSON.stringify(err.details)
        message.error(`${err.message}：${detailText.slice(0, 160)}`)
      }
    })
  }, [message])

  const value = useMemo<CapabilitiesContextValue>(() => {
    const canAddHost = capabilities.quotas.managed_hosts.can_add
    const canAddSeat = capabilities.quotas.admin_seats.can_add
    return {
      capabilities,
      loading,
      isFallback,
      activeOrgId: activeOrgId || capabilities.org_id || 'default',
      setActiveOrgId,
      refresh,
      canAddHost,
      canAddSeat,
      hostsAtLimit: !canAddHost,
      seatsAtLimit: !canAddSeat,
      openQuotaModal,
    }
  }, [capabilities, loading, isFallback, activeOrgId, setActiveOrgId, refresh, openQuotaModal])

  const viewApprovalProposal = () => {
    if (!approvalEvent) return
    const target = approvalEvent.proposal_id
      ? `/governance?tab=approvals&proposal=${encodeURIComponent(approvalEvent.proposal_id)}`
      : '/governance?tab=approvals'
    setApprovalEvent(null)
    navigate(target)
  }

  return (
    <CapabilitiesContext.Provider value={value}>
      {children}
      <QuotaUpgradeModal
        open={quotaModal !== null}
        reason={quotaModal?.reason ?? 'hosts'}
        detail={quotaModal?.detail}
        capabilities={capabilities}
        onClose={() => setQuotaModal(null)}
      />
      <Modal
        open={approvalEvent !== null}
        title={
          <Flex align="center" gap={8}>
            <SafetyCertificateOutlined style={{ color: 'var(--oh-ee)' }} />
            <span>ChangeGate 审批提案已提交</span>
            <StatusPill tone="ee" dot={false} label="202 APPROVAL_REQUIRED" />
          </Flex>
        }
        onCancel={() => setApprovalEvent(null)}
        footer={
          <Flex justify="end" gap={8}>
            <Button onClick={() => setApprovalEvent(null)}>稍后处理</Button>
            <Button
              type="primary"
              className="oh-btn-ee"
              icon={<AuditOutlined />}
              onClick={viewApprovalProposal}
            >
              前往治理中心查看审批
            </Button>
          </Flex>
        }
        destroyOnHidden
      >
        {approvalEvent && (
          <Flex vertical gap={12}>
            <Typography.Paragraph style={{ margin: 0, color: 'var(--oh-text-secondary)' }}>
              {approvalEvent.message}
            </Typography.Paragraph>
            <Descriptions
              size="small"
              bordered
              column={1}
              items={[
                {
                  key: 'proposal_id',
                  label: '提案编号',
                  children: <span className="oh-mono oh-tabular">{approvalEvent.proposal_id || '已生成'}</span>,
                },
                {
                  key: 'status',
                  label: '当前状态',
                  children: <StatusPill tone="warn" label={approvalEvent.status === 'pending_approval' ? '待审批' : approvalEvent.status} />,
                },
                {
                  key: 'mode',
                  label: '执行时机',
                  children:
                    approvalEvent.execution_mode === 'next_maintenance_window'
                      ? '审批通过后排入下一维护窗口执行'
                      : '审批通过后立即签发 15m 票据执行',
                },
                ...(approvalEvent.approvers_required
                  ? [
                      {
                        key: 'quorum',
                        label: '所需审批人数',
                        children: <span className="oh-tabular">{approvalEvent.approvers_required} 人（SoD 职责分离）</span>,
                      },
                    ]
                  : []),
              ]}
            />
            <FieldHint>根据职责分离（SoD）红线，提案人不可自批，需由具备审批权限的其他成员核验 Diff 后放行。</FieldHint>
          </Flex>
        )}
      </Modal>
    </CapabilitiesContext.Provider>
  )
}

export function useCapabilities() {
  const ctx = useContext(CapabilitiesContext)
  if (!ctx) throw new Error('useCapabilities must be used within CapabilitiesProvider')
  return ctx
}
