export function extractApprovalRequired(status, data) {
  if (status !== 202) return null
  if (!data || typeof data !== 'object') return null

  const root = data
  const env = root.error && typeof root.error === 'object' ? root.error : null
  const code = env ? env.code : root.code
  if (code !== 'APPROVAL_REQUIRED') return null

  const details =
    (env && env.details && typeof env.details === 'object' ? env.details : null) ||
    (root.details && typeof root.details === 'object' ? root.details : null) ||
    {}

  const proposalId =
    typeof details.proposal_id === 'string' && details.proposal_id
      ? details.proposal_id
      : typeof root.proposal_id === 'string'
        ? root.proposal_id
        : ''

  const approvalStatus =
    typeof details.status === 'string' && details.status
      ? details.status
      : typeof root.status === 'string' && root.status
        ? root.status
        : 'pending_approval'

  const executionMode =
    typeof details.execution_mode === 'string' && details.execution_mode
      ? details.execution_mode
      : typeof root.execution_mode === 'string' && root.execution_mode
        ? root.execution_mode
        : 'immediate_on_approve'

  const approversRequired =
    typeof details.approvers_required === 'number'
      ? details.approvers_required
      : typeof root.approvers_required === 'number'
        ? root.approvers_required
        : undefined

  const message =
    (env && typeof env.message === 'string' && env.message) ||
    (typeof root.message === 'string' && root.message) ||
    '该高危变更已触发 ChangeGate 审批拦截，已生成待审批提案'

  const requestId =
    (env && typeof env.request_id === 'string' && env.request_id) ||
    (typeof root.request_id === 'string' && root.request_id) ||
    undefined

  return {
    code: 'APPROVAL_REQUIRED',
    proposal_id: proposalId,
    status: approvalStatus,
    execution_mode: executionMode,
    approvers_required: approversRequired,
    message,
    request_id: requestId,
  }
}

export function isSoDSelfApprovalPayload(status, err) {
  if (!err || typeof err !== 'object') return false
  if (err.code === 'SOD_SELF_APPROVAL_FORBIDDEN') return true
  if (status === 403 && typeof err.message === 'string' && /SOD_SELF_APPROVAL_FORBIDDEN/i.test(err.message)) {
    return true
  }
  return false
}

export function isStaleRevisionConflict(status, err) {
  if (!err || typeof err !== 'object') return false
  if (err.code === 'CONFLICT') return true
  if (status === 409) return true
  return false
}
