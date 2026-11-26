export interface ApprovalRequiredEvent {
  code: 'APPROVAL_REQUIRED'
  proposal_id: string
  status: string
  execution_mode: 'immediate_on_approve' | 'next_maintenance_window' | (string & {})
  approvers_required?: number
  message: string
  request_id?: string
}

export function extractApprovalRequired(status: number, data: unknown): ApprovalRequiredEvent | null
export function isSoDSelfApprovalPayload(
  status: number,
  err: { code?: string; message?: string } | null | undefined,
): boolean
export function isStaleRevisionConflict(
  status: number,
  err: { code?: string; message?: string } | null | undefined,
): boolean
