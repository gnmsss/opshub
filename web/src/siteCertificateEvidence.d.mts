import type { Site, StreamEvent } from './api'

export const CERT_OPERATION_WARNING: string
export const CERT_ISSUE_CONFIRMED: string
export const CERT_ISSUE_FAILED: string
export function certificateEvidence(site: Pick<Site, 'cert_issuer' | 'cert_not_after' | 'cert_error'>, now?: number): {
  registration: 'none' | 'recorded' | 'unknown'
  source: string
  operationWarning: boolean
  validity: 'unknown' | 'missing' | 'malformed' | 'expired' | 'near' | 'dated'
  dateMs: number | null
}
export function sameCertificateSelection(selected: { site: Site; epoch: number } | null, row: Site | null, epoch: number): boolean
export function certificateIssueReceipt(run: (on: (event: StreamEvent) => void) => Promise<void>, serverId: string): Promise<Extract<StreamEvent, { type: 'done' }>>
