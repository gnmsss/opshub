import type { AuditPage } from './api'
export const auditOutcomeLabels: Readonly<Record<'pending'|'legacy_recorded'|'response_recorded'|'interrupted', string>>
export function validateAuditPage(value: unknown, before?: number): AuditPage
