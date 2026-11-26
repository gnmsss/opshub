import type { AuditPage } from './api'
export function readAuditPage(before: number, signal?: AbortSignal, fetcher?: typeof fetch, timeoutMs?: number): Promise<AuditPage>
