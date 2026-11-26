import type { BackupRecord } from './api'

export function backupJobFilter(values: readonly string[]): number | null | undefined
export function findBackupRecord<T extends Pick<BackupRecord, 'id' | 'job_id'>>(
  rows: readonly T[], id: number, job: number | null | undefined,
): T | null
export function backupRecordEvidence(record: unknown):
  | { state: 'invalid'; id: number | null; bytes: number | null }
  | { state: 'missing'; id: number; bytes: number | null }
  | { state: 'recorded'; id: number; bytes: number; sha256: string; storageRevision: number }
export function createBackupReadGate(): {
  activate(key: string | null): void
  begin(key: string, background?: boolean): symbol | null
  matches(token: symbol | null): boolean
  finish(token: symbol | null): void
}
export function createBackupClipboardGate(): { begin(): symbol | null; finish(token: symbol): void }
export function copyBackupRecordEvidence(
  record: unknown, isCurrent: () => boolean, writeText?: (data: string) => Promise<void>,
): Promise<'stale' | 'unavailable' | 'failed' | 'copied'>
