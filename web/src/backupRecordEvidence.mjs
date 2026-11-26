const MAX_ARCHIVE_BYTES = 1_073_741_824
const MAX_UNIX_SECOND = 253_402_300_799
const safePositive = (value) => Number.isSafeInteger(value) && value > 0

/** Reject malformed/ambiguous job filters without silently widening the list request. */
export function backupJobFilter(values) {
  if (values.length === 0) return null
  if (values.length !== 1 || !/^[1-9][0-9]{0,15}$/.test(values[0])) return undefined
  const value = Number(values[0])
  return safePositive(value) ? value : undefined
}

/** Select the unique requested row from a current records snapshot. */
export function findBackupRecord(rows, id, job) {
  if (!safePositive(id) || job === undefined) return null
  const matches = rows.filter((row) => row?.id === id)
  const row = matches.length === 1 ? matches[0] : null
  return row && (job === null || row.job_id === job) ? row : null
}

export function backupRecordEvidence(record) {
  if (!record || !safePositive(record.id)) return { state: 'invalid', id: null, bytes: null }
  const metadata = { id: record.id, bytes: record.status === 'success' && safePositive(record.size) ? record.size : null }
  const digest = record.artifact_sha256
  const revision = record.storage_revision
  if (!['running', 'failed', 'success'].includes(record.status) ||
      !Number.isSafeInteger(record.size) || record.size < 0 ||
      !safePositive(record.started_at) || record.started_at > MAX_UNIX_SECOND ||
      (record.status === 'running' ? record.finished_at !== 0 :
        !safePositive(record.finished_at) || record.finished_at > MAX_UNIX_SECOND || record.finished_at < record.started_at)) {
    return { state: 'invalid', ...metadata }
  }
  if ((digest === undefined || digest === '') && (revision === undefined || revision === 0)) {
    return { state: 'missing', ...metadata }
  }
  if (record.kind !== 'dir' || record.status !== 'success' || record.error !== '' ||
      !safePositive(record.storage_id) || typeof record.server_id !== 'string' ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(record.server_id) || record.size === 0 || record.size > MAX_ARCHIVE_BYTES ||
      typeof digest !== 'string' || digest.length !== 64 || !/^[a-f0-9]{64}$/.test(digest) || /^0{64}$/.test(digest) || !safePositive(revision)) {
    return { state: 'invalid', ...metadata }
  }
  // Explicit projection: do not return record fields outside the evidence allowlist.
  return { state: 'recorded', id: record.id, bytes: record.size, sha256: digest, storageRevision: revision }
}

/** Latest request wins. Polling must not supersede a read that is already in progress. */
export function createBackupReadGate() {
  let scope = null
  let latest = null
  let busy = false
  return {
    activate(key) {
      scope = key
      latest = null
      busy = false
    },
    begin(key, background = false) {
      if (key !== scope || scope === null || (busy && background)) return null
      latest = Symbol()
      busy = true
      return latest
    },
    matches(token) { return token !== null && latest === token },
    finish(token) {
      if (token !== null && latest === token) busy = false
    },
  }
}

/** Serialize actual browser writes across all selections, even if an old result is no longer shown. */
export function createBackupClipboardGate() {
  let pending = null
  return {
    begin() {
      if (pending !== null) return null
      pending = Symbol()
      return pending
    },
    finish(token) {
      if (token === pending) pending = null
    },
  }
}

/** A browser write already requested cannot necessarily be canceled; only report current feedback. */
export async function copyBackupRecordEvidence(record, isCurrent, writeText) {
  if (!isCurrent()) return 'stale'
  const evidence = backupRecordEvidence(record)
  if (evidence.state !== 'recorded') return 'unavailable'
  if (typeof writeText !== 'function') return 'failed'
  const data = [
    `record_id: ${evidence.id}`,
    `size_bytes: ${evidence.bytes}`,
    `artifact_sha256: ${evidence.sha256}`,
    `storage_revision: ${evidence.storageRevision}`,
  ].join('\n')
  try {
    await writeText(data)
    return isCurrent() ? 'copied' : 'stale'
  } catch {
    return isCurrent() ? 'failed' : 'stale'
  }
}
