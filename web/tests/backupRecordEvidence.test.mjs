import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { backupJobFilter, backupRecordEvidence, copyBackupRecordEvidence, createBackupClipboardGate, createBackupReadGate, findBackupRecord } from '../src/backupRecordEvidence.mjs'

const digest = 'abc123de'.repeat(8)
const rec = (m = {}) => ({
  id: 12, job_id: 23, server_id: 'target-canary', storage_id: 7,
  status: 'success', kind: 'dir', error: '', size: 101,
  started_at: 1_800_000_000, finished_at: 1_800_000_001,
  artifact_sha256: digest, storage_revision: 17,
  location: 'https://user:PASSWORD@example.invalid/private?secret=TOKEN#secret',
  label: 'LABEL_CANARY', source: { path: '/private/PATH_CANARY' }, storage_name: 'STORAGE_CANARY',
  ...m,
})
const deferred = () => {
  let resolve, reject
  const promise = new Promise((a, b) => { resolve = a; reject = b })
  return { promise, resolve, reject }
}

test('selection refuses ambiguous filter, unsafe IDs, duplicate row IDs and cross-job records', () => {
  assert.strictEqual(backupJobFilter([]), null)
  assert.strictEqual(backupJobFilter(['23']), 23)
  assert.strictEqual(backupJobFilter(['9007199254740991']), Number.MAX_SAFE_INTEGER)
  for (const filter of [[''], ['023'], ['1.0'], ['1e1'], ['-1'], ['9007199254740992'], ['23', '23']]) {
    assert.strictEqual(backupJobFilter(filter), undefined)
  }
  const row = rec()
  assert.equal(findBackupRecord([row], 12, 23), row)
  assert.equal(findBackupRecord([row], 12, null), row)
  assert.equal(findBackupRecord([row, rec({ job_id: 99 })], 12, 23), null)
  assert.equal(findBackupRecord([row], 12, 99), null)
  assert.equal(findBackupRecord([row], 12, undefined), null)
  const unsafe = rec({ id: Number.MAX_SAFE_INTEGER + 1 })
  assert.equal(findBackupRecord([unsafe], unsafe.id, null), null)
})

test('strict positive evidence math and time bounds are independent of missing legacy fields', () => {
  assert.deepEqual(backupRecordEvidence(rec()), { state: 'recorded', id: 12, bytes: 101, sha256: digest, storageRevision: 17 })
  assert.deepEqual(backupRecordEvidence(rec({ artifact_sha256: undefined, storage_revision: undefined })), { state: 'missing', id: 12, bytes: 101 })
  assert.deepEqual(backupRecordEvidence(rec({ artifact_sha256: '', storage_revision: 0, status: 'running', finished_at: 0 })),
    { state: 'missing', id: 12, bytes: null })
  assert.deepEqual(backupRecordEvidence(rec({ artifact_sha256: '', storage_revision: 0, size: 0 })),
    { state: 'missing', id: 12, bytes: null })
  for (const fault of [
    { id: 0 }, { id: Number.MAX_SAFE_INTEGER + 1 },
    { size: 0 }, { size: 1_073_741_825 }, { size: Infinity }, { size: '101' }, { size: 1.5 },
    { started_at: 0 }, { started_at: 1_800_000_002 }, { finished_at: 0 }, { finished_at: 253_402_300_800 },
    { status: 'running' }, { status: 'failed' }, { status: 'unknown', artifact_sha256: undefined, storage_revision: undefined },
    { error: 'private raw error' }, { kind: 'mysql' }, { server_id: '' }, { server_id: '/PRIVATE' }, { storage_id: 0 },
    { storage_revision: undefined }, { storage_revision: 0 }, { storage_revision: Number.MAX_SAFE_INTEGER + 1 },
    { artifact_sha256: digest.toUpperCase() }, { artifact_sha256: digest.slice(1) }, { artifact_sha256: '0'.repeat(64) },
    { artifact_sha256: digest + '\n' }, { artifact_sha256: null }, { artifact_sha256: undefined }, { artifact_sha256: ` ${digest}` },
  ]) assert.equal(backupRecordEvidence(rec(fault)).state, 'invalid', JSON.stringify(fault))
  assert.equal(backupRecordEvidence(rec({ size: 1_073_741_824, finished_at: 1_800_000_000 })).state, 'recorded')
})

test('exact clipboard projection strips all untrusted fields and does not write missing or stale evidence', async () => {
  const writes = []
  const write = async (payload) => { writes.push(payload) }
  assert.equal(await copyBackupRecordEvidence(rec(), () => false, write), 'stale')
  assert.equal(await copyBackupRecordEvidence(rec({ artifact_sha256: '', storage_revision: 0 }), () => true, write), 'unavailable')
  assert.equal(await copyBackupRecordEvidence(rec(), () => true, write), 'copied')
  assert.deepEqual(writes, [`record_id: 12\nsize_bytes: 101\nartifact_sha256: ${digest}\nstorage_revision: 17`])
  assert.doesNotMatch(writes[0], /example\.invalid|PASSWORD|TOKEN|CANARY|https|restore|--|\$|;/)
})

test('clipboard failure is fixed, restorable and stale completion does not report into a changed route or row', async () => {
  assert.equal(await copyBackupRecordEvidence(rec(), () => true), 'failed')
  assert.equal(await copyBackupRecordEvidence(rec(), () => true, async () => { throw new Error('SECRET_CANARY') }), 'failed')
  const blocked = { get clipboard() { throw new Error('clipboard permission denied') } }
  assert.equal(await copyBackupRecordEvidence(rec(), () => true, async (text) => blocked.clipboard.writeText(text)), 'failed')
  let context
  for (const switchState of [
    () => { context.route = 'jobs' },
    () => { context.id = 13 },
    () => { context.version = 2 },
  ]) {
    for (const method of ['resolve', 'reject']) {
      context = { route: 'records', id: 12, version: 1 }
      const result = deferred()
      let writes = 0
      const promise = copyBackupRecordEvidence(rec(), () =>
        context.route === 'records' && context.id === 12 && context.version === 1,
      () => { writes++; return result.promise })
      switchState()
      result[method](new Error('SECRET_CANARY'))
      assert.equal(await promise, 'stale')
      assert.equal(writes, 1)
    }
  }
})

test('an older pending clipboard write cannot overlap and overwrite a subsequent selection copy', async () => {
  const gate = createBackupClipboardGate()
  const old = deferred()
  let selected = 12
  const writes = []
  const copy = async (id) => {
    const token = gate.begin()
    if (!token) return 'busy'
    try {
      return await copyBackupRecordEvidence(rec({ id }), () => selected === id, async (text) => {
        if (id === 12) await old.promise
        writes.push(text.split('\n')[0])
      })
    } finally {
      gate.finish(token)
    }
  }
  const oldCopy = copy(12)
  selected = 13
  assert.equal(await copy(13), 'busy')
  old.resolve()
  assert.equal(await oldCopy, 'stale')
  assert.equal(await copy(13), 'copied')
  assert.deepEqual(writes, ['record_id: 12', 'record_id: 13'])
})

test('latest load accepts only current scope/token and backgrounds cannot starve or supersede an active read', async () => {
  const gate = createBackupReadGate()
  const visible = []
  const begin = (scope, response, poll = false) => {
    const token = gate.begin(scope, poll)
    if (!token) return null
    const result = response.promise.then(
      (rows) => { if (gate.matches(token)) visible.push(rows) },
      () => { if (gate.matches(token)) visible.push('failed') },
    ).finally(() => gate.finish(token))
    return { token, result }
  }
  gate.activate('job:23')
  const slow = deferred()
  const newer = deferred()
  const switched = deferred()
  const busy = begin('job:23', slow)
  assert.equal(begin('job:23', deferred(), true), null)
  const next = begin('job:23', newer)
  assert.equal(gate.matches(busy.token), false)
  slow.resolve(['old'])
  await busy.result
  assert.equal(begin('job:23', deferred(), true), null)
  gate.activate('job:24')
  assert.equal(begin('job:23', deferred()), null)
  const fresh = begin('job:24', switched)
  newer.reject(new Error('old private error'))
  await next.result
  assert.deepEqual(visible, [])
  switched.reject(new Error('current private error'))
  await fresh.result
  const retry = deferred()
  const retried = begin('job:24', retry)
  retry.resolve(['newer'])
  await retried.result
  assert.deepEqual(visible, ['failed', ['newer']])
  gate.activate(null)
  assert.equal(gate.matches(retried.token), false)
})

test('page wiring reuses GET snapshots only; selection and copy are not new archive or write actions', () => {
  const page = readFileSync(new URL('../src/pages/Backups.tsx', import.meta.url), 'utf8')
  assert.equal((page.match(/backupApi\.records\(/g) ?? []).length, 1)
  assert.match(page, /return \(\) => gate\.activate\(null\)/)
  assert.match(page, /Array\.isArray\(records\)/)
  assert.match(page, /background && previous\.scope === scope && previous\.phase === 'ready'/)
  assert.match(page, /if \(runningScope !== scope\) return/)
  assert.match(page, /snapshot && r\.status !== 'running'/)
  assert.match(page, /showingEvidence && snapshot \? findBackupRecord\(snapshot\.records/)
  assert.match(page, /if \(gate\.matches\(token\)\) setRead\(\{ scope, phase: 'failed' \}\)/)
  assert.match(page, /activeView\.current === view && selectedRef\.current === selected && gate\.matches\(snapshot\.token\)/)
  const handler = page.slice(page.indexOf('  const chooseEvidence'), page.indexOf('  const runJob'))
  const panel = page.slice(page.indexOf('<Modal open={showingEvidence}'), page.indexOf('<JobFormModal'))
  assert.doesNotMatch(handler + panel, /backupApi|fetch\(|downloadUrl|\.location|\.label|\.source|\.error|execCommand/)
  assert.match(panel, /正在重新读取，暂不可复制/)
  assert.match(panel, /复制核对信息/)
  assert.match(panel, /登记字节数/)
  assert.match(handler, /clipboardGate\.finish\(operation\)/)
})
