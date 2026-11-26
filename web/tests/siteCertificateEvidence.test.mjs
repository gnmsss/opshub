import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { CERT_ISSUE_CONFIRMED, CERT_ISSUE_FAILED, certificateEvidence, certificateIssueReceipt, sameCertificateSelection } from '../src/siteCertificateEvidence.mjs'

const S = 1_800_000_000
const NOW = S * 1000
const D = 86_400
const site = (patch = {}) => ({ id: 1, server_id: 'target-a', cert_issuer: 'letsencrypt', cert_error: '', cert_not_after: S + 31 * D, ...patch })
const evidence = (patch = {}, now = NOW) => certificateEvidence(site(patch), now)

test('certificate inventory differentiates no registration, registered sources and unknown issuer without TLS claims', () => {
  assert.deepEqual(evidence({ cert_issuer: '', cert_not_after: S }), {
    registration: 'none', source: '未记录', validity: 'unknown', dateMs: null, operationWarning: false,
  })
  assert.equal(evidence().source, "Let's Encrypt")
  assert.equal(evidence({ cert_issuer: 'custom' }).source, '手动上传')
  for (const value of ['canary', undefined, null, {}, ['custom']]) {
    const result = evidence({ cert_issuer: value })
    assert.equal(result.registration, 'unknown')
    assert.equal(result.dateMs, null)
    assert.equal(result.validity, 'unknown')
  }
})

test('stored dates use precise page-clock boundaries; zero/absent versus malformed are distinct', () => {
  for (const value of [0, undefined, null]) assert.equal(evidence({ cert_not_after: value }).validity, 'missing')
  for (const value of [-1, 1.25, '', `${S}`, {}, true, Infinity, NaN, 253_402_300_800, Number.MAX_SAFE_INTEGER]) {
    assert.equal(evidence({ cert_not_after: value }).validity, 'malformed')
    assert.equal(evidence({ cert_not_after: value }).dateMs, null)
  }
  assert.equal(evidence({ cert_not_after: 253_402_300_799 }).validity, 'dated')
  assert.equal(evidence({ cert_not_after: S - 1 }).validity, 'expired')
  assert.equal(evidence({ cert_not_after: S }).validity, 'expired')
  assert.equal(evidence({ cert_not_after: S }, NOW - 1).validity, 'near')
  assert.equal(evidence({ cert_not_after: S + 30 * D }).validity, 'near')
  assert.equal(evidence({ cert_not_after: S + 30 * D + 1 }).validity, 'dated')
})

test('operation exceptions are independent of registration/date and never disclose raw diagnostics', () => {
  const secret = 'private.example /etc/private TOKEN_CANARY'
  for (const issuer of ['', 'custom', 'invented']) {
    const result = evidence({ cert_issuer: issuer, cert_error: secret })
    assert.equal(result.operationWarning, true)
    assert.ok(!JSON.stringify(result).includes(secret))
  }
  assert.equal(evidence({ cert_error: '  ' }).operationWarning, false)
})

test('exact selection rejects stale epochs, replaced rows, cross-target and closed selections', () => {
  const row = site()
  const chosen = { site: row, epoch: 12 }
  assert.ok(sameCertificateSelection(chosen, row, 12))
  assert.ok(!sameCertificateSelection(chosen, row, 13))
  assert.ok(!sameCertificateSelection(chosen, { ...row }, 12))
  assert.ok(!sameCertificateSelection(chosen, { ...row, server_id: 'target-b' }, 12))
  assert.ok(!sameCertificateSelection(chosen, null, 12))
  assert.ok(!sameCertificateSelection(null, row, 12))
})

test('existing explicit write receipt strips all raw logs/errors and rejects incomplete or wrong-target streams', async () => {
  const id = 'target-a'
  const secret = 'HTTPS 已启用 / TOKEN_CANARY'
  const done = { type: 'done', server_id: id, ok: true, error: secret }
  const end = { type: 'end' }
  const log = { type: 'log', server_id: id, data: secret }
  let sends = 0
  const run = (events) => async (emit) => { sends++; events.forEach(emit) }
  assert.deepEqual(await certificateIssueReceipt(run([log, done, end]), id), { ...done, error: '' })
  assert.equal(sends, 1)
  const failed = await certificateIssueReceipt(run([log, { ...done, ok: false }, end]), id)
  assert.equal(failed.ok, false)
  assert.equal(failed.error, CERT_ISSUE_FAILED)
  assert.match(failed.error, /部分变更可能已写入/)
  assert.ok(!failed.error.includes('TOKEN_CANARY'))
  for (const events of [[done], [done, done, end], [end, done], [done, end, log], [{ ...done, server_id: 'target-b' }, end]]) {
    await assert.rejects(certificateIssueReceipt(run(events), id), /未确认申请结果/)
  }
  await assert.rejects(certificateIssueReceipt(async () => { throw new Error(secret) }, id), (error) =>
    error.message.includes('未确认申请结果') && !error.message.includes('TOKEN_CANARY'))
})

test('confirmed certificate operations explain the reload boundary, not online activation', () => {
  assert.match(CERT_ISSUE_CONFIRMED, /证书登记保存操作未返回错误/)
  assert.match(CERT_ISSUE_CONFIRMED, /配置检查和重载命令均已返回成功/)
  assert.match(CERT_ISSUE_CONFIRMED, /未核验网站 HTTPS 或实际提供的证书/)
  assert.doesNotMatch(CERT_ISSUE_CONFIRMED, /HTTPS 已启用/)
  const modal = readFileSync(new URL('../src/components/web/CertModal.tsx', import.meta.url), 'utf8')
  assert.match(modal, /done\.ok \? CERT_ISSUE_CONFIRMED : CERT_ISSUE_FAILED/)
  assert.match(modal, /<Typography.Text>\{CERT_ISSUE_CONFIRMED\}<\/Typography.Text>/)
})

test('view wiring uses inventory evidence without extra reads, writes, probes or raw error rendering', () => {
  const source = (path) => readFileSync(new URL(path, import.meta.url), 'utf8')
  const page = source('../src/pages/Sites.tsx')
  const modal = source('../src/components/web/CertModal.tsx')
  const status = source('../src/components/web/CertStatus.tsx')
  const helper = source('../src/siteCertificateEvidence.mjs')
  const calls = (code, api) => [...code.matchAll(new RegExp(api + '\\s*\\.\\s*([A-Za-z]+)\\(', 'g'))].map((m) => m[1]).sort()
  assert.deepEqual(calls(page, 'webApi'), ['config', 'deleteSite', 'envs', 'logs', 'setAutoRenew', 'sites'])
  assert.deepEqual(calls(modal, 'webApi'), ['acmeEmail', 'removeCert', 'setAutoRenew', 'updateSite', 'uploadCert'])
  assert.deepEqual(calls(modal, 'webStreams'), ['issueCert'])
  assert.doesNotMatch(helper, /(?:fetch|WebSocket|XMLHttpRequest)\s*\(/)
  assert.doesNotMatch(page + modal + status, /cert_error|HTTPS 已启用|续期失败/)
  assert.match(page, /rel="noopener noreferrer"/)
  assert.match(page, /inventoryCurrent \? registered : '—'/)
  assert.match(page, /currentCertSelection\.current === certSite/)
  assert.match(page, /currentCertSelection\.current\?\.site\.id === site\.id \|\| !claimCertificateWrite\(site\)/)
  assert.match(page, /!sites\.includes\(site\) \|\| certWrites\.current\.has\(site\.id\)/)
  assert.match(modal, /!claimWrite\(\)/)
  assert.match(modal, /\.finally\(releaseWrite\)/)
  assert.match(modal, /!emailEdited\.current/)
  assert.match(modal, /!alive\.current \|\| !isCurrent\(\)/)
})

test('confirmed writes refresh mounted inventory without giving old selection control over a new modal', () => {
  const page = readFileSync(new URL('../src/pages/Sites.tsx', import.meta.url), 'utf8')
  const modal = readFileSync(new URL('../src/components/web/CertModal.tsx', import.meta.url), 'utf8')
  assert.match(page, /if \(mounted\.current\) void load\(\)/)
  assert.match(page, /await webApi\.setAutoRenew\(site\.id, value\)\s+refreshCertificateInventory\(\)/)
  assert.match(modal, /const receipt = await write\(\)\s+if \(alive\.current && isCurrent\(\)\) \{\s+message\.info\(receipt\)\s+onClose\(\)\s+\}\s+refreshInventory\(\)/)
  assert.match(modal, /if \(!acting\.current\) onClose\(\)/)
})
