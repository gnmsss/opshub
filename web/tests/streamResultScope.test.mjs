import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { finishComposeStream, updateStreamResult, updateStreamTarget, visibleStreamResult } from '../src/streamResultScope.mjs'

const sameServer = 'fixture-server'
const makeJob = (name) => ({ title: '申请证书结果', site: name, servers: [{ id: sameServer }] })
const initial = (job) => ({
  job, activation: Symbol(), runs: { [sameServer]: { state: 'running', log: '' } },
  params: null, fatal: null, finished: false,
})

test('old output is hidden on close or replacement even before effect cleanup', () => {
  const alpha = makeJob('alpha.example.invalid')
  const beta = makeJob('beta.example.invalid')
  const done = { ...initial(alpha), finished: true }
  assert.equal(visibleStreamResult(done, null), null)
  assert.equal(visibleStreamResult(done, beta), null)
  assert.equal(visibleStreamResult(done, alpha), done)
})

test('late log, success, error, params and completion cannot affect another site on the same server', () => {
  const alpha = initial(makeJob('alpha.example.invalid'))
  const beta = initial(makeJob('beta.example.invalid'))
  const events = [
    () => ({ runs: { [sameServer]: { state: 'running', log: 'old response' } } }),
    () => ({ runs: { [sameServer]: { state: 'ok' } } }),
    () => ({ fatal: 'old failed' }),
    () => ({ params: { secretMarker: 'old data' } }),
    () => ({ finished: true }),
  ]
  for (const event of events) {
    assert.equal(updateStreamResult(beta, alpha.activation, () => assert.fail('retired reducer ran')), beta)
    assert.equal(updateStreamResult(null, alpha.activation, event), null)
    assert.notEqual(updateStreamResult(beta, beta.activation, event), beta)
  }
  assert.deepEqual(visibleStreamResult(beta, beta.job), beta)
})

test('new effect activation also rejects the first activation after reopening the exact same job object', () => {
  const job = makeJob('alpha.example.invalid')
  const first = initial(job)
  const next = initial(job)
  assert.equal(updateStreamResult(next, first.activation, () => ({ finished: true })), next)
  assert.equal(updateStreamResult(next, next.activation, () => ({ finished: true })).finished, true)
})

test('unexpected targets are unconfirmed, never added as rows, and cannot be promoted by a later valid frame', () => {
  const current = initial(makeJob('alpha.example.invalid'))
  for (const id of ['another-server', '__proto__', 'constructor', 'toString']) {
    const unknown = updateStreamResult(current, current.activation, ({ runs }) =>
      updateStreamTarget(runs, id, () => assert.fail('unbound target accepted')))
    assert.match(unknown.fatal, /不能确认任务结果/)
    assert.equal(unknown.runs, current.runs)
    const later = updateStreamResult(unknown, unknown.activation, ({ runs }) =>
      updateStreamTarget(runs, sameServer, (target) => ({ ...target, state: 'ok' })))
    assert.equal(later.runs[sameServer].state, 'ok')
    assert.equal(later.fatal, unknown.fatal)
  }
})

test('shared modal uses the same scope for stream reducers and visible results and leaves dispatch wiring intact', () => {
  const modal = readFileSync(new URL('../src/components/StreamOutput.tsx', import.meta.url), 'utf8')
  const cert = readFileSync(new URL('../src/components/web/CertModal.tsx', import.meta.url), 'utf8')
  assert.match(modal, /setView\(\(old\) => updateStreamResult\(old, activation, change\)\)/)
  assert.match(modal, /!fatal && list.length > 0 && list.every/)
  assert.match(modal, /visibleStreamResult\(view, job\)/)
  assert.match(modal, /\.finally\(\(\) => update\(\(\{ runs \}\) => job\.composeReceipt \? finishComposeStream\(runs\) : \{ finished: true \}\)\)/)
  assert.match(cert, /receipt \?\?= certificateIssueReceipt\([\s\S]*?\.finally\(releaseWrite\)/)
  assert.doesNotMatch(modal, /fetch\(|\.retry\(|AbortController/)
})


test('Compose EOF without a matching terminal event stays unknown and in-flight Escape cannot close', () => {
  const rows = { a: { state:'running', log:'partial' }, b:{state:'ok',log:'known'}, c:{state:'failed',log:'failure'} }
  const finished = finishComposeStream(rows)
  assert.deepEqual(finished, { finished:true, runs:{ ...rows, a:{state:'unknown',log:'partial'} } })
  assert.equal(rows.a.state, 'running')
  const modal = readFileSync(new URL('../src/components/StreamOutput.tsx', import.meta.url), 'utf8')
  assert.match(modal, /keyboard=\{!job\?\.composeReceipt \|\| finished\}/)
  assert.match(modal, /if \(!job\?\.composeReceipt \|\| finished\) onClose/)
})
