// Built-ins + one inspected pure module only. No package scripts, networking,
// application imports, filesystem writes, or subprocesses.
import test from 'node:test'
import assert from 'node:assert/strict'
import { validateAuditPage, auditOutcomeLabels } from '../src/auditValidation.mjs'
import { readAuditPage } from '../src/auditRequest.mjs'

const health = { degraded: false, start_failures: 0, finish_failures: 0, last_failure_at: 0 }
const entry = { id: 50, created_at: 100, actor_id: 1, username: 'synthetic', action: 'POST /example', target: 'fixture', http_status: 0, outcome: 'pending', finished_at: 0 }
const page = (patch = {}) => ({ entries: [entry], health, ...patch })
test('four lifecycle labels preserve uncertainty rather than business success', () => {
  assert.equal(auditOutcomeLabels.pending, '完成未确认')
  for (const [outcome, http_status, finished_at] of [['pending', 0, 0], ['legacy_recorded', 200, 0], ['response_recorded', 200, 101], ['interrupted', 200, 101], ['interrupted', 0, 101], ['response_recorded', 500, 101]]) {
    const input = page({ entries: [{ ...entry, outcome, http_status, finished_at }] })
    assert.deepEqual(validateAuditPage(input), input)
  }
})
test('malformed states and invented legacy completion are rejected', () => {
  for (const patch of [{ outcome: 'success' }, { outcome: ['pending'] }, { outcome: 'legacy_recorded' }, { outcome: 'legacy_recorded', http_status: 200, finished_at: 101 }, { outcome: 'response_recorded', http_status: 200 }, { outcome: 'interrupted' }, { finished_at: 101 }, { http_status: 700 }, { id: 0 }, { created_at: '100' }, { actor_id: -1 }]) {
    assert.throws(() => validateAuditPage(page({ entries: [{ ...entry, ...patch }] })))
  }
})
test('health required, typed and never silently defaults healthy', () => {
  for (const bad of [undefined, null, {}, { ...health, degraded: 'false' }, { ...health, finish_failures: -1 }, { ...health, start_failures: 1 }, { ...health, degraded: true, start_failures: 1 }]) assert.throws(() => validateAuditPage(page({ health: bad })))
  assert.equal(validateAuditPage(page({ health: { degraded: true, start_failures: 1, finish_failures: 2, last_failure_at: 100 } })).health.degraded, true)
})
test('pagination validates full descending page and matching cursor', () => {
  const entries = Array.from({ length: 50 }, (_, i) => ({ ...entry, id: 100 - i }))
  assert.equal(validateAuditPage(page({ entries, next_before: 51 })).next_before, 51)
  for (const input of [page({ entries: [entry, entry] }), page({ next_before: 50 }), page({ entries, next_before: 52 }), page({ entries: [...entries, { ...entry, id: 1 }] }), page({ next_before: null })]) assert.throws(() => validateAuditPage(input))
  assert.throws(() => validateAuditPage(page(), 50))
  assert.throws(() => validateAuditPage(page(), -1))
  assert.deepEqual(validateAuditPage({ entries: [], health }).entries, [])
})
test('returned values are isolated; plain text remains data', () => {
  const input = page({ entries: [{ ...entry, target: '<script>not executed</script>' }] })
  const output = validateAuditPage(input)
  output.entries[0].target = 'changed'
  assert.equal(input.entries[0].target, '<script>not executed</script>')
})
test('pending status and process health cannot contradict their labels', () => {
  assert.throws(() => validateAuditPage(page({ entries: [{ ...entry, http_status: 200 }] })))
  assert.throws(() => validateAuditPage(page({ health: { ...health, last_failure_at: 100 } })))
  assert.throws(() => validateAuditPage(page({ health: { ...health, degraded: true } })))
})
test('audit-only timeout bounds ignored-abort fetch and permits fresh retry', async () => {
  let signal
  await assert.rejects(readAuditPage(0, undefined, async (_, options) => { signal = options.signal; return new Promise(() => {}) }, 5))
  assert.equal(signal.aborted, true)
  assert.deepEqual(await readAuditPage(0, undefined, async () => ({ ok: true, json: async () => page() })), page())
})
test('timeout includes JSON and late JSON cannot turn rejection into success', async () => {
  let release
  const result = readAuditPage(0, undefined, async () => ({ ok: true, json: () => new Promise(resolve => { release = resolve }) }), 5)
  await assert.rejects(result)
  release(page())
  await assert.rejects(result)
})
test('caller abort and pre-aborted reads reject without adopting old response', async () => {
  const controller = new AbortController()
  let release
  const result = readAuditPage(0, controller.signal, async () => new Promise(resolve => { release = resolve }))
  controller.abort()
  await assert.rejects(result)
  release({ ok: true, json: async () => page() })
  await assert.rejects(result)
  let calls = 0
  await assert.rejects(readAuditPage(0, controller.signal, async () => { calls++; throw Error() }))
  assert.equal(calls, 0)
})
