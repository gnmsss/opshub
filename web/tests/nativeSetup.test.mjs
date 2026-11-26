import test from 'node:test'
import assert from 'node:assert/strict'
import { validateSetupDiagnostic, setupDiagnosticText, createNativeSetupRun } from '../src/nativeSetup.mjs'
const diag = { schema_version: 1, stage: 'common_config', outcome: 'needs_review', directories: 'acknowledged', common_config: 'unknown', validation: 'not_attempted', environment_save: 'not_attempted' }
const response = (events) => ({ ok: true, body: new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(events.map((e) => JSON.stringify(e)).join('\n') + '\n')); c.close() } }) })
const done = { type: 'done', server_id: 'a', ok: false, error: 'safe', setup_diagnostic: diag }
test('diagnostic accepts only frozen field and stage evidence, never claims restoration', () => {
  assert.deepEqual(validateSetupDiagnostic(diag), diag)
  for (const d of [null, [], { ...diag, old_file: 'exists' }, { ...diag, common_config: 'not_attempted' }, { ...diag, outcome: 'success' }, { ...diag, stage: ['common_config'] }]) assert.equal(validateSetupDiagnostic(d), null)
  assert.match(setupDiagnosticText(diag), /可能已.*人工核查/)
  assert.match(setupDiagnosticText(null), /结果未知.*不要自动重试/)
  assert.match(setupDiagnosticText({ ...diag, stage: 'control', outcome: 'not_started', directories: 'not_attempted', common_config: 'not_attempted' }), /尚未尝试/)
})
test('native request once, repeated subscribers replay exact terminal evidence', async () => {
  let calls = 0
  const run = createNativeSetupRun('a', { mode: 'native' }, async () => { calls++; return response([done, { type: 'end' }]) })
  const first = [], second = []
  await run((e) => first.push(e)); await run((e) => second.push(e))
  assert.equal(calls, 1); assert.deepEqual(first, second)
  assert.deepEqual(first[0].setup_diagnostic, diag)
})
test('incomplete or mismatched streams are unknown without terminal success or retry', async () => {
  for (const events of [[{ ...done, ok: true }], [{ ...done, ok: true }, { type: 'end' }], [{ type: 'end' }], [{ ...done, server_id: 'b' }, { type: 'end' }], [done, done, { type: 'end' }]]) {
    let calls = 0; const seen = []
    const run = createNativeSetupRun('a', {}, async () => { calls++; return response(events) })
    await assert.rejects(run((e) => seen.push(e)), /结果未知/)
    await assert.rejects(run(() => {})); assert.equal(calls, 1); assert.equal(seen.length, 0)
  }
})
test('timeout ignored transport remains unknown and never dispatches again', async () => {
  let calls = 0, resolve
  const run = createNativeSetupRun('a', {}, () => { calls++; return new Promise((r) => { resolve = r }) }, 5)
  const seen = []; await assert.rejects(run((e) => seen.push(e)), /服务端可能继续/)
  resolve(response([{ type: 'done', server_id: 'a', ok: true, error: '' }, { type: 'end' }]))
  await new Promise((r) => setTimeout(r, 5))
  await assert.rejects(run(() => {})); assert.equal(calls, 1); assert.equal(seen.length, 0)
})
test('native logs and malformed JSON never expose raw remote error content', async () => {
  const seen = []
  const run = createNativeSetupRun('a', {}, async () => response([{ type: 'log', server_id: 'a', data: 'PRIVATE_SYNTHETIC_CONTENT' }, done, { type: 'end' }]))
  await run((e) => seen.push(e))
  assert.equal(JSON.stringify(seen).includes('PRIVATE_SYNTHETIC_CONTENT'), false)
  assert.match(seen[0].data, /不展示远端原始日志/)
})
const later = (stage, reapplication) => ({ schema_version: 1, stage, outcome: 'needs_review', directories: 'acknowledged', common_config: 'acknowledged', validation: 'passed', environment_save: 'acknowledged', reapplication })
test('later phases preserve partial evidence and distinguish final reload uncertainty', () => {
  const cases = [later('list_sites', { total: null, attempted: 0, acknowledged: 0, failed_site_id: '', final_reload: 'not_attempted' }), later('reapply_site', { total: 3, attempted: 2, acknowledged: 1, failed_site_id: '42', final_reload: 'not_attempted' }), later('final_reload', { total: 0, attempted: 0, acknowledged: 0, failed_site_id: '', final_reload: 'unknown' }), later('final_reload', { total: 3, attempted: 3, acknowledged: 3, failed_site_id: '', final_reload: 'unknown' })]
  for (const value of cases) {
    assert.deepEqual(validateSetupDiagnostic(value), value)
    assert.match(setupDiagnosticText(value), /不是当前状态证明/)
    assert.match(setupDiagnosticText(value), /不保证已恢复/)
    assert.equal(setupDiagnosticText(value).includes('未执行自动恢复或回滚'), false)
  }
})
test('bad later counts identity fields and old-stage extras fall back to unknown', () => {
  const value = later('reapply_site', { total: 3, attempted: 2, acknowledged: 1, failed_site_id: '42', final_reload: 'not_attempted' })
  for (const patch of [{ total: null }, { total: 1 }, { attempted: 0 }, { acknowledged: 2 }, { failed_site_id: '' }, { failed_site_id: 'host/path' }, { final_reload: 'passed' }, { total: Number.MAX_SAFE_INTEGER + 1 }, { secret: 'no' }]) assert.equal(validateSetupDiagnostic({ ...value, reapplication: { ...value.reapplication, ...patch } }), null)
  for (const patch of [{ reapplication: null }, { environment_save: 'unknown' }, { stage: 'save_environment' }, { stage: 'complete' }]) assert.equal(validateSetupDiagnostic({ ...value, ...patch }), null)
  for (const failed_site_id of ['0', '01', '9223372036854775808', '99999999999999999999']) assert.equal(validateSetupDiagnostic({ ...value, reapplication: { ...value.reapplication, failed_site_id } }), null)
  assert.ok(validateSetupDiagnostic({ ...value, reapplication: { ...value.reapplication, failed_site_id: '9223372036854775807' } }))
})
test('complete later failure stream retains safe partial diagnostic without retry', async () => {
  const d = later('reapply_site', { total: 3, attempted: 2, acknowledged: 1, failed_site_id: '42', final_reload: 'not_attempted' })
  let calls = 0; const seen = []
  const run = createNativeSetupRun('a', {}, async () => { calls++; return response([{ ...done, setup_diagnostic: d }, { type: 'end' }]) })
  await run((e) => seen.push(e)); await run(() => {})
  assert.equal(calls, 1); assert.equal(seen[0].ok, false); assert.deepEqual(seen[0].setup_diagnostic, d)
})
test('cancellation before next apply or final reload is not called unknown dispatch', () => {
  const interrupted = later('reapply_interrupted', { total: 3, attempted: 1, acknowledged: 1, failed_site_id: '', final_reload: 'not_attempted' })
  assert.deepEqual(validateSetupDiagnostic(interrupted), interrupted)
  assert.match(setupDiagnosticText(interrupted), /余下网站及最终 reload 未尝试/)
  for (const patch of [{ attempted: 2 }, { total: 1 }, { failed_site_id: '42' }, { final_reload: 'unknown' }]) assert.equal(validateSetupDiagnostic({ ...interrupted, reapplication: { ...interrupted.reapplication, ...patch } }), null)
  const canceled = later('final_reload', { total: 3, attempted: 3, acknowledged: 3, failed_site_id: '', final_reload: 'not_attempted' })
  assert.deepEqual(validateSetupDiagnostic(canceled), canceled)
  assert.match(setupDiagnosticText(canceled), /调用前已中断/)
  assert.equal(setupDiagnosticText(canceled).includes('已调用但结果未知'), false)
})
