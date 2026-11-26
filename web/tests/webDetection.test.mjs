import test from 'node:test'
import assert from 'node:assert/strict'
import { detectionState, readWebEnvironment } from '../src/webDetection.mjs'

const verified = { docker: true, native_nginx: true, conf_d_included: true, docker_status: 'verified', native_status: 'verified', config_status: 'include_verified' }
test('only explicit matching affirmative evidence permits setup', () => {
  assert.equal(detectionState(verified).nativeReady, true)
  assert.equal(detectionState(verified).dockerReady, true)
  for (const raw of [null, {}, { docker: true, native_nginx: true, conf_d_included: true }, { ...verified, native_status: 'unknown' }, { ...verified, native_status: 'path_missing' }, { ...verified, config_status: 'unknown' }, { ...verified, config_status: 'include_missing' }, { ...verified, conf_d_included: false }, { ...verified, native_status: ['verified'] }]) assert.equal(detectionState(raw).nativeReady, false)
  assert.equal(detectionState({ ...verified, docker: false }).dockerReady, false)
})
test('missing and unknown evidence remain distinct without installation claims', () => {
  assert.match(detectionState({ native_status: 'path_missing' }).nativeText, /PATH.*不代表/)
  assert.match(detectionState({ native_status: 'unknown' }).nativeText, /未知/)
  assert.match(detectionState(null).nativeText, /待检测/)
  assert.match(detectionState({ config_status: 'unknown' }).configText, /不能判定/)
  assert.match(detectionState({ config_status: 'include_missing' }).configText, /完整读取/)
  assert.match(detectionState({ config_status: 'file_missing' }).configText, /不代表/)
})
test('read binds environment to selected server and rejects HTTP failures', async () => {
  const fetcher = async () => ({ ok: true, json: async () => ({ env: null, detect: verified }) })
  assert.deepEqual(await readWebEnvironment('a', undefined, fetcher), { env: null, detect: verified })
  await assert.rejects(readWebEnvironment('a', undefined, async () => ({ ok: false })))
  await assert.rejects(readWebEnvironment('a', undefined, async () => ({ ok: true, json: async () => ({ env: { server_id: 'b', mode: 'native' } }) })))
})
test('timeout bounds JSON and abort ignores late transport results', async () => {
  await assert.rejects(readWebEnvironment('a', undefined, async () => ({ ok: true, json: () => new Promise(() => {}) }), 5), /超时/)
  const abort = new AbortController()
  let resolve
  const reading = readWebEnvironment('a', abort.signal, () => new Promise((r) => { resolve = r }), 100)
  abort.abort()
  await assert.rejects(reading, /取消/)
  resolve({ ok: true, json: async () => ({ env: null }) })
})
test('malformed control detection and environment fields fail as retryable reads', async () => {
  for (const patch of [{ detect: null }, { detect: [] }, { detect: { ...verified, native_version: {} } }, { detect: { ...verified, native_version: 'x'.repeat(200) } }, { detect: { ...verified, native_status: ['verified'] } }, { detect: { ...verified, docker: 1 } }, { control_status: ['ready'] }, { control_status: 'online' }, { env: { server_id: 'a', mode: 'native' } }]) {
    await assert.rejects(readWebEnvironment('a', undefined, async () => ({ ok: true, json: async () => ({ env: null, ...patch }) })))
  }
})
