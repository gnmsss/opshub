import assert from 'node:assert/strict'
import test from 'node:test'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { existsSync, readFileSync } from 'node:fs'
import { createHarness } from './hostScopeHarness.mjs'
import { readWebEnvironment } from '../src/webDetection.mjs'

registerHooks({ resolve(specifier, context, next) {
  if (specifier.startsWith('.') && context.parentURL) {
    const url = new URL(specifier + '.ts', context.parentURL)
    if (existsSync(url)) return next(url.href, context)
  }
  return next(specifier, context)
}, load(url, context, next) {
  if (url.endsWith('.ts')) return { format: 'module', source: stripTypeScriptTypes(readFileSync(new URL(url), 'utf8'), { mode: 'transform' }), shortCircuit: true }
  return next(url, context)
} })
const { webApi, webStreams } = await import('../src/api.ts')
const A = 'a'.repeat(16), B = 'b'.repeat(16)
const servers = [{ id: A, name: '服务器1' }, { id: B, name: '服务器2' }]
const json = data => new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } })
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r }); return { promise, resolve } }
const detected = id => ({ server_id: id, control_status: 'ready', env: null, detect: {
  docker: false, native_nginx: true, conf_d_included: true,
  docker_status: 'not_checked', native_status: 'verified', config_status: 'include_verified', native_version: '1.27.1.2',
  native_nginx_bin: '/usr/local/openresty/nginx/sbin/nginx', native_nginx_conf: '/usr/local/openresty/nginx/conf/nginx.conf', native_conf_dir: '/usr/local/openresty/nginx/conf/conf.d',
  native_candidates: [{ path: '/usr/local/openresty/nginx/sbin/nginx', status: 'verified' }],
  config_candidates: [{ path: '/usr/local/openresty/nginx/conf/nginx.conf', status: 'verified' }],
  external_containers_status: 'verified', external_web_containers: [{ name: 'external-web', image: 'nginx', network_mode: 'host', ports: null, uses_web_ports: true }],
} })
const ready = id => ({ server_id: id, can_prepare: true, reason: 'ready', latest: null })
const reservation = (id, config) => ({ server_id: id, attempt_id: 'c'.repeat(32), token: 'd'.repeat(64), config_sha256: 'e'.repeat(64), expires_at: Math.floor(Date.now() / 1000) + 300, previous_id: '', previous_status: '', config })
const modal = h => h.all().find(n => n.type === h.ui.Modal)
const mount = async (t, server) => {
  const h = createHarness(); t.after(() => h.unmount())
  const m = await h.compile('../src/components/web/EnvSetupModal.tsx', { '../../api': { webApi, webStreams } })
  const jobs = []
  h.render(m.EnvironmentForm, { server, onClose() {}, onStart: job => jobs.push(job) })
  return { h, m, jobs }
}

test('merged modal prefills native paths and binds manual paths to B prepare/execute after canceling A detection', async t => {
  const original = globalThis.fetch, requests = [], slow = deferred()
  t.after(() => { globalThis.fetch = original })
  globalThis.fetch = async (path, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : undefined
    requests.push({ path, method: init.method, signal: init.signal, body })
    if (path === `/api/servers/${A}/web/env`) return slow.promise
    if (path.endsWith('/native-setup')) return json(ready(B))
    if (path.endsWith('/prepare')) return json(reservation(B, body))
    if (init.method === 'POST') {
      const attempt = { id: body.attempt_id, server_id: B, status: 'completed', config_sha256: 'e'.repeat(64), previous_id: '', created_at: 100, started_at: 101, finished_at: 102, diagnostic: null }
      return new Response(JSON.stringify({ type: 'done', server_id: B, ok: true, error: '', setup_attempt: attempt }) + '\n{"type":"end"}\n')
    }
    return json(detected(B))
  }
  const old = await mount(t, servers[0]); old.h.unmount()
  const { h, m, jobs } = await mount(t, servers[1]); await h.flush()
  slow.resolve(json(detected(A))); await old.h.flush()
  assert.equal(requests.find(r => r.path === `/api/servers/${A}/web/env`).signal.aborted, true)
  assert.equal(m.default({ server: servers[0], scopeServerId: B }), null)
  assert.equal(modal(h).props.title, '网站环境：服务器2')
  const form = h.forms()[0]
  assert.equal(form.fields.nginx_bin, detected(B).detect.native_nginx_bin)
  assert.equal(form.fields.nginx_conf_dir, detected(B).detect.native_conf_dir)
  assert.equal(form.fields.mode, 'native')
  const text = JSON.stringify(h.tree)
  assert.match(text, /external-web/); assert.match(text, /host 网络模式/); assert.match(text, /暂不支持以 -c/)
  const config = { mode: 'native', base_dir: '/opt/opshub', http_port: 8080, https_port: 8443, nginx_bin: '/www/server/nginx/sbin/nginx', nginx_conf_dir: '/www/server/panel/vhost/nginx' }
  form.setFieldsValue(config); h.render()
  await modal(h).props.onOk(); await h.flush()
  const prepare = requests.find(r => r.method === 'POST')
  assert.equal(prepare.path, `/api/servers/${B}/web/native-setup/prepare`)
  assert.deepEqual(prepare.body, config)
  assert.match(JSON.stringify(h.tree), /\/www\/server\/panel\/vhost\/nginx/)
  h.all().find(n => n.type === h.ui.Checkbox).props.onChange({ target: { checked: true } }); h.render()
  await modal(h).props.onOk(); assert.equal(jobs.length, 1)
  assert.deepEqual(jobs[0].servers, [servers[1]])
  await jobs[0].run(() => {}); await jobs[0].run(() => {})
  const execution = requests.filter(r => r.method === 'POST' && r.path.endsWith('/web/env'))
  assert.equal(execution.length, 1)
  assert.equal(execution[0].path, `/api/servers/${B}/web/env`)
  assert.deepEqual(execution[0].body, { ...config, attempt_id: 'c'.repeat(32), token: 'd'.repeat(64), confirmation: 'confirm-native-setup-v1' })
  assert.equal(requests.some(r => r.method === 'POST' && r.path.includes(A)), false)
})

test('merged native preparation cannot revive A validation or a late reservation after switching to B', async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original })
  for (const phase of ['validation', 'reservation']) {
    const pending = deferred(), requests = []
    globalThis.fetch = async (path, init = {}) => {
      const id = path.includes(A) ? A : B
      requests.push({ path, method: init.method, signal: init.signal, body: init.body && JSON.parse(init.body) })
      if (path.endsWith('/prepare')) return pending.promise
      return json(path.endsWith('/native-setup') ? ready(id) : detected(id))
    }
    const old = await mount(t, servers[0]); await old.h.flush()
    const form = old.h.forms()[0], values = { ...form.fields }
    if (phase === 'validation') form.validateFields = () => pending.promise
    const preparing = modal(old.h).props.onOk()
    await old.h.flush()
    old.h.unmount()
    const next = await mount(t, servers[1]); await next.h.flush()
    if (phase === 'reservation') {
      const request = requests.find(r => r.path.endsWith('/prepare'))
      assert.equal(request.signal.aborted, true)
      pending.resolve(json(reservation(A, request.body)))
    } else pending.resolve(values)
    await preparing; await old.h.flush(); await next.h.flush()
    assert.equal(old.jobs.length, 0); assert.equal(next.jobs.length, 0)
    assert.equal(modal(next.h).props.title, '网站环境：服务器2')
    assert.equal(modal(next.h).props.okText, '准备配置')
    assert.equal(next.h.all().some(n => n.type === next.h.ui.Checkbox), false)
    assert.equal(requests.filter(r => r.method === 'POST').length, phase === 'validation' ? 0 : 1)
    next.h.unmount()
  }
})

test('merged rich detection still rejects a mismatched response host, including an absent environment', async () => {
  const good = await readWebEnvironment(B, undefined, async () => json(detected(B)))
  assert.equal(good.detect.external_web_containers[0].uses_web_ports, true)
  assert.equal(good.detect.config_candidates[0].status, 'verified')
  await assert.rejects(readWebEnvironment(B, undefined, async () => json(detected(A))), /主机不匹配/)
})
