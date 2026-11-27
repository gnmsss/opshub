import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'

import { publicAddressHint, resolveServerDisplayIPs, serverAddressText } from '../src/serverIp.mjs'
import { createHarness } from './hostScopeHarness.mjs'

const A = '0000111100001111'
const B = '0000222200002222'
const C = '0000333300003333'
const deferred = () => {
  let resolve
  const promise = new Promise(r => { resolve = r })
  return { promise, resolve }
}

test('EIP and VPC have distinct sources, placeholders and searchable values', async t => {
  const older = { remote_addr: '8.8.8.8', host: { ip_addrs: ['172.24.46.14', '8.8.4.4'] } }
  assert.equal(serverAddressText(older), '公网 - · 内网 172.24.46.14')
  assert.equal(publicAddressHint(resolveServerDisplayIPs(older)), '待新版 Agent 上报或暂不可用')
  const two = {
    remote_addr: '127.0.0.1', lan_ip: '172.24.46.14', public_ip: '93.184.216.34', public_ip_source: 'imds',
    capabilities: ['ip_discovery_v1'], host: { ip_addrs: [...older.host.ip_addrs, 'fd00::1'] },
  }
  const ips = resolveServerDisplayIPs(two)
  assert.deepEqual(ips.all, ['93.184.216.34', '172.24.46.14', 'fd00::1'])
  assert.equal(ips.publicIPSource, 'imds')
  assert.equal(publicAddressHint(ips), '云实例元数据')
  const unbound = resolveServerDisplayIPs({ ...two, remote_addr: '8.8.8.8', public_ip: '', public_ip_source: '' })
  assert.equal(unbound.publicIP, null)
  assert.equal(publicAddressHint(unbound), '未发现公网 IP')
  assert.equal(publicAddressHint(resolveServerDisplayIPs({ ...older, public_ip: '8.8.8.8', public_ip_source: 'peer' })), '连接来源 IP（旧版 Agent 观测）')

  const h = createHarness()
  t.after(() => h.unmount())
  const address = await h.compile('../src/components/servers/ServerAddressValue.tsx')
  h.render(address.default, { ips: [], hint: publicAddressHint(unbound) })
  assert.equal(h.all().find(n => n.type === h.ui.Tooltip).props.title, '未发现公网 IP')
  assert.equal(h.all().find(n => n.type === h.ui.Typography.Text).props.children, '-')
  h.render(address.default, { ips: ips.privateIPs, hint: publicAddressHint(ips) })
  assert.equal(h.all().find(n => n.type === h.ui.Typography.Text).props.copyable, true)
  assert.ok(h.all().some(n => n.props['aria-label'] === '展开全部 IP 地址'))

  const source = relative => readFileSync(new URL(relative, import.meta.url), 'utf8')
  const servers = source('../src/pages/Servers.tsx')
  assert.match(servers, /title: '公网 IP'/)
  assert.match(servers, /title: '内网 IP'/)
  assert.match(servers, /resolveServerDisplayIPs\(s\)\.all\.join/)
  const appShell = source('../src/layouts/AppShell.tsx')
  assert.match(appShell, /value: s\.id,\s*label:.*serverAddressText\(s\)/)
  assert.match(appShell, /title=\{serverAddressText\(selectedServer\)\}.*publicIP \?\? privateIP \?\? '-'/)
  assert.match(source('../src/components/common/CommandPalette.tsx'), /resolveServerDisplayIPs\(s\)\.all\.join/)
})

const cert = { path: '/etc/ssl/certs/leaf.pem', status: 'observed', not_after_unix: 2000000000, fingerprint_sha256: 'c1', dns_names: ['ops.example.test'] }
const inventory = id => ({
  server_id: id, server_name: id, status: 'ready', entries: [
    { id: 'a1', protocol: 'http', names: ['ops.example.test'], kinds: ['proxy', 'acme_challenge'], listeners: [{ port: 10443, transport: 'tcp', proxy_protocol: true }],
      routes: [{ location: '/a', target: 'http://127.0.0.1:3001' }, { location: '/b', target: 'http://127.0.0.1:3002' }],
      sources: [{ path: '/etc/nginx/conf.d/ops.conf', line: 4 }], preview: 'server { proxy_set_header [已隐藏]; }', certificates: [cert] },
    { id: 'b2', protocol: 'stream', names: ['ops.example.test'], kinds: ['stream', 'sni'], tls_passthrough: true,
      listeners: [{ port: 443, transport: 'tcp' }],
      routes: [{ sni: 'ops.example.test', target: 'backend', upstream_members: ['127.0.0.1:10443'] }], certificates: [cert] },
  ],
})

test('Sites discovery presents every target, separates stream and closes preview on host switches', async t => {
  const h = createHarness()
  t.after(() => h.unmount())
  const lateA = deferred()
  const requests = []
  const webApi = {
    nginxDiscovery: (id, refresh, signal) => {
      requests.push({ id, refresh, signal })
      return id === A ? lateA.promise : Promise.resolve([inventory(id)])
    },
  }
  const panel = await h.compile('../src/components/web/NginxDiscoveryPanel.tsx', {
    '../../api': { getActiveOrgId: () => 'default', webApi },
  })
  const Panel = ({ scope }) => panel.default({ discovery: panel.useNginxDiscovery(scope), now: Date.now() })
  h.render(Panel, { scope: A })
  h.render(Panel, { scope: B })
  await h.flush()
  let tables = h.all().filter(n => n.type === h.ui.Table)
  assert.equal(tables.length, 2)
  const http = tables[0].props.dataSource[0]
  const stream = tables[1].props.dataSource[0]
  assert.equal(http.serverId, B)
  assert.equal(http.routes.length, 2)
  assert.equal(stream.tls_passthrough, true)
  assert.ok(h.all().some(n => n.props.children === '四层代理（stream / SNI）'))
  assert.equal(requests[0].id, A)
  assert.equal(requests[0].signal.aborted, true)
  lateA.resolve([inventory(A)])
  await h.flush()
  assert.equal(h.all().filter(n => n.type === h.ui.Table)[0].props.dataSource[0].serverId, B)

  const search = h.all().find(n => n.props['aria-label'] === '筛选外部 Nginx 配置')
  search.props.onChange({ target: { value: '3002' } })
  h.render()
  tables = h.all().filter(n => n.type === h.ui.Table)
  assert.equal(tables[0].props.dataSource.length, 1)
  assert.equal(tables[1].props.dataSource.length, 0)
  const actions = tables[0].props.columns.find(c => c.key === 'preview').render(null, http)
  assert.equal(actions.props.children, '查看配置')
  actions.props.onClick()
  h.render()
  assert.equal(h.all().find(n => n.type === h.ui.Modal).props.open, true)

  h.render(Panel, { scope: C })
  await h.flush()
  assert.equal(h.all().find(n => n.type === h.ui.Modal).props.open, false)
  assert.equal(h.all().filter(n => n.type === h.ui.Table)[0].props.dataSource[0].serverId, C)
})


test('certificate tab groups repeated leaf certificates per host, path and fingerprint', async t => {
  const h = createHarness()
  t.after(() => h.unmount())
  const { NginxDiscoveryCertificates } = await h.compile('../src/components/web/NginxDiscoveryPanel.tsx')
  const two = inventory(B)
  two.entries[0].certificates = [cert, { ...cert, fingerprint_sha256: 'c2' }]
  const view = NginxDiscoveryCertificates({ discovery: { hosts: [inventory(A), two] }, now: 1999913600000 })
  const table = h.all(view).find(node => node.type === h.ui.Table)
  assert.deepEqual(table.props.dataSource.map(row => [row.server, row.cert.fingerprint_sha256]), [[A, 'c1'], [B, 'c1'], [B, 'c2']])
  assert.ok(h.all(view).some(node => node.props.children === '本机发现 · 只读'))
})
