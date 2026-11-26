import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const src = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8')

test('wave2Api wires all 7 Wave 2 domains and never bypasses security guards', () => {
  const api = src('../src/services/wave2Api.ts')

  // 1. Multi-language runtimes
  for (const path of [
    '/api/runtimes/catalog',
    '/runtimes/install',
    '/runtimes/detect',
    '/php-ini',
    '/api/runtimes/instances',
    '/logs?lines=',
  ]) {
    assert.ok(api.includes(path), `wave2Api missing runtime endpoint fragment: ${path}`)
  }

  // 2. Site presets, revisions & DNS credentials
  for (const path of [
    '/api/sites/rewrite-presets',
    '/revisions',
    '/rollback',
    '/api/dns-credentials',
  ]) {
    assert.ok(api.includes(path), `wave2Api missing site/DNS endpoint fragment: ${path}`)
  }

  // 3. HostOps: systemd, processes, ports, firewall, file power-tools & trash
  for (const path of [
    '/services',
    '/processes',
    '/kill',
    '/ports',
    '/firewall/toggle',
    '/firewall/rules',
    '/files/compress',
    '/files/extract',
    '/files/copy',
    '/files/move',
    '/files/search',
    '/files/download-url',
    '/files/trash',
    '/files/trash/empty',
  ]) {
    assert.ok(api.includes(path), `wave2Api missing hostops endpoint fragment: ${path}`)
  }

  // 4. Cron
  for (const path of ['/api/cron/preview', '/api/cron/jobs', '/toggle', '/run', '/executions']) {
    assert.ok(api.includes(path), `wave2Api missing cron endpoint fragment: ${path}`)
  }

  // 5. Compose editor
  for (const path of ['/docker/compose/projects', '/files']) {
    assert.ok(api.includes(path), `wave2Api missing compose endpoint fragment: ${path}`)
  }

  // 6. Alerting & 7-channel 1-click test
  for (const path of [
    '/api/alerts/events',
    '/ack',
    '/api/alerts/rules',
    '/api/notifications/channels',
    '/test',
  ]) {
    assert.ok(api.includes(path), `wave2Api missing alerting/notification endpoint fragment: ${path}`)
  }

  // 7. System settings
  assert.ok(api.includes('/api/system/settings'), 'wave2Api missing /api/system/settings')

  // Security red-lines: never expose lockout bypass or private SSRF override flags in frontend
  assert.doesNotMatch(api, /force_override_lockout_guard/)
  assert.doesNotMatch(api, /allow_private_net/)
})

test('Phase 2 pages are fully wired to live Wave 2 endpoints without legacy phase2Adapters', () => {
  const wiredFiles = [
    '../src/pages/Runtimes.tsx',
    '../src/pages/Sites.tsx',
    '../src/components/web/SiteFormModal.tsx',
    '../src/components/web/CertModal.tsx',
    '../src/components/HostServicesPanel.tsx',
    '../src/components/HostFirewallPanel.tsx',
    '../src/components/FileManager.tsx',
    '../src/pages/Cron.tsx',
    '../src/components/HostCronPanel.tsx',
    '../src/pages/Backups.tsx',
    '../src/components/backup/JobFormModal.tsx',
    '../src/components/docker/ComposeView.tsx',
    '../src/pages/Alerts.tsx',
    '../src/pages/Notifications.tsx',
    '../src/pages/Settings.tsx',
    '../src/layouts/AppShell.tsx',
  ]

  for (const rel of wiredFiles) {
    const content = src(rel)
    assert.doesNotMatch(content, /phase2Adapters/, `${rel} must not depend on legacy phase2Adapters`)
  }

  // Anti-lockout two-step confirmation in HostFirewallPanel
  const fw = src('../src/components/HostFirewallPanel.tsx')
  assert.match(fw, /extractLockoutConfirmDetails/)
  assert.match(fw, /confirm_token/)
  assert.match(fw, /expected_ruleset_hash/)
  assert.doesNotMatch(fw, /force_override_lockout_guard/)

  // CodeMirror 6 wired into Cron, ComposeView, and SiteFormModal
  assert.match(src('../src/pages/Cron.tsx'), /CodeMirrorField/)
  assert.match(src('../src/components/docker/ComposeView.tsx'), /CodeMirrorField/)
  assert.match(src('../src/components/web/SiteFormModal.tsx'), /CodeMirrorField/)

  // Redis online restore + L2 confirmation in Backups
  const backups = src('../src/pages/Backups.tsx')
  assert.match(backups, /confirm_target/)
  assert.match(backups, /DangerConfirmModal/)
  assert.doesNotMatch(backups, /r\.kind !== 'redis'/)

  // 1-click test in Notifications without violating draft isolation
  const notif = src('../src/pages/Notifications.tsx')
  assert.match(notif, /sendDirectChannelTest/)
  assert.match(notif, /发送测试消息/)

  // Unified Settings syncs capabilities
  const settings = src('../src/pages/Settings.tsx')
  assert.match(settings, /wave2Api\.getSystemSettings/)
  assert.match(settings, /wave2Api\.updateSystemSettings/)
})
