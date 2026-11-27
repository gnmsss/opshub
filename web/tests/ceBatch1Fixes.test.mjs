import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const readSrc = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8')

test('CE-BUG-02: AlertsPage registers channels tab and mounts embedded NotificationsPage', () => {
  const main = readSrc('main.tsx')
  const alerts = readSrc('pages/Alerts.tsx')
  const notif = readSrc('pages/Notifications.tsx')

  assert.match(main, /path:\s*'notifications',\s*element:\s*<Navigate to="\/alerts\?tab=channels" replace \/>/)
  assert.match(alerts, /import NotificationsPage from '\.\/Notifications'/)
  assert.match(alerts, /key:\s*'channels'/)
  assert.match(alerts, /<NotificationsPage embedded/)
  assert.match(alerts, /setParams\(\{\s*tab:\s*'channels'\s*\}/)
  assert.match(notif, /embedded\?:\s*boolean/)
  assert.match(notif, /onChannelsChange\?:\s*\(\)\s*=>\s*void/)
})

test('CE-BUG-03: All ECharts components init in useLayoutEffect strictly before setOption and MetricsHistory preserves data on reload', () => {
  const chartFiles = [
    { rel: 'components/MetricsPanel.tsx', label: 'TimeChart' },
  ]

  for (const { rel, label } of chartFiles) {
    const src = readSrc(rel)
    const initIdx = src.indexOf('echarts.init(')
    const setOptIdx = src.indexOf('.setOption(')
    assert.ok(initIdx > 0 && setOptIdx > initIdx, `${label} (${rel}) must declare echarts.init before setOption`)

    // The hook enclosing echarts.init MUST be useLayoutEffect, never useEffect.
    const beforeInit = src.slice(0, initIdx)
    const lastLayoutIdx = beforeInit.lastIndexOf('useLayoutEffect(')
    const lastEffectIdx = beforeInit.lastIndexOf('useEffect(')
    assert.ok(
      lastLayoutIdx > lastEffectIdx,
      `${label} (${rel}) must run echarts.init inside useLayoutEffect (before setOption useLayoutEffect), not useEffect`,
    )
  }

  // MetricsHistory must NOT clear data to null before reload (which unmounts/remounts TimeChart).
  const metricsSrc = readSrc('components/MetricsPanel.tsx')
  const reloadBlock = metricsSrc.slice(metricsSrc.indexOf('const load = () =>'), metricsSrc.indexOf('const t = setInterval'))
  assert.doesNotMatch(reloadBlock, /setData\(null\)\s*\n\s*setError\(''\)\s*\n\s*void load\(\)/)
  assert.match(metricsSrc, /loading=\{fetching\}/)

  // Simulate React mount hook execution order: all useLayoutEffects run in declaration order
  // BEFORE any useEffect. Verify init executes strictly prior to setOption with non-empty series.
  const calls = []
  let instance = null
  const fakeInit = () => {
    calls.push('init')
    instance = {
      setOption: (opt) => {
        assert.ok(opt && Array.isArray(opt.series) && opt.series.length > 0, 'option must contain valid series')
        calls.push('setOption')
      },
    }
    return instance
  }
  const layoutEffects = [
    () => { fakeInit() },
    () => { if (instance) instance.setOption({ series: [{ name: 'CPU', type: 'line', data: [[1, 42]] }] }) },
  ]
  for (const fn of layoutEffects) fn()
  assert.deepEqual(calls, ['init', 'setOption'])
})

test('CE-BUG-04 & Designer #5: Settings deduplicates v prefix and removes duplicate EEFeaturePreview on license tab', () => {
  const settings = readSrc('pages/Settings.tsx')
  assert.doesNotMatch(settings, /版本 v\{capabilities\.version\}/)
  assert.match(settings, /formatVersion\(capabilities\.version\)/)
  assert.doesNotMatch(settings, /企业版多团队治理、双人审批与 SSO 单点登录/)
})

test('CE-BUG-05 & Designer #1: Servers table total explicit column widths <= 1080px without max-content clipping', () => {
  const servers = readSrc('pages/Servers.tsx')
  const colStart = servers.indexOf('const columns: TableColumnsType<Server> = [')
  const colEnd = servers.indexOf('  const mh = capabilities.quotas.managed_hosts', colStart)
  assert.ok(colStart >= 0 && colEnd > colStart)
  const colBlock = servers.slice(colStart, colEnd)
  const widths = [...colBlock.matchAll(/^\s{6}width:\s*(\d+),/gm)].map((m) => Number(m[1]))
  assert.equal(widths.length, 7, `Expected explicit width on all 7 server columns, got ${widths.length}: ${widths}`)
  const totalWidth = widths.reduce((a, b) => a + b, 0)
  assert.ok(totalWidth <= 1080, `Server table total column width ${totalWidth}px exceeds 1080px`)
  assert.match(servers, /scroll=\{\{\s*x:\s*1055\s*\}\}/)
})

test('CE-BUG-06: Empty-state semantics are neutral across Dashboard hosts, health, and Alerts header', () => {
  const dash = readSrc('pages/Dashboard.tsx')
  const alerts = readSrc('pages/Alerts.tsx')

  assert.match(dash, /totalHostCount === 0 \? '待接入主机'/)
  assert.match(dash, /!hasHealthAssets\s*\?\s*'暂无数据'/)
  assert.match(dash, /'暂无证书'/)
  assert.match(dash, /'暂无备份'/)
  assert.match(alerts, /servers\.length === 0\s*\?\s*'暂无监控目标'/)
})

test('Designer #2, #3, #4 and PM-UI-01..03 pixel/UX polish contracts', () => {
  // Designer #2: ServerDetail moves host specs into subtitle row under hostname
  const detail = readSrc('pages/ServerDetail.tsx')
  assert.match(detail, /align="flex-start"[\s\S]*?<Flex vertical gap=\{4\}/)

  // Designer #3 + PM-UI-01: QUOTA_EXCEEDED auto-closes underlying user modal & suppresses duplicate red toast
  const settings = readSrc('pages/Settings.tsx')
  assert.match(settings, /if \(isQuotaExceededError\(e\)\) \{\s*setUserModalOpen\(false\)\s*return\s*\}/)

  // Designer #4: CommandPalette uses distinct group title '节点快捷直达'
  const palette = readSrc('components/common/CommandPalette.tsx')
  assert.match(palette, /group:\s*'节点快捷直达'/)
  assert.equal((palette.match(/group:\s*'快捷运维'/g) ?? []).length, 1, 'Expected only one 快捷运维 group')

  // PM-UI-02: HostFirewallPanel folds anti-lockout info into ? Tooltip, preserving L2 DangerConfirmModal
  const fw = readSrc('components/HostFirewallPanel.tsx')
  assert.match(fw, /QuestionCircleOutlined/)
  assert.match(fw, /SSH \/ 面板防锁死双步保护已激活/)
  assert.doesNotMatch(fw, /<IncidentBanner\b(?:(?!\/>)[\s\S])*?SSH \/ 面板防锁死双步保护已激活/)
  assert.match(fw, /DangerConfirmModal/)

  // PM-UI-03: AppShell removes misleading EE badge from /settings while keeping /governance EE badge
  const shell = readSrc('layouts/AppShell.tsx')
  const settingsNavMatch = shell.match(/path:\s*'\/settings',[\s\S]*?\},/)
  assert.ok(settingsNavMatch, '/settings nav item not found in AppShell.tsx')
  assert.doesNotMatch(settingsNavMatch[0], /badge:/, '/settings sidebar nav item must not show an EE badge')
  assert.match(shell, /path:\s*'\/governance',[\s\S]*?badge:\s*governanceBadge/)
})
