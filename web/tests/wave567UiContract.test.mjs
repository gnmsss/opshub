import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

const SRC_ROOT = new URL('../src/', import.meta.url).pathname

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walk(full, out)
    else if (/\.(ts|tsx)$/.test(name)) out.push(full)
  }
  return out
}

const readSrc = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8')

test('Wave 5-7 Design System red lines: 0 <Alert>, 0 unauthorized hex/rgba, 14 sidebar items, 5 security tabs', () => {
  const files = walk(SRC_ROOT)
  const alertHits = []
  const hexHits = []
  const rgbaHits = []
  const calc100vhHits = []

  for (const file of files) {
    const content = readFileSync(file, 'utf8')
    const rel = file.slice(SRC_ROOT.length)
    if (/<Alert\b/.test(content)) alertHits.push(rel)
    if (/calc\(100vh/.test(content)) calc100vhHits.push(rel)
    if (!rel.startsWith('theme/') && rel !== 'components/common/OpsHubLogo.tsx') {
      if (/#[0-9a-fA-F]{3,8}\b/.test(content)) hexHits.push(rel)
      if (/rgba?\(/.test(content)) rgbaHits.push(rel)
    }
  }

  assert.deepEqual(alertHits, [], `Forbidden <Alert> found in: ${alertHits.join(', ')}`)
  assert.deepEqual(calc100vhHits, [], `Forbidden calc(100vh found in: ${calc100vhHits.join(', ')}`)
  assert.deepEqual(hexHits, [], `Unauthorized hex colors found in: ${hexHits.join(', ')}`)
  assert.deepEqual(rgbaHits, [], `Unauthorized rgba() found in: ${rgbaHits.join(', ')}`)

  // Strictly 14 top-level sidebar items in AppShell.tsx
  const shell = readSrc('layouts/AppShell.tsx')
  const navBlockMatch = shell.match(/const base:\s*NavGroup\[\]\s*=\s*\[[\s\S]*?\n    \]/)
  assert.ok(navBlockMatch, 'base: NavGroup[] not found in AppShell.tsx')
  const pathCount = (navBlockMatch[0].match(/path:\s*'\/[^']*'/g) ?? []).length
  assert.equal(pathCount, 14, `Expected strictly 14 top-level sidebar items, got ${pathCount}`)
  const titlesBlock = shell.match(/const ROUTE_TITLES:\s*Record<string,\s*string>\s*=\s*\{[\s\S]*?\n\}/)
  assert.ok(titlesBlock, 'ROUTE_TITLES not found in AppShell.tsx')
  const titleCount = (titlesBlock[0].match(/'\/[^']*':/g) ?? []).length
  assert.equal(titleCount, 14, `Expected strictly 14 ROUTE_TITLES entries, got ${titleCount}`)

  // Strictly 5 top-level tabs in Security.tsx
  const sec = readSrc('pages/Security.tsx')
  for (const key of ['firewall', 'ssh', 'fail2ban', 'waf', 'cis']) {
    assert.match(sec, new RegExp(`key:\\s*'${key}'`), `Security.tsx missing tab key '${key}'`)
  }
  const tabsStart = sec.indexOf('items={[')
  const tabsEnd = sec.indexOf(']}\n        />', tabsStart)
  assert.ok(tabsStart >= 0 && tabsEnd > tabsStart, 'Tabs items block not found in Security.tsx')
  const tabsSection = sec.slice(tabsStart, tabsEnd)
  const tabKeyCount = (tabsSection.match(/key:\s*'/g) ?? []).length
  assert.equal(tabKeyCount, 5, `Expected strictly 5 top-level tabs in Security.tsx, got ${tabKeyCount}`)
})

test('Wave 5A & 5B CE API client and UI views are fully wired', () => {
  const api5 = readSrc('services/wave5Api.ts')
  for (const frag of [
    '/docker/containers',
    '/recreate',
    '/docker/networks',
    '/docker/volumes',
    '/api/docker/registries',
    '/docker/images/export',
    '/docker/images/import',
    '/api/apps/installed',
    '/api/apps/catalog/sync',
    '/query?format=csv',
    '/redis/keys',
    '/slow-logs',
    '/logs/stream',
    '/logs/rotate',
    '/disks?',
    '/packages/updates',
    '/packages/upgrade',
    '/ssh-hardening',
    '/fail2ban',
    '/api/agents/versions',
    '/agent/diagnose',
    '/agent/upgrade',
    '/api/agents/upgrade/batch',
    '/agent/uninstall',
    '/ssh/poll-metrics',
    '/api/files/distribute',
    '/api/terminal/snippets',
  ]) {
    assert.ok(api5.includes(frag), `wave5Api.ts missing endpoint fragment: ${frag}`)
  }

  assert.match(readSrc('pages/Docker.tsx'), /NetworksView/)
  assert.match(readSrc('pages/Docker.tsx'), /VolumesView/)
  assert.match(readSrc('pages/Docker.tsx'), /RegistriesView/)
  assert.match(readSrc('components/docker/ContainersView.tsx'), /ContainerCreateRecreateModal/)
  assert.match(readSrc('components/docker/ImagesView.tsx'), /importImageTar/)
  assert.match(readSrc('components/docker/ImagesView.tsx'), /imageExportUrl/)
  assert.match(readSrc('components/docker/ComposeView.tsx'), /ComposeEEDeployModal/)
  assert.match(readSrc('pages/Apps.tsx'), /listInstalledApps/)
  assert.match(readSrc('pages/Apps.tsx'), /syncAppCatalog/)
  assert.match(readSrc('components/db/AddInstanceModal.tsx'), /mongodb/)
  assert.match(readSrc('components/db/AddInstanceModal.tsx'), /auth_source/)
  assert.match(readSrc('components/db/InstanceDrawer.tsx'), /SQLConsoleTab/)
  assert.match(readSrc('components/db/InstanceDrawer.tsx'), /RedisBrowserTab/)
  assert.match(readSrc('components/db/InstanceDrawer.tsx'), /DBMetricsAndTuningTab/)
  assert.match(readSrc('pages/Sites.tsx'), /SiteLiveLogsDrawer/)
  assert.match(readSrc('pages/Sites.tsx'), /SiteFullBackupModal/)
  assert.match(readSrc('pages/Sites.tsx'), /CertInspectAndSyncDrawer/)
  assert.match(readSrc('components/MetricsPanel.tsx'), /getServerDisks/)
  assert.match(readSrc('components/HostServicesPanel.tsx'), /listPackageUpdates/)
  assert.match(readSrc('components/HostServicesPanel.tsx'), /upgradePackagesStream/)
  assert.match(readSrc('components/FileManager.tsx'), /distributeFiles/)
  assert.match(readSrc('components/TerminalPanel.tsx'), /listTerminalSnippets/)
  assert.match(readSrc('components/TerminalPanel.tsx'), /oh-broadcast-banner/)
  assert.match(readSrc('components/SSHConnectionsPanel.tsx'), /pollSSHMetrics/)
  assert.match(readSrc('components/SSHConnectionsPanel.tsx'), /Host Key 已 Pin/)
})

test('Pure CE boundary: EE panels & /api/ee/ clients stripped, CE EEFeaturePreview shells and responsive Drawers intact', () => {
  for (const removedRel of [
    'services/eeApi.ts',
    'services/eeWave67Api.ts',
    'components/ee/Wave7EEPanels.tsx',
    'components/bastion/TerminalRecordingsPanel.tsx',
    'components/governance/ApprovalsJitTab.tsx',
    'components/governance/CustomRbacTab.tsx',
    'components/governance/OrgResourceGroupsTab.tsx',
    'components/governance/SsoDirectoryTab.tsx',
    'components/settings/HAClusterPanel.tsx',
    'pages/SSOCallback.tsx',
    'asciicastV2.mjs',
  ]) {
    assert.equal(existsSync(join(SRC_ROOT, removedRel)), false, `Pure CE repo must not include ${removedRel}`)
  }

  // Every EE preview surface renders lightweight EEFeaturePreview
  for (const rel of [
    'components/docker/DockerResourcesPanel.tsx',
    'components/db/DatabaseWorkbenchTabs.tsx',
    'components/web/SiteWave56Drawers.tsx',
    'components/security/SecurityWave56Tabs.tsx',
    'components/servers/FleetBatchAndAgentDrawers.tsx',
    'pages/Alerts.tsx',
    'pages/Apps.tsx',
    'pages/Audit.tsx',
    'pages/Backups.tsx',
    'pages/Dashboard.tsx',
    'pages/Databases.tsx',
    'pages/Governance.tsx',
    'pages/Settings.tsx',
  ]) {
    assert.match(readSrc(rel), /EEFeaturePreview/, `${rel} must guard EE surfaces with EEFeaturePreview`)
  }

  // Every CE Drawer caps maxWidth: '100vw'
  for (const rel of [
    'components/web/SiteWave56Drawers.tsx',
    'components/servers/FleetBatchAndAgentDrawers.tsx',
    'components/TerminalPanel.tsx',
  ]) {
    assert.match(readSrc(rel), /maxWidth:\s*'100vw'/, `${rel} Drawer must cap maxWidth: 100vw`)
  }

  assert.match(readSrc('pages/Cron.tsx'), /FleetCronTab/)
  assert.match(readSrc('pages/Servers.tsx'), /AgentLifecycleDrawer/)
  assert.match(readSrc('pages/Servers.tsx'), /BatchOrchestrationDrawer/)
})

test('Final UI v2 CE QA fixes are enforced', () => {
  // White-label bootstrap consumption on CE shell & login
  assert.match(readSrc('utils/whitelabel.ts'), /applyWhiteLabelCss/)
  assert.match(readSrc('contexts/CapabilitiesContext.tsx'), /applyWhiteLabelCss/)
  assert.match(readSrc('pages/Login.tsx'), /applyWhiteLabelCss/)
  assert.match(readSrc('pages/Login.tsx'), /bootstrap\.login_title/)

  // SSH convert-to-Agent
  assert.match(readSrc('components/SSHConnectionsPanel.tsx'), /转为 Agent/)

  // Terminal broadcast banner token + SFTP file sidebar
  const termPanel = readSrc('components/TerminalPanel.tsx')
  assert.match(termPanel, /SFTP 侧边栏/)
  assert.doesNotMatch(termPanel, /oh-broadcast-banner[^}]*background:/)

  // useLayoutEffect for ECharts / xterm theme sync
  for (const rel of [
    'components/MetricsPanel.tsx',
    'components/TerminalView.tsx',
    'components/docker/LogsModal.tsx',
  ]) {
    assert.match(readSrc(rel), /useLayoutEffect/, `${rel} must use useLayoutEffect for theme sync`)
  }

  // DB workbench SQL format & color-coded Redis pills
  const dbTabs = readSrc('components/db/DatabaseWorkbenchTabs.tsx')
  assert.match(dbTabs, /格式化 SQL/)
  assert.match(dbTabs, /redisTypeTone/)

  // Dark primary hover contrast & sidebar group label & Audit quick preview link
  assert.match(readSrc('theme/tokens.ts'), /colorPrimaryHover:\s*'#1D4ED8'/)
  assert.match(readSrc('layouts/AppShell.tsx'), /企业治理与系统/)
  assert.match(readSrc('pages/Audit.tsx'), /SHA-256 哈希链验签/)
})
