import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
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

test('P0-1: ThemeProvider commits data-theme via useLayoutEffect before child effects and supports memory-only default', () => {
  const provider = readSrc('theme/ThemeProvider.tsx')
  assert.match(provider, /useLayoutEffect\(\(\) => \{\s*syncDocumentTheme\(resolved\)\s*\}, \[resolved\]\)/)
  assert.doesNotMatch(provider, /useEffect\(\(\) => \{\s*(?:document\.documentElement\.dataset\.theme|syncDocumentTheme)/)
  assert.match(provider, /const setPreference = useCallback\([\s\S]*syncDocumentTheme\(/)
  assert.match(provider, /const applyDefaultPreference = useCallback\([\s\S]*if \(readStoredPreference\(\) !== null\) return/)
  // applyDefaultPreference must not write localStorage
  const applyDefaultBody = provider.slice(
    provider.indexOf('const applyDefaultPreference'),
    provider.indexOf('const toggleQuick'),
  )
  assert.doesNotMatch(applyDefaultBody, /localStorage\.setItem/)

  const login = readSrc('pages/Login.tsx')
  assert.match(login, /applyDefaultPreference\(info\.default_theme\)/)
})

test('P0-2: EE solid CTA buttons use high-contrast --oh-ee-solid tokens instead of light --oh-ee', () => {
  const css = readSrc('theme/variables.css')
  assert.match(css, /--oh-ee-solid:\s*#7C3AED/)
  assert.match(css, /--oh-ee-solid-hover:\s*#6D28D9/)
  assert.match(css, /\.oh-btn-ee\.ant-btn-primary/)

  for (const file of [
    'components/common/EEFeaturePreview.tsx',
    'components/common/QuotaUpgradeModal.tsx',
    'pages/Settings.tsx',
  ]) {
    const src = readSrc(file)
    assert.match(src, /oh-btn-ee/, `${file} must apply oh-btn-ee`)
    assert.doesNotMatch(src, /background:\s*'var\(--oh-ee\)'/, `${file} must not use var(--oh-ee) as button background`)
  }
})

test('P0-3: FileEditor uses CodeMirror 6, Myers diff, and dedicated dark code surface tokens', () => {
  const editor = readSrc('components/FileEditor.tsx')
  assert.match(editor, /@codemirror\/view/)
  assert.match(editor, /@codemirror\/search/)
  assert.match(editor, /computeLineDiff/)
  assert.match(editor, /--oh-code-border/)
  assert.match(editor, /--oh-code-add/)
  assert.match(editor, /--oh-code-del/)
  assert.doesNotMatch(editor, /<textarea\b/)
  assert.doesNotMatch(editor, /buildSimpleDiff/)
})

test('P0-4 & static audit: zero <Alert> walls and zero unauthorized hardcoded colors outside theme/ and brand SVG', () => {
  const files = walk(SRC_ROOT)
  const alertHits = []
  const hexHits = []
  const rgbaHits = []

  for (const file of files) {
    const content = readFileSync(file, 'utf8')
    const rel = file.slice(SRC_ROOT.length)
    if (/<Alert\b/.test(content)) alertHits.push(rel)

    if (!rel.startsWith('theme/') && rel !== 'components/common/OpsHubLogo.tsx') {
      if (/#[0-9a-fA-F]{3,8}\b/.test(content)) hexHits.push(rel)
      if (/rgba?\(/.test(content)) rgbaHits.push(rel)
    }
  }

  assert.deepEqual(alertHits, [], `Unexpected <Alert> usage in: ${alertHits.join(', ')}`)
  assert.deepEqual(hexHits, [], `Unexpected hardcoded hex in: ${hexHits.join(', ')}`)
  assert.deepEqual(rgbaHits, [], `Unexpected hardcoded rgba() in: ${rgbaHits.join(', ')}`)
})

test('P1 & P2 contracts: dynamic titles, TaskStream wiring, sidebar tokens, responsive drawers & FileManager scroll', () => {
  const shell = readSrc('layouts/AppShell.tsx')
  const detail = readSrc('pages/ServerDetail.tsx')
  const login = readSrc('pages/Login.tsx')
  const stream = readSrc('components/StreamOutput.tsx')
  const metrics = readSrc('components/MetricsPanel.tsx')
  const css = readSrc('theme/variables.css')
  const fm = readSrc('components/FileManager.tsx')
  const term = readSrc('components/TerminalPanel.tsx')

  // P1-1 dynamic document.title
  assert.match(shell, /document\.title =/)
  assert.match(detail, /document\.title =/)
  assert.match(login, /document\.title =/)

  // P1-2 TaskStreamContext wiring
  assert.match(stream, /recordTask/)
  assert.match(stream, /updateTask/)

  // P1-5 TerminalPanel per-tab connStates + command snippets drawer
  assert.match(term, /connStates/)
  assert.match(term, /常用命令片段/)

  // P1-6 & P1-7 tokens
  assert.match(metrics, /fillerColor:\s*palette\.brandSoft/)
  assert.match(css, /--oh-sidebar-brand:\s*#60A5FA/)
  assert.match(css, /--oh-sidebar-ee:\s*#C4B5FD/)

  // P1-8 & P1-9 responsive rules & no double scroll in FileManager
  assert.match(css, /@media \(max-width: 900px\)/)
  assert.match(css, /@media \(max-width: 768px\)/)
  assert.doesNotMatch(fm, /calc\(100vh - 410px\)/)

  for (const drawerFile of [
    'pages/Servers.tsx',
    'components/db/InstanceDrawer.tsx',
    'components/HostServicesPanel.tsx',
    'pages/Cron.tsx',
    'components/common/TaskStreamDrawer.tsx',
  ]) {
    assert.match(readSrc(drawerFile), /maxWidth:\s*'100vw'/, `${drawerFile} Drawer must cap maxWidth: 100vw`)
  }
})

test('Wave 1 frontend wiring & designer minor polish notes are satisfied', () => {
  const editor = readSrc('components/FileEditor.tsx')
  const stream = readSrc('components/StreamOutput.tsx')
  const dashboard = readSrc('pages/Dashboard.tsx')
  const servers = readSrc('pages/Servers.tsx')
  const serverDetail = readSrc('pages/ServerDetail.tsx')
  const audit = readSrc('pages/Audit.tsx')
  const settings = readSrc('pages/Settings.tsx')
  const sites = readSrc('pages/Sites.tsx')
  const siteForm = readSrc('components/web/SiteFormModal.tsx')

  // Designer minor note 1: FileEditor does not remount CM6 on Save (depends on loaded + loadSeq, not info)
  assert.match(editor, /const \[loadSeq, setLoadSeq\] = useState\(0\)/)
  assert.match(editor, /\}, \[mode, loaded, loadSeq, error, detectedLang\]\)/)

  // Designer minor note 2: StreamOutput stabilizes updateTask effect deps to primitive counters
  assert.match(stream, /const okCount = list\.filter/)
  assert.match(stream, /\}, \[job, finished, allOk, fatal, okCount, failCount, totalCount\]\)/)

  // Wave 1 live API wiring
  assert.match(dashboard, /wave1Api\.dashboardOverview\(/)
  assert.match(servers, /wave1Api\.listServerGroups\(/)
  assert.match(servers, /wave1Api\.listServersFiltered\(/)
  assert.match(servers, /wave1Api\.updateServerMetadata\(/)
  assert.match(serverDetail, /wave1Api\.updateServerMetadata\(/)
  assert.match(audit, /wave1Api\s*\.queryAudit\(/)
  assert.match(audit, /wave1Api\.auditExportUrl\(/)
  assert.match(settings, /wave1Api\.listUsers\(/)
  assert.match(settings, /wave1Api\.mfaSetup\(/)
  assert.match(settings, /wave1Api\.listSessions\(/)
  assert.match(settings, /wave1Api\.updateSecuritySettings\(/)
  assert.match(settings, /wave1Api\.installLicense\(/)
  assert.match(settings, /wave1Api\.deleteLicense\(/)
  assert.match(sites, /wave1Api\.siteLiveConfig\(/)
  assert.match(siteForm, /extractNginxValidationDetails\(/)
})
