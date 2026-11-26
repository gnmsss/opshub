import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  ALLOWED_SETUP_DB_DRIVERS,
  canManageUpgrades,
  canProceedFromSetupStep1,
  canProceedFromSetupStep2,
  canSubmitUpgradeConfirm,
  evaluatePasswordStrength,
  evaluateUpgradeStageStates,
  extractAndStripSetupToken,
  filterSupportedDBDrivers,
  formatBytesCompact,
  formatDBDriverLabel,
  formatSetupDBVersionLabel,
  formatVerificationCheckMessage,
  getUpgradeStateMeta,
  getUpgradeTerminalStageLabel,
  HA_MAINTENANCE_WINDOW_NOTICE,
  hasAvailableUpgrade,
  localizeSetupTestMessage,
  MIN_SETUP_ADMIN_PASSWORD_LENGTH,
  parsePubkeyMismatchDetails,
  PUBKEY_GATE_NAMES,
  PUBKEY_ROTATION_CONFIRM_PHRASE,
  RESET_HALTED_CONFIRM_PHRASE,
  SECRET_KEY_MISMATCH_GUIDANCE,
  SETUP_PASSWORD_POLICY_HINT,
  sortVerificationChecks,
  UPGRADE_STATE_META,
  validateSetupAdminPassword,
} from '../src/v21SetupUpgradeLogic.mjs'

const readSrc = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8')

test('v2.1 Setup DB drivers strictly allow only sqlite and postgres (0 MySQL)', () => {
  assert.deepEqual(ALLOWED_SETUP_DB_DRIVERS, ['sqlite', 'postgres'])
  assert.deepEqual(filterSupportedDBDrivers(['sqlite', 'postgres', 'mysql', 'mariadb']), ['sqlite', 'postgres'])
  assert.deepEqual(filterSupportedDBDrivers(['mysql']), ['sqlite', 'postgres'])
  assert.deepEqual(filterSupportedDBDrivers([]), ['sqlite', 'postgres'])
})

test('v2.1 Setup Token URL ?token= extraction and immediate history.replaceState stripping', () => {
  let replaced = null
  const token = extractAndStripSetupToken('?token=abc123SECRETtoken456&foo=1', (data, unused, url) => {
    replaced = { data, unused, url }
  })
  assert.equal(token, 'abc123SECRETtoken456')
  assert.deepEqual(replaced, { data: null, unused: '', url: '/setup' })

  let calledWhenMissing = false
  const empty = extractAndStripSetupToken('?foo=bar', () => {
    calledWhenMissing = true
  })
  assert.equal(empty, '')
  assert.equal(calledWhenMissing, false)
})

test('v2.1 Setup Step 1 DIFF-05 secret_key_compatible hard block and existing data adoption gate', () => {
  // Clean empty DB -> allowed
  assert.equal(
    canProceedFromSetupStep1({
      setupToken: 'valid-token-value',
      testResult: { ok: true, writable: true, has_existing_data: false, existing_users_count: 0, secret_key_compatible: true },
      adoptExistingData: false,
    }),
    true,
  )

  // Existing DB + compatible key without explicit adoption -> blocked
  assert.equal(
    canProceedFromSetupStep1({
      setupToken: 'valid-token-value',
      testResult: { ok: true, writable: true, has_existing_data: true, existing_users_count: 2, secret_key_compatible: true },
      adoptExistingData: false,
    }),
    false,
  )

  // Existing DB + compatible key WITH explicit adoption -> allowed
  assert.equal(
    canProceedFromSetupStep1({
      setupToken: 'valid-token-value',
      testResult: { ok: true, writable: true, has_existing_data: true, existing_users_count: 2, secret_key_compatible: true },
      adoptExistingData: true,
    }),
    true,
  )

  // Existing DB + secret_key_compatible === false -> HARD BLOCKED even if adoptExistingData is true!
  assert.equal(
    canProceedFromSetupStep1({
      setupToken: 'valid-token-value',
      testResult: { ok: true, writable: true, has_existing_data: true, existing_users_count: 2, secret_key_compatible: false },
      adoptExistingData: true,
    }),
    false,
  )
  assert.match(SECRET_KEY_MISMATCH_GUIDANCE, /OPSHUB_SECRET_KEY/)
  assert.match(SECRET_KEY_MISMATCH_GUIDANCE, /secret\.key/)
})

test('v2.1 Password policy (>=10 chars, upper+lower+digit) and 4-segment meter ([BUG-V21-02])', () => {
  assert.equal(MIN_SETUP_ADMIN_PASSWORD_LENGTH, 10)
  assert.match(SETUP_PASSWORD_POLICY_HINT, /10/)
  assert.equal(evaluatePasswordStrength('').score, 0)
  assert.equal(evaluatePasswordStrength('short').score, 1)
  assert.equal(evaluatePasswordStrength('aaaaaaaa').score, 1)
  assert.equal(evaluatePasswordStrength('aaaaaaaaaa').score, 1)
  assert.equal(evaluatePasswordStrength('Aaaaaaaaaa').score, 1)
  assert.equal(evaluatePasswordStrength('Abcdefgh12').score, 2)
  assert.equal(evaluatePasswordStrength('Abcdefgh1234').score, 3)
  assert.equal(evaluatePasswordStrength('Abcdefgh1234!@#').score, 4)

  // Strict policy rejections
  assert.equal(validateSetupAdminPassword('aaaaaaaa').valid, false)
  assert.equal(validateSetupAdminPassword('aaaaaaaaaa').valid, false)
  assert.equal(validateSetupAdminPassword('Aaaaaaaaaa').valid, false)
  assert.equal(validateSetupAdminPassword('AAAAAAAA11').valid, false)
  assert.equal(validateSetupAdminPassword('Abcdefgh12').valid, true)

  assert.equal(
    canProceedFromSetupStep2({
      adoptExistingData: false,
      adminUsername: 'admin',
      adminPassword: 'aaaaaaaa',
      adminPasswordConfirm: 'aaaaaaaa',
    }),
    false,
  )
  assert.equal(
    canProceedFromSetupStep2({
      adoptExistingData: false,
      adminUsername: 'admin',
      adminPassword: 'Abcdefgh12',
      adminPasswordConfirm: 'Abcdefgh12',
    }),
    true,
  )
  assert.equal(
    canProceedFromSetupStep2({
      adoptExistingData: true,
      adminUsername: '',
      adminPassword: '',
      adminPasswordConfirm: '',
    }),
    true,
  )
})

test('v2.1 All 9 upgrade states map 1:1 to Chinese status pill labels (zero raw English enums)', () => {
  const all9 = [
    'IDLE',
    'DOWNLOADING_AND_VERIFYING',
    'QUIESCING_AND_BACKING_UP',
    'SWAPPING_AND_MIGRATING',
    'STARTING_AND_PROBING',
    'COMMITTED',
    'ROLLING_BACK',
    'ROLLED_BACK',
    'ROLLBACK_FAILED_HALTED',
  ]
  assert.deepEqual(Object.keys(UPGRADE_STATE_META), all9)
  for (const code of all9) {
    const meta = getUpgradeStateMeta(code)
    assert.match(meta.label, /[\u4e00-\u9fa5]/, `${code} must have Chinese label`)
    assert.doesNotMatch(meta.label, new RegExp(code), `${code} must not leak raw enum in pill label`)
  }
})

test('v2.1 Upgrade permission gate and EE ROTATE-KEY pubkey rotation guard', () => {
  assert.equal(canManageUpgrades('owner', []), true)
  assert.equal(canManageUpgrades('custom_ops', ['system:write']), true)
  assert.equal(canManageUpgrades('admin', ['system:read']), false)
  assert.equal(canManageUpgrades('viewer', ['hosts:read']), false)

  const preflightOK = { passed: true }
  const preflightFail = { passed: false }

  // Normal passing verification + passing preflight
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: { passed: true, pubkey_rotation_required: false, checks: [] },
      preflight: preflightOK,
      allowPubkeyRotation: false,
      confirmRotationPhrase: '',
    }),
    true,
  )

  // Preflight failed -> blocked
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: { passed: true, pubkey_rotation_required: false, checks: [] },
      preflight: preflightFail,
      allowPubkeyRotation: false,
      confirmRotationPhrase: '',
    }),
    false,
  )

  // EE pubkey mismatch -> blocked by default, blocked with wrong phrase, unlocked ONLY with ROTATE-KEY
  const pubkeyMismatchVer = {
    passed: false,
    pubkey_rotation_required: true,
    checks: [
      { gate: 'ed25519_signature', passed: true },
      { gate: 'ee_license_pubkey_lock', passed: false },
    ],
  }
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: pubkeyMismatchVer,
      preflight: preflightOK,
      allowPubkeyRotation: false,
      confirmRotationPhrase: '',
    }),
    false,
  )
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: pubkeyMismatchVer,
      preflight: preflightOK,
      allowPubkeyRotation: true,
      confirmRotationPhrase: 'WRONG',
    }),
    false,
  )
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: pubkeyMismatchVer,
      preflight: preflightOK,
      allowPubkeyRotation: true,
      confirmRotationPhrase: PUBKEY_ROTATION_CONFIRM_PHRASE,
    }),
    true,
  )
  assert.equal(PUBKEY_ROTATION_CONFIRM_PHRASE, 'ROTATE-KEY')
  assert.equal(RESET_HALTED_CONFIRM_PHRASE, 'I-RECOVERED-MANUALLY')
  assert.equal(formatBytesCompact(512 * 1024 * 1024), '512 MiB')

  // [R2-P1-2] Canonical backend gate name 'license_pubkey_fingerprint' MUST unlock with ROTATE-KEY
  // ONLY when real preflight passed, and remain blocked when preflight.passed === false!
  assert.ok(PUBKEY_GATE_NAMES.includes('license_pubkey_fingerprint'))
  assert.ok(PUBKEY_GATE_NAMES.includes('ee_license_pubkey_lock'))
  const canonicalPubkeyMismatchVer = {
    passed: false,
    pubkey_rotation_required: true,
    checks: [
      { gate: 'ed25519_signature', passed: true },
      { gate: 'license_pubkey_fingerprint', passed: false },
    ],
  }
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: canonicalPubkeyMismatchVer,
      preflight: preflightOK,
      allowPubkeyRotation: false,
      confirmRotationPhrase: '',
    }),
    false,
  )
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: canonicalPubkeyMismatchVer,
      preflight: preflightOK,
      allowPubkeyRotation: true,
      confirmRotationPhrase: PUBKEY_ROTATION_CONFIRM_PHRASE,
    }),
    true,
  )
  assert.equal(
    canSubmitUpgradeConfirm({
      verification: canonicalPubkeyMismatchVer,
      preflight: preflightFail,
      allowPubkeyRotation: true,
      confirmRotationPhrase: PUBKEY_ROTATION_CONFIRM_PHRASE,
    }),
    false,
  )

  // [R2-P1-2] parsePubkeyMismatchDetails extracts real staged_id/manifest/verification/preflight
  // and NEVER fabricates preflight.passed = true when absent or failed.
  const parsedRealFail = parsePubkeyMismatchDetails({
    staged_id: 'stage_ee_123',
    current_fingerprint: 'aaaa1111',
    staged_fingerprint: 'bbbb2222',
    manifest: { version: 'v2.2.0-ee', edition: 'ee', schema_version: 1 },
    verification: canonicalPubkeyMismatchVer,
    preflight: { passed: false, checks: [{ name: 'disk_space', passed: false, message: 'low disk' }] },
  })
  assert.equal(parsedRealFail.staged_id, 'stage_ee_123')
  assert.equal(parsedRealFail.manifest.version, 'v2.2.0-ee')
  assert.equal(parsedRealFail.verification.pubkey_rotation_required, true)
  assert.equal(parsedRealFail.preflight.passed, false)
  assert.equal(parsedRealFail.preflight.checks.length, 1)

  const parsedMissingPreflight = parsePubkeyMismatchDetails({
    current_fingerprint: 'aaaa1111',
    staged_fingerprint: 'bbbb2222',
  })
  assert.equal(parsedMissingPreflight.preflight.passed, false)
  assert.equal(parsedMissingPreflight.verification.checks[0].gate, 'license_pubkey_fingerprint')

  // [BUG-V21-03] Sidebar update blue dot predicate
  assert.equal(hasAvailableUpgrade(null), false)
  assert.equal(hasAvailableUpgrade({ has_update: false, latest_release: { update_available: false } }), false)
  assert.equal(hasAvailableUpgrade({ has_update: true }), true)
  assert.equal(hasAvailableUpgrade({ latest_release: { update_available: true } }), true)

  // [BUG-V21-04] Five-gate canonical ordering strictly 1 -> 2 -> 3 -> 4 -> 5
  const scrambled = [
    { gate: 'ed25519_signature', passed: true },
    { gate: 'edition_match', passed: true },
    { gate: 'version_monotonic', passed: true },
    { gate: 'arch_and_binary_integrity', passed: true },
    { gate: 'license_pubkey_fingerprint', passed: true },
  ]
  assert.deepEqual(
    sortVerificationChecks(scrambled, 'ee').map((c) => c.gate),
    [
      'ed25519_signature',
      'edition_match',
      'arch_and_binary_integrity',
      'version_monotonic',
      'license_pubkey_fingerprint',
    ],
  )
  // [PM-V21-02] Pure CE mode hides Gate 5 (EE-only license pubkey lock) and shows 4 gates strictly 1..4
  assert.deepEqual(
    sortVerificationChecks(scrambled, 'ce').map((c) => c.gate),
    [
      'ed25519_signature',
      'edition_match',
      'arch_and_binary_integrity',
      'version_monotonic',
    ],
  )

  // [PM-V21-03] Deduplicate SQLite label, localize test-db English hints, normalize DB driver display
  assert.equal(formatDBDriverLabel('postgres'), 'PostgreSQL')
  assert.equal(formatDBDriverLabel('sqlite'), 'SQLite')
  assert.equal(formatDBDriverLabel(''), '—')
  assert.equal(formatSetupDBVersionLabel('sqlite', 'SQLite 3 (embedded)'), 'SQLite 3 (embedded)')
  assert.equal(formatSetupDBVersionLabel('postgres', '16.15'), 'PostgreSQL 16.15')
  assert.equal(formatSetupDBVersionLabel('postgres', 'PostgreSQL 16.15'), 'PostgreSQL 16.15')
  assert.match(localizeSetupTestMessage('SQLite path is writable and ready'), /SQLite/)
  assert.match(localizeSetupTestMessage('SQLite path is writable and ready'), /[\u4e00-\u9fa5]/)
  assert.match(localizeSetupTestMessage('PostgreSQL connection and permissions verified'), /PostgreSQL/)
  assert.match(localizeSetupTestMessage('PostgreSQL connection and permissions verified'), /[\u4e00-\u9fa5]/)

  // [BUG-V21-08] 5-stage progress stepper marks failed stage in error (not false green checkmarks!)
  assert.deepEqual(
    evaluateUpgradeStageStates({
      state: 'ROLLED_BACK',
      error_code: 'MIGRATION_FAILED',
      steps: [
        { phase: 'DOWNLOADING_AND_VERIFYING', status: 'succeeded' },
        { phase: 'QUIESCING_AND_BACKING_UP', status: 'succeeded' },
        { phase: 'SWAPPING_AND_MIGRATING', status: 'failed' },
      ],
    }),
    [
      { idx: 1, status: 'done' },
      { idx: 2, status: 'done' },
      { idx: 3, status: 'error' },
      { idx: 4, status: 'pending' },
      { idx: 5, status: 'warn' },
    ],
  )
  assert.deepEqual(
    evaluateUpgradeStageStates({
      state: 'ROLLED_BACK',
      error_code: 'HEALTH_WATCHDOG_FAILED',
      steps: [],
    }),
    [
      { idx: 1, status: 'done' },
      { idx: 2, status: 'done' },
      { idx: 3, status: 'done' },
      { idx: 4, status: 'error' },
      { idx: 5, status: 'warn' },
    ],
  )
  assert.deepEqual(
    evaluateUpgradeStageStates({
      state: 'ROLLBACK_FAILED_HALTED',
      error_code: 'BACKUP_FAILED',
      steps: [],
    }),
    [
      { idx: 1, status: 'done' },
      { idx: 2, status: 'error' },
      { idx: 3, status: 'pending' },
      { idx: 4, status: 'pending' },
      { idx: 5, status: 'error' },
    ],
  )
  assert.deepEqual(
    evaluateUpgradeStageStates({ state: 'COMMITTED' }),
    [
      { idx: 1, status: 'done' },
      { idx: 2, status: 'done' },
      { idx: 3, status: 'done' },
      { idx: 4, status: 'done' },
      { idx: 5, status: 'done' },
    ],
  )
  // [PM-V21-07] Stage 5 terminal labels clearly distinguish ROLLED_BACK vs ROLLBACK_FAILED_HALTED
  assert.equal(getUpgradeTerminalStageLabel('ROLLED_BACK'), '已自动回滚')
  assert.equal(getUpgradeTerminalStageLabel('ROLLBACK_FAILED_HALTED'), '回滚失败停机')
  assert.equal(getUpgradeTerminalStageLabel('COMMITTED'), '升级成功')
  assert.equal(getUpgradeTerminalStageLabel('ROLLING_BACK'), '自动回滚中')
  assert.equal(getUpgradeTerminalStageLabel('IDLE'), '终态确认')

  // [UI-V21-06] Gate 5 failed subcopy shows concise Chinese without raw 64-hex fingerprint strings
  const rawLongMsg =
    'license public key fingerprint mismatch (current=75280faa5b306169a1db4bf28a25947d49fba4f2a0986177754b7ce0d405ce1e, staged=26549be76ec4b329685903602a6153d28453212436edb077c3cd3d74477174da); explicit allow_pubkey_rotation + "ROTATE-KEY" required'
  assert.equal(
    formatVerificationCheckMessage({ gate: 'license_pubkey_fingerprint', passed: false, message: rawLongMsg }),
    '目标包与当前实例的 License 公钥指纹不一致，需在下方显式确认轮换',
  )
  assert.equal(
    formatVerificationCheckMessage({ gate: 'ee_license_pubkey_lock', passed: false, message: rawLongMsg }),
    '目标包与当前实例的 License 公钥指纹不一致，需在下方显式确认轮换',
  )
  assert.equal(
    formatVerificationCheckMessage({ gate: 'ed25519_signature', passed: true, message: 'sig ok' }),
    'sig ok',
  )
})

test('v2.1 Static contract: 0 MySQL in /setup, 0 <Alert>, 0 hardcoded colors, 0 /api/ee in upgrade UI, exact HA & token guards', () => {
  const setupSrc = readSrc('pages/Setup.tsx')
  const panelSrc = readSrc('components/settings/SystemUpgradePanel.tsx')
  const drawerSrc = readSrc('components/settings/UpgradeConfirmDrawer.tsx')
  const upgradeApiSrc = readSrc('services/sysupgradeApi.ts')
  const mainSrc = readSrc('main.tsx')
  const loginSrc = readSrc('pages/Login.tsx')
  const shellSrc = readSrc('layouts/AppShell.tsx')
  const apiSrc = readSrc('api.ts')
  const settingsSrc = readSrc('pages/Settings.tsx')
  const capsCtxSrc = readSrc('contexts/CapabilitiesContext.tsx')
  const logoSrc = readSrc('components/common/OpsHubLogo.tsx')
  const cssSrc = readSrc('theme/variables.css')

  // Zero MySQL anywhere in Setup page
  assert.doesNotMatch(setupSrc, /mysql/i, 'Setup.tsx must have ZERO MySQL options or placeholders')
  assert.match(setupSrc, /window\.history\.replaceState/)
  assert.match(setupSrc, /SECRET_KEY_MISMATCH_GUIDANCE/)
  assert.match(setupSrc, /secret_key_compatible === false/)
  assert.match(setupSrc, /secretKeyIncompatible \? \(/, 'PM-V21-01: merge secret_key mismatch into single compact red card without green success banner')
  assert.match(setupSrc, /但主加密密钥不兼容（SECRET_KEY_MISMATCH）/)
  assert.match(setupSrc, /formatSetupDBVersionLabel/)
  assert.match(setupSrc, /localizeSetupTestMessage/)
  assert.match(setupSrc, /管理员密码（至少 10 位，含大小写字母与数字）/)
  assert.equal(SETUP_PASSWORD_POLICY_HINT, '至少 10 位，且包含大写字母、小写字母和数字')
  assert.doesNotMatch(SETUP_PASSWORD_POLICY_HINT, /大小写字母、小写字母/)
  assert.doesNotMatch(validateSetupAdminPassword('short').reason, /大小写字母、小写字母/)

  assert.match(drawerSrc, /whiteSpace:\s*'nowrap'/)
  assert.match(drawerSrc, /<span className="oh-mono" style=\{\{ fontSize: 12, whiteSpace: 'nowrap' \}\}>\{osArch\}<\/span>/)
  assert.match(drawerSrc, /sortVerificationChecks\(verification\?\.checks, edition\)/)
  assert.match(drawerSrc, /formatVerificationCheckMessage/)
  assert.match(drawerSrc, /var\(--oh-preflight-bg\)/)
  assert.doesNotMatch(drawerSrc, /oh-code-surface/, 'PM-V21-02: Changelog must use adaptive CSS token surface instead of dark oh-code-surface')
  assert.match(panelSrc, /formatDBDriverLabel/)
  assert.match(panelSrc, /evaluateUpgradeStageStates/)
  assert.match(panelSrc, /getUpgradeTerminalStageLabel/)
  assert.match(panelSrc, /overflowWrap:\s*'anywhere'/)
  assert.match(panelSrc, /whiteSpace:\s*'pre-wrap'/)
  assert.match(capsCtxSrc, /UPGRADE_PUBKEY_MISMATCH/)
  assert.match(upgradeApiSrc, /err\.code !== 'UPGRADE_PUBKEY_MISMATCH'/)
  assert.match(cssSrc, /\.oh-btn-ee\.ant-btn-primary:disabled/)
  assert.match(cssSrc, /\.oh-setup-step\.error/)
  assert.match(cssSrc, /\.oh-setup-step\.warn/)

  // Global routing & 503 guards
  assert.match(mainSrc, /path:\s*'\/setup'/)
  assert.match(loginSrc, /info\.setup_required/)
  assert.match(shellSrc, /info\.setup_required/)
  assert.match(shellSrc, /isSystemUpgradingError/)
  assert.match(apiSrc, /SETUP_REQUIRED/)
  assert.match(apiSrc, /SYSTEM_UPGRADING/)

  // Settings integration without adding a top-level nav item
  assert.match(settingsSrc, /版本、更新与授权/)
  assert.match(settingsSrc, /<SystemUpgradePanel/)

  // Single frontend CE/EE capability-driven upgrade API (zero /api/ee/ calls)
  assert.doesNotMatch(panelSrc, /\/api\/ee\//)
  assert.doesNotMatch(drawerSrc, /\/api\/ee\//)
  assert.doesNotMatch(upgradeApiSrc, /\/api\/ee\//)

  // Responsive drawers & EE HA maintenance notice copy
  assert.match(drawerSrc, /maxWidth:\s*'100vw'/)
  assert.match(panelSrc, /maxWidth:\s*'100vw'/)
  assert.match(HA_MAINTENANCE_WINDOW_NOTICE, /全群维护窗口互斥升级（约 15–60s 短暂停写，不宣称零停机滚动升级）/)
  assert.match(drawerSrc, /HA_MAINTENANCE_WINDOW_NOTICE/)
  assert.match(drawerSrc, /PUBKEY_ROTATION_CONFIRM_PHRASE/)
  assert.match(drawerSrc, /license_pubkey_fingerprint/)
  assert.match(drawerSrc, /sortVerificationChecks/)
  assert.match(panelSrc, /RESET_HALTED_CONFIRM_PHRASE/)
  assert.match(panelSrc, /parsePubkeyMismatchDetails/)
  assert.match(panelSrc, /notifyUpgradeStatusUpdated/)
  assert.doesNotMatch(panelSrc, /preflight:\s*\{\s*passed:\s*true/, 'SystemUpgradePanel must never fabricate preflight.passed=true on 409')

  // [BUG-V21-03] Sidebar Settings restrained blue dot & long brand name ellipsis protecting CE/EE badge
  assert.match(shellSrc, /hasAvailableUpgrade/)
  assert.match(shellSrc, /oh-nav-dot/)
  assert.match(logoSrc, /textOverflow:\s*'ellipsis'/)
  assert.match(logoSrc, /title=\{brandName\}/)
  assert.match(logoSrc, /flexShrink:\s*0/)

  // Design System v2.1 CSS tokens present in variables.css
  for (const token of [
    '--oh-accent',
    '--oh-step-active-bg',
    '--oh-step-done',
    '--oh-rollback-bg',
    '--oh-halt-bg',
    '--oh-halt-border',
    '--oh-preflight-bg',
  ]) {
    const matches = cssSrc.match(new RegExp(token, 'g')) || []
    assert.ok(matches.length >= 2, `variables.css must define ${token} in both dark and light themes`)
  }

  // Zero <Alert> walls and zero hardcoded hex/rgba in all new v2.1 TS/TSX files
  for (const [name, src] of [
    ['pages/Setup.tsx', setupSrc],
    ['components/settings/SystemUpgradePanel.tsx', panelSrc],
    ['components/settings/UpgradeConfirmDrawer.tsx', drawerSrc],
    ['services/sysupgradeApi.ts', upgradeApiSrc],
  ]) {
    assert.doesNotMatch(src, /<Alert\b/, `${name} must not use <Alert>`)
    assert.doesNotMatch(src, /#[0-9a-fA-F]{3,8}\b/, `${name} must not hardcode hex colors`)
    assert.doesNotMatch(src, /rgba?\(/, `${name} must not hardcode rgba() colors`)
  }
})
