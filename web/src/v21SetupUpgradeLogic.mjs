// Pure, DOM-independent logic for OpsHub v2.1 Setup Wizard and Control-Plane Upgrade/Rollback.

export const ALLOWED_SETUP_DB_DRIVERS = ['sqlite', 'postgres']

export const PUBKEY_ROTATION_CONFIRM_PHRASE = 'ROTATE-KEY'
export const RESET_HALTED_CONFIRM_PHRASE = 'I-RECOVERED-MANUALLY'

export const SECRET_KEY_MISMATCH_GUIDANCE =
  '当前节点主密钥与目标库历史密文不匹配，请先同步原节点 OPSHUB_SECRET_KEY 或 <dataDir>/secret.key 后再接入，避免历史凭据与 PKI 无法解密'

export const HA_MAINTENANCE_WINDOW_NOTICE =
  '全群维护窗口互斥升级（约 15–60s 短暂停写，不宣称零停机滚动升级）：主控将抢占 LeaseClusterUpgrade 租约、令所有活跃副本静默停写，仅执行单次 pg_dump 与数据库迁移，待全副本版本一致后再恢复写入。'

export const UPGRADE_STATE_META = {
  IDLE: { label: '就绪', tone: 'neutral', active: false, terminal: false, stageIndex: 0 },
  DOWNLOADING_AND_VERIFYING: { label: '下载与五重验签中', tone: 'brand', active: true, terminal: false, stageIndex: 1 },
  QUIESCING_AND_BACKING_UP: { label: '停写屏障与一致快照中', tone: 'warn', active: true, terminal: false, stageIndex: 2 },
  SWAPPING_AND_MIGRATING: { label: '原子替换与数据库迁移中', tone: 'warn', active: true, terminal: false, stageIndex: 3 },
  STARTING_AND_PROBING: { label: '拉起新版与健康探活中', tone: 'brand', active: true, terminal: false, stageIndex: 4 },
  COMMITTED: { label: '升级成功', tone: 'ok', active: false, terminal: true, stageIndex: 5 },
  ROLLING_BACK: { label: '自动回滚执行中', tone: 'warn', active: true, terminal: false, stageIndex: 4 },
  ROLLED_BACK: { label: '已自动回滚', tone: 'warn', active: false, terminal: true, stageIndex: 5 },
  ROLLBACK_FAILED_HALTED: { label: '回滚失败已停机', tone: 'err', active: false, terminal: true, stageIndex: 5 },
}

export function getUpgradeStateMeta(state) {
  return (
    UPGRADE_STATE_META[state] ?? {
      label: '状态未知',
      tone: 'neutral',
      active: false,
      terminal: false,
      stageIndex: 0,
    }
  )
}

const PHASE_TO_STAGE_INDEX = {
  DOWNLOADING_AND_VERIFYING: 1,
  QUIESCING_AND_BACKING_UP: 2,
  SWAPPING_AND_MIGRATING: 3,
  STARTING_AND_PROBING: 4,
  COMMITTED: 5,
}

const ERROR_CODE_TO_STAGE_INDEX = {
  SIGNATURE_INVALID: 1,
  VERIFICATION_FAILED: 1,
  BACKUP_FAILED: 2,
  BARRIER_FAILED: 2,
  QUIESCE_FAILED: 2,
  SWAP_FAILED: 3,
  MIGRATION_FAILED: 3,
  SERVICE_START_FAILED: 4,
  HEALTH_WATCHDOG_FAILED: 4,
}

export function getUpgradeTerminalStageLabel(state) {
  switch (state) {
    case 'COMMITTED':
      return '升级成功'
    case 'ROLLED_BACK':
      return '已自动回滚'
    case 'ROLLBACK_FAILED_HALTED':
      return '回滚失败停机'
    case 'ROLLING_BACK':
      return '自动回滚中'
    default:
      return '终态确认'
  }
}

// [BUG-V21-08] Computes accurate 5-stage stepper statuses so ROLLED_BACK and
// ROLLBACK_FAILED_HALTED mark the exact failed stage in error (✕) and never
// falsely display green checkmarks on later unreached stages.
export function evaluateUpgradeStageStates(upgradeState) {
  const code = upgradeState?.state || 'IDLE'
  const meta = getUpgradeStateMeta(code)
  const stages = [1, 2, 3, 4, 5]

  if (code === 'COMMITTED') {
    return stages.map((idx) => ({ idx, status: 'done' }))
  }

  if (code === 'ROLLING_BACK' || code === 'ROLLED_BACK' || code === 'ROLLBACK_FAILED_HALTED') {
    let failedIdx = 0
    const steps = Array.isArray(upgradeState?.steps) ? upgradeState.steps : []
    for (const step of steps) {
      if (step?.status === 'failed' && PHASE_TO_STAGE_INDEX[step.phase] && PHASE_TO_STAGE_INDEX[step.phase] < 5) {
        failedIdx = PHASE_TO_STAGE_INDEX[step.phase]
        break
      }
    }
    if (!failedIdx) {
      const errKey = String(upgradeState?.error_code || '').trim().toUpperCase()
      if (ERROR_CODE_TO_STAGE_INDEX[errKey]) {
        failedIdx = ERROR_CODE_TO_STAGE_INDEX[errKey]
      }
    }
    if (!failedIdx) {
      let maxSucceeded = 0
      for (const step of steps) {
        const sIdx = PHASE_TO_STAGE_INDEX[step?.phase] || 0
        if (step?.status === 'succeeded' && sIdx > maxSucceeded && sIdx < 5) {
          maxSucceeded = sIdx
        }
      }
      failedIdx = Math.min(4, Math.max(1, maxSucceeded + 1))
    }

    return stages.map((idx) => {
      if (idx < failedIdx) return { idx, status: 'done' }
      if (idx === failedIdx) return { idx, status: 'error' }
      if (idx < 5) return { idx, status: 'pending' }
      if (code === 'ROLLING_BACK') return { idx, status: 'active' }
      if (code === 'ROLLED_BACK') return { idx, status: 'warn' }
      return { idx, status: 'error' }
    })
  }

  return stages.map((idx) => {
    if (meta.stageIndex > idx) return { idx, status: 'done' }
    if (meta.stageIndex === idx && meta.active) return { idx, status: 'active' }
    return { idx, status: 'pending' }
  })
}

export function filterSupportedDBDrivers(drivers) {
  if (!Array.isArray(drivers) || drivers.length === 0) {
    return [...ALLOWED_SETUP_DB_DRIVERS]
  }
  const seen = new Set()
  const out = []
  for (const raw of drivers) {
    const clean = String(raw || '').trim().toLowerCase()
    if (ALLOWED_SETUP_DB_DRIVERS.includes(clean) && !seen.has(clean)) {
      seen.add(clean)
      out.push(clean)
    }
  }
  return out.length > 0 ? out : [...ALLOWED_SETUP_DB_DRIVERS]
}

export function extractAndStripSetupToken(search, replaceStateFn, targetPath = '/setup') {
  if (!search) return ''
  const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search)
  const token = (params.get('token') || '').trim()
  if (token && typeof replaceStateFn === 'function') {
    replaceStateFn(null, '', targetPath)
  }
  return token
}

export const MIN_SETUP_ADMIN_PASSWORD_LENGTH = 10

export const SETUP_PASSWORD_POLICY_HINT = '至少 10 位，且包含大写字母、小写字母和数字'

export function validateSetupAdminPassword(password) {
  const pw = String(password || '')
  const minLengthMet = pw.length >= MIN_SETUP_ADMIN_PASSWORD_LENGTH && pw.length <= 72
  const hasUpper = /[A-Z]/.test(pw)
  const hasLower = /[a-z]/.test(pw)
  const hasDigit = /\d/.test(pw)
  const valid = minLengthMet && hasUpper && hasLower && hasDigit
  return {
    valid,
    minLengthMet,
    hasUpper,
    hasLower,
    hasDigit,
    reason: valid ? '' : '管理员密码需至少 10 位（不超过 72 位），且同时包含大写字母、小写字母和数字',
  }
}

export function evaluatePasswordStrength(password) {
  const pw = String(password || '')
  if (!pw) {
    return { score: 0, label: '未输入', tone: 'neutral' }
  }
  const policy = validateSetupAdminPassword(pw)
  if (pw.length < MIN_SETUP_ADMIN_PASSWORD_LENGTH) {
    return { score: 1, label: '弱（至少 10 位）', tone: 'err' }
  }
  if (!policy.hasUpper || !policy.hasLower || !policy.hasDigit) {
    return { score: 1, label: '弱（需含大小写字母与数字）', tone: 'err' }
  }
  if (pw.length > 72) {
    return { score: 1, label: '超出 72 位上限', tone: 'err' }
  }
  const hasSymbol = /[^a-zA-Z0-9]/.test(pw)
  if (pw.length >= 12 && hasSymbol) return { score: 4, label: '极强', tone: 'ok' }
  if (pw.length >= 12 || hasSymbol) return { score: 3, label: '强', tone: 'brand' }
  return { score: 2, label: '中', tone: 'warn' }
}

export function canProceedFromSetupStep2({
  adoptExistingData,
  adminUsername,
  adminPassword,
  adminPasswordConfirm,
}) {
  if (adoptExistingData) return true
  const userClean = String(adminUsername || '').trim()
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/.test(userClean)) return false
  if (!validateSetupAdminPassword(adminPassword).valid) return false
  return String(adminPassword || '') === String(adminPasswordConfirm || '')
}

export function canProceedFromSetupStep1({
  setupToken,
  testResult,
  adoptExistingData,
}) {
  if (!String(setupToken || '').trim()) return false
  if (!testResult || !testResult.ok || !testResult.writable) return false
  const hasExisting = Boolean(testResult.has_existing_data || (testResult.existing_users_count ?? 0) > 0)
  if (hasExisting) {
    if (testResult.secret_key_compatible === false) return false
    if (!adoptExistingData) return false
  }
  return true
}

export function canManageUpgrades(role, permissions) {
  const cleanRole = String(role || '').trim().toLowerCase()
  if (cleanRole === 'owner') return true
  if (Array.isArray(permissions)) {
    return permissions.some((p) => p === '*' || p === 'system:*' || p === 'system:write')
  }
  return false
}

export const PUBKEY_GATE_NAMES = ['license_pubkey_fingerprint', 'ee_license_pubkey_lock']

export const PUBKEY_MISMATCH_GATE_SUBCOPY = '目标包与当前实例的 License 公钥指纹不一致，需在下方显式确认轮换'

// [UI-V21-06] Avoid repeating two raw 64-char hex fingerprints inside the Gate 5
// checklist row; detailed fingerprint comparison lives in the dedicated red card below.
export function formatVerificationCheckMessage(chk) {
  if (!chk || typeof chk !== 'object') return ''
  if (!chk.passed && PUBKEY_GATE_NAMES.includes(chk.gate)) {
    return PUBKEY_MISMATCH_GATE_SUBCOPY
  }
  return String(chk.message || '')
}

export const VERIFICATION_GATE_RANK = {
  ed25519_signature: 1,
  manifest_signature: 1,
  manifest_schema: 1.5,
  edition_match: 2,
  arch_and_binary_integrity: 3,
  version_monotonic: 4,
  license_pubkey_fingerprint: 5,
  ee_license_pubkey_lock: 5,
}

export function sortVerificationChecks(checks, edition) {
  if (!Array.isArray(checks)) return []
  const isPureCE = String(edition || '').trim().toLowerCase() === 'ce'
  return checks
    .filter((chk) => !(isPureCE && PUBKEY_GATE_NAMES.includes(chk?.gate)))
    .map((chk, idx) => ({
      chk,
      idx,
      rank: VERIFICATION_GATE_RANK[chk?.gate] ?? 99,
    }))
    .sort((a, b) => (a.rank !== b.rank ? a.rank - b.rank : a.idx - b.idx))
    .map((entry) => entry.chk)
}

export function formatDBDriverLabel(driver) {
  const clean = String(driver || '').trim().toLowerCase()
  if (!clean) return '—'
  if (clean === 'postgres' || clean === 'postgresql' || clean === 'pg') return 'PostgreSQL'
  if (clean === 'sqlite' || clean === 'sqlite3') return 'SQLite'
  return String(driver).trim()
}

export function formatSetupDBVersionLabel(driver, serverVersion) {
  const driverLabel = formatDBDriverLabel(driver)
  const ver = String(serverVersion || '').trim()
  if (!ver) return driverLabel
  if (driverLabel !== '—' && ver.toLowerCase().startsWith(driverLabel.toLowerCase())) {
    return ver
  }
  return driverLabel === '—' ? ver : `${driverLabel} ${ver}`
}

export function localizeSetupTestMessage(message) {
  const clean = String(message || '').trim()
  if (!clean) return ''
  const lower = clean.toLowerCase()
  if (lower === 'sqlite path is writable and ready') {
    return 'SQLite 数据库文件路径可写，读写与建表权限已就绪'
  }
  if (lower === 'postgresql connection and permissions verified') {
    return 'PostgreSQL 数据库连通性与建表权限校验通过'
  }
  if (lower.startsWith('existing opshub encrypted records cannot be decrypted')) {
    return SECRET_KEY_MISMATCH_GUIDANCE
  }
  return clean
}

export function hasAvailableUpgrade(status) {
  if (!status || typeof status !== 'object') return false
  if (status.has_update === true) return true
  return Boolean(status.latest_release?.update_available)
}

export function canSubmitUpgradeConfirm({
  verification,
  preflight,
  allowPubkeyRotation,
  confirmRotationPhrase,
}) {
  if (!verification || !preflight) return false
  if (!preflight.passed) return false
  if (verification.pubkey_rotation_required) {
    if (!allowPubkeyRotation) return false
    if (String(confirmRotationPhrase || '').trim() !== PUBKEY_ROTATION_CONFIRM_PHRASE) {
      return false
    }
    const nonPubkeyFailed = (verification.checks || []).some(
      (c) => !c.passed && !PUBKEY_GATE_NAMES.includes(c.gate),
    )
    return !nonPubkeyFailed
  }
  return Boolean(verification.passed)
}

export function parsePubkeyMismatchDetails(details, fallback = {}) {
  const d = details && typeof details === 'object' ? details : {}
  const staged_id = typeof d.staged_id === 'string' && d.staged_id.trim() ? d.staged_id.trim() : undefined
  const manifest = d.manifest && typeof d.manifest === 'object' ? d.manifest : (fallback.manifest ?? null)

  const verification =
    d.verification && typeof d.verification === 'object'
      ? {
          ...d.verification,
          pubkey_rotation_required: true,
          current_license_pubkey_fingerprint:
            d.verification.current_license_pubkey_fingerprint ||
            d.current_fingerprint ||
            fallback.currentFingerprint,
          staged_license_pubkey_fingerprint:
            d.verification.staged_license_pubkey_fingerprint || d.staged_fingerprint,
        }
      : {
          passed: false,
          pubkey_rotation_required: true,
          requires_db_migration: Boolean(manifest?.requires_db_migration),
          current_license_pubkey_fingerprint: d.current_fingerprint || fallback.currentFingerprint,
          staged_license_pubkey_fingerprint: d.staged_fingerprint,
          checks: [
            {
              gate: 'license_pubkey_fingerprint',
              passed: false,
              code: 'UPGRADE_PUBKEY_MISMATCH',
              message: fallback.message || '目标升级包内置 License 公钥与当前实例不一致',
            },
          ],
        }

  // Never fabricate preflight.passed=true when backend did not supply preflight details!
  const preflight =
    d.preflight && typeof d.preflight === 'object'
      ? d.preflight
      : {
          passed: false,
          available_disk_bytes: 0,
          required_disk_bytes: 0,
          db_driver: fallback.dbDriver || 'sqlite',
          is_ha_mode: Boolean(fallback.isHAMode),
          checks: [
            {
              name: 'preflight_missing',
              passed: false,
              message: '未收到服务端 Pre-Flight 预检结果，请重新触发预检后再继续',
            },
          ],
        }

  return { staged_id, manifest, verification, preflight }
}

export function formatBytesCompact(bytes) {
  const n = Number(bytes || 0)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let idx = 0
  let v = n
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx += 1
  }
  return `${v >= 10 || idx === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[idx]}`
}
