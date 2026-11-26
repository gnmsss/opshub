export type SupportedSetupDBDriver = 'sqlite' | 'postgres'

export type UpgradeStateCode =
  | 'IDLE'
  | 'DOWNLOADING_AND_VERIFYING'
  | 'QUIESCING_AND_BACKING_UP'
  | 'SWAPPING_AND_MIGRATING'
  | 'STARTING_AND_PROBING'
  | 'COMMITTED'
  | 'ROLLING_BACK'
  | 'ROLLED_BACK'
  | 'ROLLBACK_FAILED_HALTED'

export interface UpgradeStateMeta {
  label: string
  tone: 'ok' | 'warn' | 'err' | 'brand' | 'ee' | 'neutral'
  active: boolean
  terminal: boolean
  stageIndex: number
}

export const ALLOWED_SETUP_DB_DRIVERS: SupportedSetupDBDriver[]
export const PUBKEY_ROTATION_CONFIRM_PHRASE: string
export const RESET_HALTED_CONFIRM_PHRASE: string
export const SECRET_KEY_MISMATCH_GUIDANCE: string
export const HA_MAINTENANCE_WINDOW_NOTICE: string
export const UPGRADE_STATE_META: Record<UpgradeStateCode, UpgradeStateMeta>

export function getUpgradeStateMeta(state: string): UpgradeStateMeta
export type UpgradeStageStatus = 'done' | 'active' | 'error' | 'warn' | 'pending'
export function getUpgradeTerminalStageLabel(state?: string): string
export function evaluateUpgradeStageStates(upgradeState?: {
  state?: string
  error_code?: string
  steps?: Array<{ phase?: string; status?: string }>
} | null): Array<{ idx: number; status: UpgradeStageStatus }>
export function filterSupportedDBDrivers(drivers?: string[] | null): SupportedSetupDBDriver[]
export function extractAndStripSetupToken(
  search: string,
  replaceStateFn?: (data: unknown, unused: string, url?: string | URL | null) => void,
  targetPath?: string,
): string
export const MIN_SETUP_ADMIN_PASSWORD_LENGTH: number
export const SETUP_PASSWORD_POLICY_HINT: string
export function validateSetupAdminPassword(password: string): {
  valid: boolean
  minLengthMet: boolean
  hasUpper: boolean
  hasLower: boolean
  hasDigit: boolean
  reason: string
}
export function evaluatePasswordStrength(password: string): {
  score: number
  label: string
  tone: 'ok' | 'warn' | 'err' | 'brand' | 'neutral'
}
export function canProceedFromSetupStep2(input: {
  adoptExistingData: boolean
  adminUsername: string
  adminPassword: string
  adminPasswordConfirm: string
}): boolean
export function canProceedFromSetupStep1(input: {
  setupToken: string
  testResult: {
    ok?: boolean
    writable?: boolean
    has_existing_data?: boolean
    existing_users_count?: number
    secret_key_compatible?: boolean
  } | null
  adoptExistingData: boolean
}): boolean
export function canManageUpgrades(role?: string, permissions?: string[]): boolean
export const PUBKEY_GATE_NAMES: string[]
export const PUBKEY_MISMATCH_GATE_SUBCOPY: string
export function formatVerificationCheckMessage(chk?: { gate?: string; passed?: boolean; message?: string } | null): string
export const VERIFICATION_GATE_RANK: Record<string, number>
export function sortVerificationChecks<T extends { gate: string }>(checks?: T[] | null, edition?: string): T[]
export function formatDBDriverLabel(driver?: string | null): string
export function formatSetupDBVersionLabel(driver?: string | null, serverVersion?: string | null): string
export function localizeSetupTestMessage(message?: string | null): string
export function hasAvailableUpgrade(status?: {
  has_update?: boolean
  latest_release?: { update_available?: boolean } | null
} | null): boolean

export function canSubmitUpgradeConfirm(input: {
  verification: {
    passed?: boolean
    pubkey_rotation_required?: boolean
    checks?: Array<{ gate: string; passed: boolean }>
  } | null
  preflight: { passed?: boolean } | null
  allowPubkeyRotation: boolean
  confirmRotationPhrase: string
}): boolean
export function parsePubkeyMismatchDetails(
  details: unknown,
  fallback?: {
    manifest?: unknown
    currentFingerprint?: string
    dbDriver?: string
    isHAMode?: boolean
    message?: string
  },
): {
  staged_id?: string
  manifest: unknown
  verification: unknown
  preflight: unknown
}
export function formatBytesCompact(bytes?: number): string
