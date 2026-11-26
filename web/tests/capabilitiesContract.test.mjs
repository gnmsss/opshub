import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

test('CTO frozen capabilities, bootstrap and error envelope contracts are locked in frontend sources', () => {
  const capSrc = readFileSync(new URL('../src/services/capabilities.ts', import.meta.url), 'utf8')
  const apiSrc = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
  const ctxSrc = readFileSync(new URL('../src/contexts/CapabilitiesContext.tsx', import.meta.url), 'utf8')
  const shellSrc = readFileSync(new URL('../src/layouts/AppShell.tsx', import.meta.url), 'utf8')
  const loginSrc = readFileSync(new URL('../src/pages/Login.tsx', import.meta.url), 'utf8')

  // Public bootstrap contract
  assert.match(capSrc, /export interface PublicBootstrap/)
  assert.match(capSrc, /\/api\/public\/bootstrap/)
  assert.match(capSrc, /auth_providers: string\[\]/)
  assert.match(capSrc, /auth_providers: \['local'\]/)
  assert.match(loginSrc, /fetchPublicBootstrap/)
  assert.match(loginSrc, /isMfaRequiredError/)

  // Exact QuotaMetric & SystemCapabilities contract (limit: number, -1 for unlimited)
  assert.match(capSrc, /export interface QuotaMetric/)
  assert.match(capSrc, /limit: number/)
  assert.match(capSrc, /soft_limited: boolean/)
  assert.match(capSrc, /exceeded: boolean/)
  assert.match(capSrc, /can_add: boolean/)
  assert.match(capSrc, /cache: 'no-store'/)
  assert.match(capSrc, /license: LicenseInfo/)
  assert.match(capSrc, /actor: ActorCapabilities/)
  assert.match(capSrc, /extra_nav_items: ExtraNavItem\[\]/)
  assert.match(capSrc, /return limit < 0/)
  assert.match(capSrc, /return limit < 0 \? '不限' : String\(limit\)/)

  // Unified structured error envelope codes
  for (const code of ['QUOTA_EXCEEDED', 'FEATURE_REQUIRES_EE', 'VALIDATION_ERROR', 'MFA_REQUIRED']) {
    assert.match(apiSrc, new RegExp(code))
  }
  assert.match(apiSrc, /parseApiError/)
  assert.match(apiSrc, /notifyApiError/)
  assert.match(ctxSrc, /subscribeApiError/)

  // Gentle L3 banner in AppShell when quota exceeded or license grace/expired
  assert.match(shellSrc, /hostQuota\.exceeded \|\| seatQuota\.exceeded/)
  assert.match(shellSrc, /lic\.status === 'grace'/)
  assert.match(shellSrc, /lic\.status === 'expired'/)
  assert.match(shellSrc, /capabilities\.ui\.extra_nav_items/)
})
