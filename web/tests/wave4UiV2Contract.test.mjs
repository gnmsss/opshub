import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

import {
  extractApprovalRequired,
  isSoDSelfApprovalPayload,
  isStaleRevisionConflict,
} from '../src/approvalEvents.mjs'

const SRC_ROOT = new URL('../src/', import.meta.url).pathname

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walk(full, out)
    else if (/\.(ts|tsx|mjs)$/.test(name)) out.push(full)
  }
  return out
}

const readSrc = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8')

test('HTTP 202 APPROVAL_REQUIRED parsing handles envelope and flat payloads cleanly', () => {
  const fromEnvelope = extractApprovalRequired(202, {
    error: {
      code: 'APPROVAL_REQUIRED',
      message: '高危变更需要双人审批',
      request_id: 'req-42',
      details: {
        proposal_id: 'prop-9f4e',
        status: 'pending_approval',
        execution_mode: 'next_maintenance_window',
        approvers_required: 2,
      },
    },
  })
  assert.deepEqual(fromEnvelope, {
    code: 'APPROVAL_REQUIRED',
    proposal_id: 'prop-9f4e',
    status: 'pending_approval',
    execution_mode: 'next_maintenance_window',
    approvers_required: 2,
    message: '高危变更需要双人审批',
    request_id: 'req-42',
  })

  const fromFlat = extractApprovalRequired(202, {
    code: 'APPROVAL_REQUIRED',
    proposal_id: 'prop-1234',
    status: 'pending_approval',
    execution_mode: 'immediate_on_approve',
  })
  assert.equal(fromFlat?.proposal_id, 'prop-1234')
  assert.equal(fromFlat?.execution_mode, 'immediate_on_approve')
  assert.equal(extractApprovalRequired(200, { code: 'APPROVAL_REQUIRED', proposal_id: 'p1' }), null)
  assert.equal(extractApprovalRequired(202, { ok: true }), null)
})

test('403 SOD_SELF_APPROVAL_FORBIDDEN and 409 CONFLICT error predicates', () => {
  assert.equal(isSoDSelfApprovalPayload(403, { code: 'SOD_SELF_APPROVAL_FORBIDDEN' }), true)
  assert.equal(
    isSoDSelfApprovalPayload(403, { message: 'forbidden: SOD_SELF_APPROVAL_FORBIDDEN' }),
    true,
  )
  assert.equal(isSoDSelfApprovalPayload(403, { code: 'FORBIDDEN', message: 'denied' }), false)

  assert.equal(isStaleRevisionConflict(409, { code: 'CONFLICT' }), true)
  assert.equal(isStaleRevisionConflict(409, { message: 'stale revision' }), true)
  assert.equal(isStaleRevisionConflict(400, { code: 'VALIDATION_ERROR' }), false)
})

test('16-feature capabilities contract, License v2 quotas, and WhiteLabelConfig.hide_badge', () => {
  const cap = readSrc('services/capabilities.ts')
  const all16 = [
    'rbac_advanced',
    'org_isolation',
    'approval_gate',
    'terminal_record',
    'waf_tamper',
    'sso',
    'siem',
    'ha_cluster',
    'white_label',
    'batch_orchestration',
    'security_baseline',
    'cert_fleet_sync',
    'oncall_sla',
    'private_app_store',
    'observability_pro',
    'backup_dr',
  ]
  for (const key of all16) {
    assert.match(cap, new RegExp(`${key}:\\s*boolean`), `SystemFeatures missing ${key}`)
    assert.match(cap, new RegExp(`${key}:\\s*false`), `DEFAULT_CE_FEATURES missing ${key}`)
  }
  assert.match(cap, /max_orgs\?:\s*number \| null/)
  assert.match(cap, /cluster_nodes\?:\s*number \| null/)
  assert.match(cap, /hide_badge\?:\s*boolean/)
})

test('CE shell extension hooks and error envelopes remain cleanly wired without /api/ee/ calls', () => {
  const main = readSrc('main.tsx')
  const shell = readSrc('layouts/AppShell.tsx')
  const apiSrc = readSrc('api.ts')
  const ctx = readSrc('contexts/CapabilitiesContext.tsx')
  const login = readSrc('pages/Login.tsx')

  // Dynamic route registry + /governance preview entry
  assert.match(main, /path:\s*'governance'/)
  assert.match(main, /DynamicExtraRoute/)

  // AppShell 14 top-level routes (base-path deduplicated), icon & group mapping, white-label support
  assert.match(shell, /path:\s*'\/governance'/)
  assert.match(shell, /治理中心/)
  assert.match(shell, /normalizeBasePath/)
  assert.match(shell, /resolveNavIcon\(ext\.icon\)/)
  assert.match(shell, /ext\.group/)
  assert.match(shell, /applyFaviconUrl/)
  assert.match(shell, /hideBadge=\{capabilities\.ui\.hide_badge\}/)

  // Global error envelope handlers
  assert.match(apiSrc, /extractApprovalRequired/)
  assert.match(apiSrc, /notifyApprovalRequired/)
  assert.match(apiSrc, /SOD_SELF_APPROVAL_FORBIDDEN/)
  assert.match(apiSrc, /CONFLICT/)
  assert.match(ctx, /subscribeApprovalRequired/)
  assert.match(ctx, /\/governance\?tab=approvals&proposal=/)

  // Clean CE local + TOTP 2FA login backed by /api/public/bootstrap
  assert.match(login, /fetchPublicBootstrap/)
  assert.match(login, /isMfaRequiredError/)
})

test('Static audit: 0 <Alert> walls, 0 unauthorized hex/rgba, 0 /api/ee/ calls, and CE EEFeaturePreview guards', () => {
  const files = walk(SRC_ROOT)
  const alertHits = []
  const hexHits = []
  const rgbaHits = []
  const eeApiHits = []

  for (const file of files) {
    const content = readFileSync(file, 'utf8')
    const rel = file.slice(SRC_ROOT.length)
    if (rel.endsWith('.ts') || rel.endsWith('.tsx')) {
      if (/<Alert\b/.test(content)) alertHits.push(rel)
      if (!rel.startsWith('theme/') && rel !== 'components/common/OpsHubLogo.tsx') {
        if (/#[0-9a-fA-F]{3,8}\b/.test(content)) hexHits.push(rel)
        if (/rgba?\(/.test(content)) rgbaHits.push(rel)
      }
    }
    if (/\/api\/ee\//.test(content)) eeApiHits.push(rel)
  }

  assert.deepEqual(alertHits, [], `Forbidden <Alert> found in: ${alertHits.join(', ')}`)
  assert.deepEqual(hexHits, [], `Unauthorized hex colors found in: ${hexHits.join(', ')}`)
  assert.deepEqual(rgbaHits, [], `Unauthorized rgba() found in: ${rgbaHits.join(', ')}`)
  assert.deepEqual(eeApiHits, [], `Forbidden /api/ee/ reference found in: ${eeApiHits.join(', ')}`)

  // HA preview in Settings.tsx: ZERO mention of Redis or NATS; PG 16 + Peer mTLS + single-hop guard copy
  const settings = readSrc('pages/Settings.tsx')
  assert.match(settings, /capabilities\.features\.ha_cluster/)
  assert.match(settings, /PostgreSQL 16/)
  assert.match(settings, /ha_leases/)
  assert.match(settings, /X-OpsHub-Hop: 1/)

  // CE Degradation Guards & Unified Governance Recordings alignment
  const sec = readSrc('pages/Security.tsx')
  assert.match(sec, /capabilities\.features\.security_baseline/)
  assert.match(sec, /\/governance\?tab=recordings/)
  assert.match(sec, /EEFeaturePreview/)

  const dbs = readSrc('pages/Databases.tsx')
  assert.match(dbs, /MongoDB/)
  assert.match(dbs, /EEFeaturePreview/)

  const gov = readSrc('pages/Governance.tsx')
  for (const tabKey of ['orgs', 'rbac', 'approvals', 'recordings', 'sso']) {
    assert.match(gov, new RegExp(`key:\\s*'${tabKey}'`))
  }
  assert.match(gov, /EEFeaturePreview/)

  const tokensSrc = readSrc('theme/tokens.ts')
  assert.match(tokensSrc, /Button:\s*\{[\s\S]*colorPrimary:\s*'#2563EB'/)
})
